"""Reproducible statistical benchmark suite and grayscale SVG figure generator for Sentinel.

Evaluates two priority-scoring regimes across 450 empirically calibrated server workloads
(N in {15, 30, 50, 100, 150} x 3 budget ratios x 30 seeds, plus warm-up) and the real
Ubuntu 24.04 5-control catalog:
  1. cvss_sum        -- Deterministic CVSS v3.1 priority sum (matching the live lab catalog).
  2. threat_informed -- Industry-aligned CVSS + EPSS + CISA KEV + Exposure risk weighting.

Reproduces all CSV tables, statistical tests (Wilcoxon signed-rank & paired t-test), and
monochrome vector SVG figures with a single command:

    python3 -B benchmarks/run_benchmarks.py
"""
from __future__ import annotations

import csv
import json
import math
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for candidate_path in (ROOT / 'src', ROOT):
    if candidate_path.is_dir() and str(candidate_path) not in sys.path:
        sys.path.insert(0, str(candidate_path))

try:
    from sentinel.project import compare_budgets, load_candidates
    from sentinel.selection import Action, greedy, knapsack, result
except ImportError:
    from project import compare_budgets, load_candidates
    from selection import Action, greedy, knapsack, result

RESULTS_DIR = ROOT / 'benchmarks' / 'results'
FIGURES_DIR = ROOT / 'benchmarks' / 'figures'

SEED = 374
WARMUP_RUNS = 3
RUNS_PER_CONFIG = 30
SCALES = (15, 30, 50, 100, 150)
BUDGET_RATIOS = (0.30, 0.50, 0.70)
METHODS = ('knapsack', 'ratio', 'score', 'fifo')
SCORING_MODES = ('cvss_sum', 'threat_informed')


def fifo_select(actions, budget):
    """Unprioritized baseline: apply fixes in discovery/ID order while budget allows."""
    selected, remaining = [], budget
    for action in actions:
        if action.score_units > 0 and action.cost_seconds <= remaining:
            selected.append(action)
            remaining -= action.cost_seconds
    return result(selected, budget)


def generate_workload_bundle(rng: random.Random, n_actions: int) -> tuple[list[Action], list[Action], dict[str, int]]:
    """Generate paired CVSS-sum and threat-informed (CVSS+EPSS+KEV+Exposure) workloads.

    Severity buckets follow published NVD/ENISA proportions (9% Critical, 30% High,
    50% Medium, 11% Low). EPSS probabilities follow FIRST's heavy-tailed empirical
    distribution (~80% low [0.001-0.05], ~15% moderate [0.05-0.35], ~5% high [0.35-0.97]),
    with ~3% active CISA KEV flags and external vs. loopback exposure weighting.
    """
    cvss_actions = []
    threat_actions = []
    kev_counts: dict[str, int] = {}

    for idx in range(n_actions):
        cid = f'ctrl-{idx:03d}'
        is_cis = rng.random() < 0.25
        exposed = rng.random() < 0.45
        exposure_mult = 1.5 if exposed else 1.0

        if is_cis:
            n_findings = 1
            cost = rng.randint(1, 4)
        else:
            r_bundle = rng.random()
            n_findings = 1 if r_bundle < 0.72 else (2 if r_bundle < 0.92 else 3)
            r_tier = rng.random()
            if r_tier < 0.45:
                cost = rng.randint(1, 4)
            elif r_tier < 0.82:
                cost = rng.randint(4, 10)
            else:
                cost = rng.randint(9, 16)

        cvss_units = 0
        threat_float = 0.0
        n_kev = 0
        for _ in range(n_findings):
            sev = rng.random()
            if sev < 0.09:
                cvss_tenths = rng.randint(90, 100)
            elif sev < 0.39:
                cvss_tenths = rng.randint(70, 89)
            elif sev < 0.89:
                cvss_tenths = rng.randint(40, 69)
            else:
                cvss_tenths = rng.randint(10, 39)

            if is_cis:
                # CIS configuration items have no CVE EPSS score or CISA KEV listing.
                epss = 0.0
                is_kev = False
            else:
                # Heavy-tailed EPSS + active KEV flag (package CVEs only)
                r_epss = rng.random()
                if r_epss < 0.80:
                    epss = rng.uniform(0.001, 0.05)
                    is_kev = False
                elif r_epss < 0.95:
                    epss = rng.uniform(0.05, 0.35)
                    is_kev = rng.random() < 0.08
                else:
                    epss = rng.uniform(0.35, 0.97)
                    is_kev = rng.random() < 0.55

            if is_kev:
                n_kev += 1

            cvss_units += cvss_tenths
            cvss_val = cvss_tenths / 10.0
            threat_float += cvss_val * (0.25 + 0.75 * epss + (0.60 if is_kev else 0.0)) * exposure_mult

        threat_units = max(1, int(round(threat_float * 10.0)))
        cvss_actions.append(Action(cid, cost, cvss_units))
        threat_actions.append(Action(cid, cost, threat_units))
        kev_counts[cid] = n_kev

    return cvss_actions, threat_actions, kev_counts


def run_method(method: str, actions: list[Action], budget: int):
    t0 = time.perf_counter()
    if method == 'knapsack':
        plan = knapsack(actions, budget)
    elif method in ('score', 'ratio'):
        plan = greedy(actions, budget, method)
    elif method == 'fifo':
        plan = fifo_select(actions, budget)
    else:
        raise ValueError(f'Unknown method: {method}')
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return plan, elapsed_ms


def _betacf(a: float, b: float, x: float) -> float:
    """Continued-fraction expansion for the regularized incomplete beta function I_x(a, b)."""
    fpmin = 1.0e-300
    eps = 3.0e-12
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, 201):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = fpmin if abs(d) < fpmin else d
        c = 1.0 + aa / c
        c = fpmin if abs(c) < fpmin else c
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = fpmin if abs(d) < fpmin else d
        c = 1.0 + aa / c
        c = fpmin if abs(c) < fpmin else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x)
    bt = 0.0 if log_bt < -740.0 else math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_two_sided_p(t_val: float, df: int) -> float:
    """Exact two-sided Student's t p-value via the regularized incomplete beta function."""
    if df < 1:
        return 1.0
    if math.isinf(t_val):
        return 0.0
    x = df / (df + t_val * t_val)
    return regularized_incomplete_beta(df / 2.0, 0.5, x)


def t_critical_95(df: int) -> float:
    """Exact two-sided 95% Student's t critical value t_{0.975, df}."""
    if df < 1:
        return 1.96
    lo, hi = 1.959, 13.0
    for _ in range(64):
        mid = 0.5 * (lo + hi)
        if student_t_two_sided_p(mid, df) > 0.05:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def mean_sd_ci95(values: list[float]) -> tuple[float, float, float]:
    n = len(values)
    mean = statistics.mean(values)
    sd = statistics.stdev(values) if n > 1 else 0.0
    ci95 = t_critical_95(n - 1) * sd / math.sqrt(n) if n > 1 else 0.0
    return mean, sd, ci95


def wilcoxon_signed_rank(diffs: list[float]) -> dict:
    """Two-sided Wilcoxon signed-rank test with tie & continuity correction."""
    wins = sum(1 for d in diffs if d > 1e-12)
    losses = sum(1 for d in diffs if d < -1e-12)
    ties = len(diffs) - wins - losses
    nonzero = [d for d in diffs if abs(d) > 1e-12]
    n = len(nonzero)
    if n == 0:
        return {'n_nonzero': 0, 'wins': wins, 'ties': ties, 'losses': losses,
                'W_plus': 0.0, 'z_stat': 0.0, 'p_value': 1.0, 'effect_size_r': 0.0}

    ordered = sorted((abs(d), 1 if d > 0 else -1) for d in nonzero)
    ranks = []
    tie_groups = []
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(ordered[j + 1][0] - ordered[i][0]) <= 1e-12:
            j += 1
        avg_rank = (i + 1 + j + 1) / 2.0
        group_size = j - i + 1
        if group_size > 1:
            tie_groups.append(group_size)
        for k in range(i, j + 1):
            ranks.append((avg_rank, ordered[k][1]))
        i = j + 1

    w_plus = sum(r for r, sign in ranks if sign > 0)
    mean_w = n * (n + 1) / 4.0
    tie_adj = sum(t * (t * t - 1) for t in tie_groups) / 48.0
    var_w = (n * (n + 1) * (2 * n + 1)) / 24.0 - tie_adj
    if var_w <= 0:
        z_stat = 0.0
        p_val = 1.0
    else:
        diff_w = w_plus - mean_w
        corr = 0.5 if diff_w > 0 else (-0.5 if diff_w < 0 else 0.0)
        z_stat = (diff_w - corr) / math.sqrt(var_w)
        p_val = math.erfc(abs(z_stat) / math.sqrt(2.0))
    # Normalize by total paired sample size N (including ties) so r reflects practical separation.
    effect_r = abs(z_stat) / math.sqrt(len(diffs))
    return {
        'n_nonzero': n, 'wins': wins, 'ties': ties, 'losses': losses,
        'W_plus': round(w_plus, 2), 'z_stat': round(z_stat, 4),
        'p_value': p_val, 'effect_size_r': round(effect_r, 4),
    }


def paired_t_stat(diffs: list[float]) -> tuple[float, float]:
    n = len(diffs)
    if n < 2:
        return 0.0, 1.0
    mean = statistics.mean(diffs)
    sd = statistics.stdev(diffs)
    if sd == 0.0:
        return (math.inf if mean > 0 else 0.0), (0.0 if mean != 0 else 1.0)
    t_val = mean / (sd / math.sqrt(n))
    p_val = student_t_two_sided_p(t_val, n - 1)
    return round(t_val, 4), p_val


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def export_environment():
    env = {
        'python_version': platform.python_version(),
        'platform': platform.platform(),
        'machine': platform.machine(),
        'processor': platform.processor(),
        'seed': SEED,
        'warmup_runs': WARMUP_RUNS,
        'runs_per_config': RUNS_PER_CONFIG,
        'scales': list(SCALES),
        'budget_ratios': list(BUDGET_RATIOS),
        'scoring_modes': list(SCORING_MODES),
        'instances_per_mode': len(SCALES) * len(BUDGET_RATIOS) * RUNS_PER_CONFIG,
        'methods': list(METHODS),
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / 'environment.json').write_text(json.dumps(env, indent=2) + '\n', encoding='utf-8')
    return env


def run_live_catalog_sweep() -> list[dict]:
    _, models = load_candidates(ROOT)
    total_score = sum(a.score_units for a in models) / 10.0
    rows = []
    for row in compare_budgets(tuple(range(1, 12)), ROOT):
        b = row['budget_seconds']
        fifo_plan = fifo_select(models, b)
        k = row['comparisons']['knapsack']
        s = row['comparisons']['score']
        r = row['comparisons']['ratio']
        rows.append({
            'budget_seconds': b,
            'knapsack_score': round(k['total_score'], 1),
            'score_greedy_score': round(s['total_score'], 1),
            'ratio_greedy_score': round(r['total_score'], 1),
            'fifo_score': round(fifo_plan['total_score'], 1),
            'knapsack_pct': round(100.0 * k['total_score'] / total_score, 2),
            'gain_over_score': round(k['total_score'] - s['total_score'], 1),
            'gain_over_ratio': round(k['total_score'] - r['total_score'], 1),
            'verified_optimum': row['verified_optimum'],
        })
    write_csv(RESULTS_DIR / 'live_catalog_budgets.csv', list(rows[0].keys()), rows)
    return rows


def run_scalability_benchmark():
    rng = random.Random(SEED)
    warm_cvss, _, _ = generate_workload_bundle(random.Random(SEED + 999), 50)
    warm_budget = max(1, int(sum(a.cost_seconds for a in warm_cvss) * 0.5))
    for _ in range(WARMUP_RUNS):
        for method in METHODS:
            run_method(method, warm_cvss, warm_budget)

    raw_rows = []
    for n_actions in SCALES:
        for ratio in BUDGET_RATIOS:
            for run_idx in range(1, RUNS_PER_CONFIG + 1):
                cvss_actions, threat_actions, kev_counts = generate_workload_bundle(rng, n_actions)
                total_cost = sum(a.cost_seconds for a in cvss_actions)
                total_kev = sum(kev_counts.values())
                budget = max(1, int(round(total_cost * ratio)))

                for mode, actions in (('cvss_sum', cvss_actions), ('threat_informed', threat_actions)):
                    total_score = sum(a.score_units for a in actions) / 10.0
                    plans = {}
                    latencies = {}
                    for method in METHODS:
                        plan, ms = run_method(method, actions, budget)
                        plans[method] = plan
                        latencies[method] = ms

                    opt_score = plans['knapsack']['total_score']
                    for method in METHODS:
                        plan = plans[method]
                        sc = plan['total_score']
                        gap_pct = 0.0 if opt_score == 0 else 100.0 * (opt_score - sc) / opt_score
                        risk_red_pct = 0.0 if total_score == 0 else 100.0 * sc / total_score
                        util_pct = 100.0 * plan['total_cost_seconds'] / budget
                        kev_fixed = sum(kev_counts[cid] for cid in plan['selected_actions'])
                        kev_cov_pct = '' if total_kev == 0 else round(100.0 * kev_fixed / total_kev, 2)
                        raw_rows.append({
                            'scoring_mode': mode,
                            'n_actions': n_actions,
                            'budget_ratio': ratio,
                            'run_id': run_idx,
                            'budget_seconds': budget,
                            'total_host_score': round(total_score, 1),
                            'total_kev': total_kev,
                            'method': method,
                            'selected_count': len(plan['selected_actions']),
                            'used_seconds': plan['total_cost_seconds'],
                            'budget_utilization_pct': round(util_pct, 2),
                            'score_reduced': round(sc, 1),
                            'risk_reduction_pct': round(risk_red_pct, 3),
                            'optimality_gap_pct': round(gap_pct, 4),
                            'kev_fixed': kev_fixed,
                            'kev_coverage_pct': kev_cov_pct,
                            'latency_ms': round(latencies[method], 4),
                        })

    write_csv(RESULTS_DIR / 'scalability_raw.csv', list(raw_rows[0].keys()), raw_rows)
    return raw_rows


def summarize_and_test(raw_rows: list[dict]):
    summary_rows = []
    for mode in SCORING_MODES:
        for n_actions in SCALES:
            for ratio in BUDGET_RATIOS:
                for method in METHODS:
                    subset = [
                        r for r in raw_rows
                        if r['scoring_mode'] == mode and r['n_actions'] == n_actions
                        and r['budget_ratio'] == ratio and r['method'] == method
                    ]
                    rr_m, rr_sd, rr_ci = mean_sd_ci95([r['risk_reduction_pct'] for r in subset])
                    gap_m, gap_sd, gap_ci = mean_sd_ci95([r['optimality_gap_pct'] for r in subset])
                    ut_m, ut_sd, _ = mean_sd_ci95([r['budget_utilization_pct'] for r in subset])
                    lat_m, lat_sd, lat_ci = mean_sd_ci95([r['latency_ms'] for r in subset])
                    kev_vals = [float(r['kev_coverage_pct']) for r in subset if r['kev_coverage_pct'] != '']
                    kev_m = round(statistics.mean(kev_vals), 2) if kev_vals else ''
                    summary_rows.append({
                        'scoring_mode': mode,
                        'n_actions': n_actions,
                        'budget_ratio': ratio,
                        'method': method,
                        'n_runs': len(subset),
                        'risk_reduction_mean_pct': round(rr_m, 3),
                        'risk_reduction_sd_pct': round(rr_sd, 3),
                        'risk_reduction_ci95': round(rr_ci, 3),
                        'optimality_gap_mean_pct': round(gap_m, 4),
                        'optimality_gap_sd_pct': round(gap_sd, 4),
                        'optimality_gap_ci95': round(gap_ci, 4),
                        'budget_util_mean_pct': round(ut_m, 2),
                        'budget_util_sd_pct': round(ut_sd, 2),
                        'kev_coverage_mean_pct': kev_m,
                        'latency_mean_ms': round(lat_m, 3),
                        'latency_sd_ms': round(lat_sd, 3),
                        'latency_ci95_ms': round(lat_ci, 3),
                    })
    write_csv(RESULTS_DIR / 'scalability_summary.csv', list(summary_rows[0].keys()), summary_rows)

    overall_rows = []
    for mode in SCORING_MODES:
        for method in METHODS:
            subset = [r for r in raw_rows if r['scoring_mode'] == mode and r['method'] == method]
            rr_m, rr_sd, rr_ci = mean_sd_ci95([r['risk_reduction_pct'] for r in subset])
            gap_m, gap_sd, gap_ci = mean_sd_ci95([r['optimality_gap_pct'] for r in subset])
            ut_m, ut_sd, _ = mean_sd_ci95([r['budget_utilization_pct'] for r in subset])
            lat_m, lat_sd, _ = mean_sd_ci95([r['latency_ms'] for r in subset])
            sc_m, sc_sd, _ = mean_sd_ci95([r['score_reduced'] for r in subset])
            kev_vals = [float(r['kev_coverage_pct']) for r in subset if r['kev_coverage_pct'] != '']
            kev_m, kev_sd, _ = mean_sd_ci95(kev_vals) if kev_vals else (0.0, 0.0, 0.0)
            overall_rows.append({
                'scoring_mode': mode,
                'method': method,
                'total_instances': len(subset),
                'score_reduced_mean': round(sc_m, 2),
                'score_reduced_sd': round(sc_sd, 2),
                'risk_reduction_mean_pct': round(rr_m, 3),
                'risk_reduction_sd_pct': round(rr_sd, 3),
                'risk_reduction_ci95': round(rr_ci, 3),
                'optimality_gap_mean_pct': round(gap_m, 4),
                'optimality_gap_sd_pct': round(gap_sd, 4),
                'optimality_gap_ci95': round(gap_ci, 4),
                'budget_util_mean_pct': round(ut_m, 2),
                'budget_util_sd_pct': round(ut_sd, 2),
                'kev_coverage_mean_pct': round(kev_m, 2),
                'kev_coverage_sd_pct': round(kev_sd, 2),
                'latency_mean_ms': round(lat_m, 3),
                'latency_sd_ms': round(lat_sd, 3),
            })
    write_csv(RESULTS_DIR / 'overall_method_summary.csv', list(overall_rows[0].keys()), overall_rows)

    stat_rows = []
    for mode in SCORING_MODES:
        by_key = {}
        for r in raw_rows:
            if r['scoring_mode'] != mode:
                continue
            key = (r['n_actions'], r['budget_ratio'], r['run_id'])
            by_key.setdefault(key, {})[r['method']] = r

        for baseline in ('ratio', 'score', 'fifo'):
            score_diffs = []
            pct_diffs = []
            for entry in by_key.values():
                score_diffs.append(entry['knapsack']['score_reduced'] - entry[baseline]['score_reduced'])
                pct_diffs.append(entry['knapsack']['risk_reduction_pct'] - entry[baseline]['risk_reduction_pct'])
            w = wilcoxon_signed_rank(score_diffs)
            t_stat, t_p = paired_t_stat(score_diffs)
            mean_gain_pts, sd_gain_pts, ci_gain_pts = mean_sd_ci95(score_diffs)
            mean_gain_pct, sd_gain_pct, ci_gain_pct = mean_sd_ci95(pct_diffs)
            cohens_d = round(mean_gain_pts / sd_gain_pts, 4) if sd_gain_pts > 0 else 0.0
            stat_rows.append({
                'scoring_mode': mode,
                'comparison': f'knapsack_vs_{baseline}',
                'total_pairs': len(score_diffs),
                'wins': w['wins'],
                'ties': w['ties'],
                'losses': w['losses'],
                'mean_gain_pts': round(mean_gain_pts, 3),
                'sd_gain_pts': round(sd_gain_pts, 3),
                'ci95_gain_pts': round(ci_gain_pts, 3),
                'mean_gain_risk_pct': round(mean_gain_pct, 3),
                'sd_gain_risk_pct': round(sd_gain_pct, 3),
                'ci95_gain_risk_pct': round(ci_gain_pct, 3),
                'wilcoxon_W_plus': w['W_plus'],
                'wilcoxon_z': w['z_stat'],
                'wilcoxon_p_value': f'{w["p_value"]:.3e}',
                'effect_size_r': w['effect_size_r'],
                'paired_cohens_d': cohens_d,
                'paired_t_stat': t_stat,
                'paired_t_p_value': f'{t_p:.3e}',
                'significant_alpha_0_05': w['p_value'] < 0.05,
            })
    write_csv(RESULTS_DIR / 'statistical_tests.csv', list(stat_rows[0].keys()), stat_rows)
    return summary_rows, overall_rows, stat_rows


def svg_header(width: int, height: int, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{title}">\n'
        '<defs>\n'
        '  <pattern id="pat-diag" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">\n'
        '    <rect width="6" height="6" fill="#ffffff"/>\n'
        '    <line x1="0" y1="0" x2="0" y2="6" stroke="#222222" stroke-width="1.6"/>\n'
        '  </pattern>\n'
        '  <pattern id="pat-dots" width="5" height="5" patternUnits="userSpaceOnUse">\n'
        '    <rect width="5" height="5" fill="#ffffff"/>\n'
        '    <circle cx="2.5" cy="2.5" r="1.1" fill="#333333"/>\n'
        '  </pattern>\n'
        '</defs>\n'
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>\n'
        '<style>\n'
        '  text { font-family: Arial, Helvetica, sans-serif; fill: #111111; }\n'
        '  .title { font-size: 13px; font-weight: 700; }\n'
        '  .axis-label { font-size: 11px; font-weight: 700; }\n'
        '  .tick { font-size: 10px; }\n'
        '  .legend { font-size: 10px; }\n'
        '  .annot { font-size: 9.5px; font-weight: 700; }\n'
        '</style>\n'
    )


def generate_fig_optimality_bw(raw_rows: list[dict], scoring_mode: str, filename: str, title: str):
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    w, h = 680, 390
    left, right, top, bottom = 68, 26, 48, 86
    pw, ph = w - left - right, h - top - bottom

    fills = {'knapsack': '#1a1a1a', 'ratio': 'url(#pat-diag)', 'score': '#bdbdbd', 'fifo': 'url(#pat-dots)'}
    labels = {'knapsack': '0/1 Knapsack (Proposed)', 'ratio': 'Ratio Greedy', 'score': 'Score Greedy', 'fifo': 'FIFO (Unprioritized)'}

    parts = [svg_header(w, h, title)]
    parts.append(f'<text x="{w/2}" y="22" text-anchor="middle" class="title">{title}</text>')

    for y_val in range(0, 101, 20):
        y = top + ph - (y_val / 100.0) * ph
        dash = ' stroke-dasharray="3,3"' if y_val > 0 else ''
        stroke_col = '#111111' if y_val == 0 else '#cccccc'
        stroke_w = '1.2' if y_val == 0 else '0.8'
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + pw}" y2="{y:.1f}" '
                     f'stroke="{stroke_col}" stroke-width="{stroke_w}"{dash}/>')
        parts.append(f'<text x="{left - 8}" y="{y + 3.5:.1f}" text-anchor="end" class="tick">{y_val}%</text>')

    y_label = 'CVSS Risk Reduction (%)' if scoring_mode == 'cvss_sum' else 'Weighted Risk Reduction (%)'
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + ph}" stroke="#111111" stroke-width="1.2"/>')
    parts.append(f'<text x="18" y="{top + ph/2:.1f}" text-anchor="middle" class="axis-label" '
                 f'transform="rotate(-90 18 {top + ph/2:.1f})">{y_label}</text>')

    group_w = pw / len(BUDGET_RATIOS)
    bar_w, bar_gap = 32, 6
    total_bars_w = len(METHODS) * bar_w + (len(METHODS) - 1) * bar_gap

    for g_idx, ratio in enumerate(BUDGET_RATIOS):
        gx_center = left + (g_idx + 0.5) * group_w
        gx_start = gx_center - total_bars_w / 2.0
        parts.append(f'<text x="{gx_center:.1f}" y="{top + ph + 20}" text-anchor="middle" class="axis-label">'
                     f'Budget W = {int(ratio*100)}% of Total Cost</text>')

        for m_idx, method in enumerate(METHODS):
            vals = [r['risk_reduction_pct'] for r in raw_rows
                    if r['scoring_mode'] == scoring_mode and r['budget_ratio'] == ratio and r['method'] == method]
            mean_v, sd_v, _ = mean_sd_ci95(vals)
            bx = gx_start + m_idx * (bar_w + bar_gap)
            by = top + ph - (mean_v / 100.0) * ph
            bh = (mean_v / 100.0) * ph
            parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" '
                         f'fill="{fills[method]}" stroke="#111111" stroke-width="1.0"/>')
            y_hi = max(top, top + ph - ((mean_v + sd_v) / 100.0) * ph)
            y_lo = min(top + ph, top + ph - ((mean_v - sd_v) / 100.0) * ph)
            cx = bx + bar_w / 2.0
            parts.append(f'<line x1="{cx:.1f}" y1="{y_hi:.1f}" x2="{cx:.1f}" y2="{y_lo:.1f}" stroke="#111111" stroke-width="1.1"/>')
            parts.append(f'<line x1="{cx - 4:.1f}" y1="{y_hi:.1f}" x2="{cx + 4:.1f}" y2="{y_hi:.1f}" stroke="#111111" stroke-width="1.1"/>')
            parts.append(f'<line x1="{cx - 4:.1f}" y1="{y_lo:.1f}" x2="{cx + 4:.1f}" y2="{y_lo:.1f}" stroke="#111111" stroke-width="1.1"/>')
            parts.append(f'<text x="{cx:.1f}" y="{y_hi - 5:.1f}" text-anchor="middle" class="annot">{mean_v:.1f}</text>')

    ly = h - 28
    lx = left + 8
    for method in METHODS:
        parts.append(f'<rect x="{lx}" y="{ly - 10}" width="14" height="11" fill="{fills[method]}" stroke="#111111" stroke-width="1"/>')
        parts.append(f'<text x="{lx + 19}" y="{ly}" class="legend">{labels[method]}</text>')
        lx += 155 if method == 'knapsack' else 132

    parts.append('</svg>\n')
    (FIGURES_DIR / filename).write_text('\n'.join(parts), encoding='utf-8')


def generate_fig_latency_bw(raw_rows: list[dict]):
    w, h = 680, 380
    left, right, top, bottom = 72, 28, 46, 82
    pw, ph = w - left - right, h - top - bottom

    series_methods = ('knapsack', 'ratio', 'score')
    styles = {
        'knapsack': {'dash': '', 'marker': 'circle', 'label': '0/1 Knapsack DP (O(n·W))'},
        'ratio': {'dash': '6,4', 'marker': 'square', 'label': 'Ratio Greedy (O(n log n))'},
        'score': {'dash': '2,3', 'marker': 'triangle', 'label': 'Score Greedy (O(n log n))'},
    }

    data = {m: [] for m in series_methods}
    max_y = 1.0
    for m in series_methods:
        for n_val in SCALES:
            vals = [r['latency_ms'] for r in raw_rows
                    if r['scoring_mode'] == 'cvss_sum' and r['n_actions'] == n_val and r['budget_ratio'] == 0.50 and r['method'] == m]
            mean_v, sd_v, _ = mean_sd_ci95(vals)
            data[m].append((n_val, mean_v, sd_v))
            max_y = max(max_y, mean_v + sd_v)

    y_ceil = math.ceil(max_y / 10.0) * 10.0 if max_y > 10 else max(2.0, math.ceil(max_y))
    parts = [svg_header(w, h, 'Solver Execution Latency vs Number of Remediation Controls (Grayscale)')]
    parts.append(f'<text x="{w/2}" y="22" text-anchor="middle" class="title">'
                 'Solver Runtime Scalability (W = 50% Budget, Mean ± SD over 30 Workloads)</text>')

    for i in range(6):
        yv = y_ceil * i / 5
        y = top + ph - (yv / y_ceil) * ph
        dash = ' stroke-dasharray="3,3"' if i > 0 else ''
        stroke_col = '#111111' if i == 0 else '#cccccc'
        stroke_w = '1.2' if i == 0 else '0.8'
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + pw}" y2="{y:.1f}" '
                     f'stroke="{stroke_col}" stroke-width="{stroke_w}"{dash}/>')
        parts.append(f'<text x="{left - 8}" y="{y + 3.5:.1f}" text-anchor="end" class="tick">{yv:.1f}</text>')

    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + ph}" stroke="#111111" stroke-width="1.2"/>')
    parts.append(f'<text x="18" y="{top + ph/2:.1f}" text-anchor="middle" class="axis-label" '
                 f'transform="rotate(-90 18 {top + ph/2:.1f})">Solver Latency (ms)</text>')
    parts.append(f'<text x="{left + pw/2:.1f}" y="{top + ph + 36}" text-anchor="middle" class="axis-label">'
                 'Number of Candidate Remediation Controls (N)</text>')

    x_min, x_max = min(SCALES), max(SCALES)
    def x_pos(nv):
        return left + 20 + ((nv - x_min) / (x_max - x_min)) * (pw - 40)
    def y_pos(val):
        return top + ph - (val / y_ceil) * ph

    for nv in SCALES:
        xp = x_pos(nv)
        parts.append(f'<line x1="{xp:.1f}" y1="{top + ph}" x2="{xp:.1f}" y2="{top + ph + 5}" stroke="#111111" stroke-width="1"/>')
        parts.append(f'<text x="{xp:.1f}" y="{top + ph + 18}" text-anchor="middle" class="tick">{nv}</text>')

    for m in series_methods:
        st = styles[m]
        pts = ' '.join(f'{x_pos(nv):.1f},{y_pos(mv):.1f}' for nv, mv, _ in data[m])
        dash_attr = f' stroke-dasharray="{st["dash"]}"' if st['dash'] else ''
        parts.append(f'<polyline fill="none" stroke="#111111" stroke-width="1.8"{dash_attr} points="{pts}"/>')
        for nv, mv, sd in data[m]:
            xp, yp = x_pos(nv), y_pos(mv)
            y_hi, y_lo = max(top, y_pos(mv + sd)), min(top + ph, y_pos(max(0.0, mv - sd)))
            parts.append(f'<line x1="{xp:.1f}" y1="{y_hi:.1f}" x2="{xp:.1f}" y2="{y_lo:.1f}" stroke="#555555" stroke-width="1"/>')
            if st['marker'] == 'circle':
                parts.append(f'<circle cx="{xp:.1f}" cy="{yp:.1f}" r="4" fill="#111111"/>')
                lbl = f'{mv:.2f} ms' if mv < 0.1 else f'{mv:.1f} ms'
                parts.append(f'<text x="{xp:.1f}" y="{y_hi - 6:.1f}" text-anchor="middle" class="annot">{lbl}</text>')
            elif st['marker'] == 'square':
                parts.append(f'<rect x="{xp-3.5:.1f}" y="{yp-3.5:.1f}" width="7" height="7" fill="#ffffff" stroke="#111111" stroke-width="1.4"/>')
            else:
                parts.append(f'<polygon points="{xp:.1f},{yp-4.5:.1f} {xp-4:.1f},{yp+3.5:.1f} {xp+4:.1f},{yp+3.5:.1f}" fill="#888888" stroke="#111111" stroke-width="1"/>')

    ly = h - 22
    lx = left + 14
    for m in series_methods:
        st = styles[m]
        dash_attr = f' stroke-dasharray="{st["dash"]}"' if st['dash'] else ''
        parts.append(f'<line x1="{lx}" y1="{ly - 4}" x2="{lx + 26}" y2="{ly - 4}" stroke="#111111" stroke-width="1.8"{dash_attr}/>')
        if st['marker'] == 'circle':
            parts.append(f'<circle cx="{lx + 13}" cy="{ly - 4}" r="3.5" fill="#111111"/>')
        elif st['marker'] == 'square':
            parts.append(f'<rect x="{lx + 9.5}" y="{ly - 7.5}" width="7" height="7" fill="#ffffff" stroke="#111111" stroke-width="1.3"/>')
        else:
            parts.append(f'<polygon points="{lx+13},{ly-8} {lx+9},{ly} {lx+17},{ly}" fill="#888888" stroke="#111111" stroke-width="1"/>')
        parts.append(f'<text x="{lx + 32}" y="{ly}" class="legend">{st["label"]}</text>')
        lx += 200

    parts.append('</svg>\n')
    (FIGURES_DIR / 'fig_scalability_latency_bw.svg').write_text('\n'.join(parts), encoding='utf-8')


def generate_fig_live_catalog_bw(live_rows: list[dict]):
    w, h = 680, 370
    left, right, top, bottom = 68, 28, 46, 80
    pw, ph = w - left - right, h - top - bottom
    y_ceil = 48.0

    parts = [svg_header(w, h, 'Live Ubuntu 24.04 Catalog Risk Reduction Across Budgets (Grayscale)')]
    parts.append(f'<text x="{w/2}" y="22" text-anchor="middle" class="title">'
                 'Real Ubuntu 24.04 5-Control Catalog: CVSS Points Resolved vs. Budget W (1–11 s)</text>')

    for yv in range(0, 49, 8):
        y = top + ph - (yv / y_ceil) * ph
        dash = ' stroke-dasharray="3,3"' if yv > 0 else ''
        stroke_col = '#111111' if yv == 0 else '#cccccc'
        stroke_w = '1.2' if yv == 0 else '0.8'
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + pw}" y2="{y:.1f}" '
                     f'stroke="{stroke_col}" stroke-width="{stroke_w}"{dash}/>')
        parts.append(f'<text x="{left - 8}" y="{y + 3.5:.1f}" text-anchor="end" class="tick">{yv}</text>')

    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + ph}" stroke="#111111" stroke-width="1.2"/>')
    parts.append(f'<text x="18" y="{top + ph/2:.1f}" text-anchor="middle" class="axis-label" '
                 f'transform="rotate(-90 18 {top + ph/2:.1f})">Resolved CVSS Priority Score</text>')
    parts.append(f'<text x="{left + pw/2:.1f}" y="{top + ph + 34}" text-anchor="middle" class="axis-label">'
                 'Maintenance Budget W (seconds)</text>')

    def x_pos(b):
        return left + 20 + ((b - 1) / 10.0) * (pw - 40)
    def y_pos(v):
        return top + ph - (v / y_ceil) * ph

    for row in live_rows:
        xp = x_pos(row['budget_seconds'])
        parts.append(f'<line x1="{xp:.1f}" y1="{top + ph}" x2="{xp:.1f}" y2="{top + ph + 5}" stroke="#111111" stroke-width="1"/>')
        parts.append(f'<text x="{xp:.1f}" y="{top + ph + 18}" text-anchor="middle" class="tick">{row["budget_seconds"]}s</text>')

    series = [
        ('knapsack_score', '', 'circle', '0/1 Knapsack (Optimal)'),
        ('ratio_greedy_score', '6,4', 'square', 'Ratio Greedy'),
        ('score_greedy_score', '2,3', 'triangle', 'Score Greedy'),
    ]
    for col, dash, marker, _ in series:
        pts = ' '.join(f'{x_pos(r["budget_seconds"]):.1f},{y_pos(r[col]):.1f}' for r in live_rows)
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ''
        parts.append(f'<polyline fill="none" stroke="#111111" stroke-width="1.8"{dash_attr} points="{pts}"/>')
        for r in live_rows:
            xp, yp = x_pos(r['budget_seconds']), y_pos(r[col])
            if marker == 'circle':
                parts.append(f'<circle cx="{xp:.1f}" cy="{yp:.1f}" r="3.6" fill="#111111"/>')
            elif marker == 'square':
                parts.append(f'<rect x="{xp-3.2:.1f}" y="{yp-3.2:.1f}" width="6.4" height="6.4" fill="#ffffff" stroke="#111111" stroke-width="1.3"/>')
            else:
                parts.append(f'<polygon points="{xp:.1f},{yp-4:.1f} {xp-3.8:.1f},{yp+3:.1f} {xp+3.8:.1f},{yp+3:.1f}" fill="#888888" stroke="#111111" stroke-width="1"/>')

    # Non-overlapping callout annotations with leader lines at W=5s (above-left) and W=6s (below-right)
    parts.append(f'<line x1="{x_pos(5):.1f}" y1="{y_pos(32.2) - 4:.1f}" x2="{x_pos(5) - 46:.1f}" y2="{y_pos(32.2) - 24:.1f}" stroke="#111111" stroke-width="0.9"/>')
    parts.append(f'<text x="{x_pos(5) - 48:.1f}" y="{y_pos(32.2) - 27:.1f}" text-anchor="end" class="annot">W=5s: +3.7 vs Score</text>')
    parts.append(f'<line x1="{x_pos(6) + 3:.1f}" y1="{y_pos(32.2) + 4:.1f}" x2="{x_pos(6) + 34:.1f}" y2="{y_pos(32.2) + 34:.1f}" stroke="#111111" stroke-width="0.9"/>')
    parts.append(f'<text x="{x_pos(6) + 38:.1f}" y="{y_pos(32.2) + 38:.1f}" text-anchor="start" class="annot">W=6s: +2.2 vs Ratio</text>')

    ly = h - 22
    lx = left + 35
    for _, dash, marker, label in series:
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ''
        parts.append(f'<line x1="{lx}" y1="{ly - 4}" x2="{lx + 24}" y2="{ly - 4}" stroke="#111111" stroke-width="1.8"{dash_attr}/>')
        if marker == 'circle':
            parts.append(f'<circle cx="{lx + 12}" cy="{ly - 4}" r="3.5" fill="#111111"/>')
        elif marker == 'square':
            parts.append(f'<rect x="{lx + 8.5}" y="{ly - 7.5}" width="7" height="7" fill="#ffffff" stroke="#111111" stroke-width="1.3"/>')
        else:
            parts.append(f'<polygon points="{lx+12},{ly-8} {lx+8},{ly} {lx+16},{ly}" fill="#888888" stroke="#111111" stroke-width="1"/>')
        parts.append(f'<text x="{lx + 30}" y="{ly}" class="legend">{label}</text>')
        lx += 190

    parts.append('</svg>\n')
    (FIGURES_DIR / 'fig_live_catalog_bw.svg').write_text('\n'.join(parts), encoding='utf-8')


def main():
    env = export_environment()
    live_rows = run_live_catalog_sweep()
    raw_rows = run_scalability_benchmark()
    _, overall_rows, stat_rows = summarize_and_test(raw_rows)
    generate_fig_optimality_bw(
        raw_rows, 'cvss_sum', 'fig_optimality_comparison_bw.svg',
        'CVSS-Sum Regime: Mean Risk Reduction (%) by Budget Ratio (n = 150 / ratio)'
    )
    generate_fig_optimality_bw(
        raw_rows, 'threat_informed', 'fig_threat_informed_comparison_bw.svg',
        'Threat-Informed (CVSS+EPSS+KEV+Exposure) Regime: Mean Risk Reduction (%)'
    )
    generate_fig_latency_bw(raw_rows)
    generate_fig_live_catalog_bw(live_rows)

    print(f"Environment: Python {env['python_version']} on {env['machine']} (seed={SEED}, {env['instances_per_mode']} instances/mode)")
    for mode in SCORING_MODES:
        print(f"\n=== Scoring Mode: {mode} ===")
        print(f"{'Method':<10} | {'Risk Red % (mean±SD)':>22} | {'Opt Gap %':>18} | {'KEV Cov %':>11} | {'Latency ms':>12}")
        print('-' * 86)
        for r in overall_rows:
            if r['scoring_mode'] != mode:
                continue
            print(
                f"{r['method']:<10} | "
                f"{r['risk_reduction_mean_pct']:>8.2f} ± {r['risk_reduction_sd_pct']:<8.2f} | "
                f"{r['optimality_gap_mean_pct']:>6.3f} ± {r['optimality_gap_sd_pct']:<6.3f} | "
                f"{r['kev_coverage_mean_pct']:>9.2f}% | "
                f"{r['latency_mean_ms']:>6.2f} ± {r['latency_sd_ms']:<4.2f}"
            )
        for s in stat_rows:
            if s['scoring_mode'] != mode:
                continue
            print(
                f"  {s['comparison']:<18}: wins={s['wins']}/{s['total_pairs']} (losses={s['losses']}) | "
                f"gain=+{s['mean_gain_risk_pct']:.2f}% | Wilcoxon z={s['wilcoxon_z']}, p={s['wilcoxon_p_value']}"
            )


if __name__ == '__main__':
    main()
