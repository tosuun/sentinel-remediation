"""Run repeatable live Ubuntu 24.04 VM benchmarks (warm-up + n runs) with a single sudo prompt.

Executes the guest benchmark loop inside one `sudo /usr/bin/python3` invocation over
`ssh -tt` so Ubuntu's sudo timestamp cannot expire mid-run. Restores non-root ownership
and restarts the aiohttp lab service as the configured SSH user upon completion.

Example:
    rm -f ~/.ssh/ceng374-*
    ssh -fMN -o ControlMaster=yes -o ControlPersist=30m -o 'ControlPath=~/.ssh/ceng374-%C' <user>@<vm-ip>
    python3 -B benchmarks/run_live_vm_benchmark.py --warmup 1 --runs 10 --budget 6
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'src'
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sentinel import inspection  # noqa: E402
from sentinel.project import plan_updates  # noqa: E402
from sentinel.reset_lab_baseline import REMOTE_SCRIPT  # noqa: E402

if str(ROOT / 'benchmarks') not in sys.path:
    sys.path.insert(0, str(ROOT / 'benchmarks'))

from run_benchmarks import t_critical_95  # noqa: E402

RESULTS_DIR = ROOT / 'benchmarks' / 'results'

GUEST_LOOP_RUNNER = r"""
import json, os, pwd, shlex, signal, subprocess, sys, time
from pathlib import Path

payload = json.loads(sys.argv[1])
ssh_user = payload['ssh_user']
pw = pwd.getpwnam(ssh_user)
os.environ['HOME'] = pw.pw_dir

guest_code = payload['guest_code']
reset_script = payload['reset_script']
catalog_specs = payload['catalog']
selected = payload['selected']
budget = payload['budget']
warmup = payload['warmup']
runs = payload['runs']

ns = {'__name__': 'inspection_guest_embedded'}
exec(compile(guest_code, 'inspection_guest.py', 'exec'), ns)  # nosec B102
guest_main = ns['main']

def run_cycle(label):
    reset_proc = subprocess.run(
        ['bash', '-s', '--', 'all'],
        input=reset_script,
        text=True,
        capture_output=True,
        check=False,
    )
    if reset_proc.returncode != 0:
        raise RuntimeError((reset_proc.stderr or reset_proc.stdout or 'Reset failed').strip()[-800:])

    t_inspect0 = time.monotonic()
    before = guest_main({'catalog': catalog_specs})
    guest_inspect_s = time.monotonic() - t_inspect0

    apply_spec = {
        'selected': selected,
        'budget': budget,
        'machine': before['machine'],
        'versions': {p: row['version'] for p, row in before['packages'].items()},
        'catalog': catalog_specs,
    }
    outcome = guest_main(apply_spec)

    t_recheck0 = time.monotonic()
    after = guest_main({'catalog': catalog_specs})
    guest_recheck_s = time.monotonic() - t_recheck0

    verified_pkgs = {s['package'] for s in outcome.get('steps', []) if s.get('status') == 'verified'}
    all_ok = (
        set(selected) == verified_pkgs
        and all(after['packages'][p]['status'] == 'patched' and after['packages'][p]['function_ok'] for p in selected)
    )
    step_times = {s['package']: round(s.get('seconds', 0.0), 4) for s in outcome.get('steps', [])}
    failed_reasons = [f"{s['package']}: {s.get('reason')}" for s in outcome.get('steps', []) if s.get('status') != 'verified']
    row = {
        'run_id': label,
        'budget_seconds': budget,
        'status': 'verified' if all_ok else 'failed',
        'within_budget': outcome['seconds'] <= budget,
        'guest_inspect_seconds': round(guest_inspect_s, 4),
        'total_remediation_seconds': round(outcome['seconds'], 4),
        'guest_recheck_seconds': round(guest_recheck_s, 4),
        'oauthlib_seconds': step_times.get('python3-oauthlib', ''),
        'aiohttp_seconds': step_times.get('aiohttp', ''),
        'ssh_config_seconds': step_times.get('openssh-server-config', ''),
        'sysctl_config_seconds': step_times.get('sysctl-network-config', ''),
        'twisted_seconds': step_times.get('python3-twisted', ''),
        'health_passed': sum(1 for row in after['packages'].values() if row.get('function_ok')),
        'health_total': len(after['packages']),
        'hostname': before['hostname'],
        'release': before['release'],
        'tcp_listeners': before['tcp_listeners'],
    }
    extra = f" ERR={'; '.join(failed_reasons)}" if failed_reasons else ''
    print(
        f"  [{label}] status={row['status']} remediate={row['total_remediation_seconds']}s "
        f"(oauthlib={row['oauthlib_seconds']}s, aiohttp={row['aiohttp_seconds']}s, "
        f"ssh={row['ssh_config_seconds']}s, sysctl={row['sysctl_config_seconds']}s, twisted={row['twisted_seconds']}s){extra}",
        file=sys.stderr,
        flush=True,
    )
    return row

def restore_user_lab():
    lab = Path(pw.pw_dir) / 'security-lab/aiohttp-demo'
    if not lab.is_dir():
        return
    # Stop any root-owned server.py, restore file ownership to ssh_user, and restart as ssh_user.
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / 'cwd').resolve() == lab.resolve():
                argv = (entry / 'cmdline').read_bytes().split(b'\x00')
                if len(argv) >= 2 and argv[1] == b'server.py':
                    os.kill(int(entry.name), signal.SIGTERM)
        except OSError:
            continue
    time.sleep(0.4)
    subprocess.run(['chown', '-R', f'{ssh_user}:{ssh_user}', str(lab)], check=False)
    py = lab / '.venv/bin/python'
    if py.is_file():
        subprocess.run(
            ['sudo', '-u', ssh_user, 'sh', '-c',
             f'cd {shlex.quote(str(lab))} && nohup {shlex.quote(str(py))} server.py >> server.log 2>&1 </dev/null & echo $! > server.pid'],
            check=False,
        )

try:
    for w in range(1, warmup + 1):
        run_cycle(f'warmup-{w}')
    rows = [run_cycle(str(i)) for i in range(1, runs + 1)]
finally:
    restore_user_lab()

print(json.dumps({'rows': rows}))
"""


def mean_sd_ci95(values: list[float]) -> tuple[float, float, float]:
    n = len(values)
    mean = statistics.mean(values)
    sd = statistics.stdev(values) if n > 1 else 0.0
    ci95 = t_critical_95(n - 1) * sd / math.sqrt(n) if n > 1 else 0.0
    return mean, sd, ci95


def main():
    parser = argparse.ArgumentParser(description='Run live Ubuntu 24.04 VM benchmark cycles with a single sudo prompt.')
    parser.add_argument('--runs', type=int, default=10, help='Number of measured runs (default: 10).')
    parser.add_argument('--warmup', type=int, default=1, help='Number of warm-up runs (default: 1).')
    parser.add_argument('--budget', type=int, default=6, help='Maintenance budget in seconds (default: 6).')
    parser.add_argument('--out', default=None, help='Optional output CSV filename inside benchmarks/results/.')
    args = parser.parse_args()

    target = inspection.target_config(ROOT)
    items = inspection.catalog(ROOT)
    planned = plan_updates({'budget': args.budget, 'method': 'knapsack'}, ROOT)
    selected = [p for p, row in items.items() if row['id'] in planned['plan']['selected_actions']]
    catalog_specs = {p: {k: row[k] for k in ('baseline', 'fixed', 'cost')} for p, row in items.items()}

    payload = {
        'ssh_user': target['ssh_user'],
        'guest_code': inspection.GUEST_WORKER.read_text(encoding='utf-8'),
        'reset_script': REMOTE_SCRIPT,
        'catalog': catalog_specs,
        'selected': selected,
        'budget': args.budget,
        'warmup': args.warmup,
        'runs': args.runs,
    }

    ssh = inspection.ssh_command(target)
    remote_out = inspection.checked(ssh + ['mktemp "$HOME/.ceng374-bench.XXXXXXXXXX"']).strip()
    if '..' in remote_out or not re.fullmatch(r'/[A-Za-z0-9_./-]+/\.ceng374-bench\.[A-Za-z0-9]+', remote_out):
        raise ValueError('Could not allocate remote benchmark report path.')

    remote_cmd = shlex.join(['sudo', '/usr/bin/python3', '-c', GUEST_LOOP_RUNNER, json.dumps(payload)])
    print(f'Starting {args.warmup} warm-up + {args.runs} measured runs on {target["host"]} (budget={args.budget}s, controls={selected})', flush=True)
    print('Enter your Ubuntu sudo password ONCE if prompted:', flush=True)

    try:
        proc = subprocess.run(
            [ssh[0], '-tt', *ssh[1:], remote_cmd + ' > ' + shlex.quote(remote_out)],
            check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(proc.returncode)
        data = json.loads(inspection.checked(ssh + ['cat -- ' + shlex.quote(remote_out)]))
    finally:
        subprocess.run(ssh + ['rm -f -- ' + shlex.quote(remote_out)], capture_output=True, timeout=10, check=False)

    rows = data['rows']
    listeners = rows[0].pop('tcp_listeners', []) if rows else []
    for r in rows[1:]:
        r.pop('tcp_listeners', None)

    print(f'Measuring external Mac -> Ubuntu Nmap scan latency ({args.runs} runs)...', flush=True)
    for r in rows:
        t0 = time.monotonic()
        inspection.services(target, listeners)
        r['nmap_scan_seconds'] = round(time.monotonic() - t0, 4)
        r['end_to_end_seconds'] = round(
            r['nmap_scan_seconds'] + r['guest_inspect_seconds'] + r['total_remediation_seconds'] + r['guest_recheck_seconds'],
            4,
        )

    out_name = args.out or (f'live_vm_runs_w{args.budget}.csv' if args.budget != 6 else 'live_vm_runs.csv')
    out_path = RESULTS_DIR / out_name
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f'\n=== Live Ubuntu 24.04 Summary ({args.runs} runs, budget={args.budget}s) ===')
    verified_cnt = sum(1 for r in rows if r['status'] == 'verified')
    within_cnt = sum(1 for r in rows if r['within_budget'])
    print(f'  Verified: {verified_cnt}/{args.runs} | Within budget: {within_cnt}/{args.runs}')
    for col, label in (
        ('total_remediation_seconds', 'Total remediation'),
        ('oauthlib_seconds', 'python3-oauthlib (APT)'),
        ('aiohttp_seconds', 'aiohttp (pip + restart)'),
        ('ssh_config_seconds', 'openssh-server-config (CIS)'),
        ('sysctl_config_seconds', 'sysctl-network-config (CIS)'),
        ('twisted_seconds', 'python3-twisted (APT)'),
        ('nmap_scan_seconds', 'External Nmap scan'),
        ('end_to_end_seconds', 'Guest cycle + 1x Nmap'),
    ):
        vals = [float(r[col]) for r in rows if r.get(col) not in ('', None)]
        if vals:
            m, sd, ci = mean_sd_ci95(vals)
            print(f'  {label:<30}: {m:.4f} ± {sd:.4f} s (95% CI: ±{ci:.4f} s)')
    print(f'  Saved CSV: {out_path.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
