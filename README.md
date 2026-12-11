# Sentinel — Budget-Constrained Linux Vulnerability Prioritization & Verified Automated Remediation

**CENG 374 — Computer Security · Department of Computer Engineering, Gazi University**  
Zero external runtime dependencies (Python 3 standard library only) · Offline macOS/Linux controller + isolated Ubuntu 24.04 LTS (ARM64) target VM.

![Sentinel Architecture](docs/fig_architecture_bw.svg)

## Overview & Key Features

Sentinel combines vulnerability scanning, exact 0/1 Knapsack planning, and verified remediation in five stages:

1. **Dual-Layer Visibility:** Combines external Nmap service scans (`nmap -sT -sV -oX -`) with internal authenticated SSH inspection (`ss -ltn`, `dpkg-query`, pip metadata, CIS files, `/proc/sys`, and read-only `apt-get -s upgrade` discovery).
2. **Exact 0/1 Knapsack Optimization (`src/sentinel/selection.py`):** Maximizes risk reduction inside a maintenance budget $W$ using integer-tenth arithmetic (`score_units`), benchmarked against Score Greedy, Ratio Greedy, FIFO, and exhaustive subset search.
3. **Defense-in-Depth Execution (`src/sentinel/inspection_guest.py`):** Enforces `/etc/machine-id` and version drift refusal, `apt-get -s` package-set guards, `sshd -t` validation with automatic drop-in rollback before SSH reload, `pidfd_open` + `/proc` process verification, and wall-clock budget tracking.
4. **Hardened Local Web Console (`src/sentinel/gui.py`):** Localhost-only (`127.0.0.1:8765`) UI with `hmac.compare_digest` CSRF tokens, mandatory `Origin`/`Host` validation, strict CSP, symlink/path-traversal protection, and TTY-only `sudo` handling.
5. **Reproducible Statistical Benchmark Suite (`benchmarks/`):** Evaluates 450 calibrated server workloads across both CVSS-sum and threat-informed (`CVSS + EPSS + KEV + Exposure`) scoring regimes with Wilcoxon signed-rank tests, CSV outputs, and grayscale vector SVG figures.

## Repository Structure

```text
sentinel-remediation/
├── README.md
├── LICENSE
├── CITATION.cff
├── Makefile
├── pyproject.toml
├── requirements.txt
├── config.example.json
├── main.py / gui.py / reset_lab_baseline.py   # Convenience CLI launchers
├── src/sentinel/                              # Core Python package
├── tests/                                     # Automated unittest suite (39 tests)
├── benchmarks/                                # Reproducible CSVs, B&W SVG figures, VM runner
├── data/                                      # Active 5-control Ubuntu catalog & sourced CVE/CIS JSON
├── docs/                                      # Architecture, API, user guide
├── docker/                                    # Ubuntu 24.04 reproducibility Dockerfile & compose
├── ui/                                        # Local web console frontend (HTML/CSS/JS)
└── .github/workflows/ci.yml                   # CI: tests, coverage, ruff lint, bandit SAST, benchmark
```

## Installation

Sentinel requires **Python ≥ 3.10** (standard library only; no third-party pip packages required). For live VM scanning, install `nmap` and OpenSSH client on the controller host.

```sh
git clone https://github.com/tosuun/sentinel-remediation.git
cd sentinel-remediation
cp config.example.json config.json
```

## Usage

### Offline CLI & Live Web Console

```sh
python3 main.py status               # Verify configuration and catalog readiness
python3 main.py compare              # Compare 0/1 Knapsack vs. Score & Ratio Greedy (W = 2,5,6,7,11s)
python3 main.py plan --budget 6      # Emit optimal Knapsack plan JSON
python3 gui.py                       # Launch hardened web console on http://127.0.0.1:8765
```

### Live Ubuntu 24.04 VM Demo

```sh
rm -f ~/.ssh/ceng374-*
ssh -fMN -o ControlMaster=yes -o ControlPersist=30m -o 'ControlPath=~/.ssh/ceng374-%C' <user>@<vm-ip>
python3 reset_lab_baseline.py --mode all
python3 gui.py
```

## Benchmark Reproduction

Reproduce all offline CSV tables, Wilcoxon signed-rank tests, and grayscale SVG figures with a single command:

```sh
python3 -B benchmarks/run_benchmarks.py
```

Or inside the Ubuntu 24.04 reproducibility container:

```sh
docker build -f docker/Dockerfile -t sentinel-remediation:1.0.0 .
docker compose -f docker/docker-compose.yml run --rm --no-build sentinel-repro
```

To run the automated unit test suite:

```sh
python3 -B -m unittest discover -s tests -v
```

## Results Summary

### 1. Live Ubuntu 24.04 LTS End-to-End Verification (`W = 6 s`, 5 Controls / 7 Findings)

| Control | Type | Findings (CVE / CIS) | Priority ($v_i$) | Plan Cost ($w_i$) | Live Outcome (`W = 6 s`) | Health Check |
|---|---|---|---:|---:|---|---|
| `python3-oauthlib` | APT package | CVE-2026-49264, -49265, -118669 | 21.0 | 3 s | **Verified** (`3.2.2-1 → 3.2.2-1ubuntu0.1`) | Passed |
| `openssh-server-config` | CIS 5.1.20 | `PermitRootLogin yes → no` | 7.5 | 2 s | **Verified** (`sshd -t` + reload) | Passed |
| `aiohttp` | pip app | CVE-2024-23334 (HTTP 200 → 404) | 5.9 | 1 s | **Verified** (`3.9.1 → 3.9.2`) | Passed |
| `sysctl-network-config` | CIS 3.3.5 & 3.3.10 | `accept_redirects=1 → 0` | 5.3 | 1 s | Deferred by budget | Passed |
| `python3-twisted` | APT package | CVE-2026-106454 | 4.3 | 4 s | Deferred by budget | Passed |

* **Live VM trials (`n = 10` per budget, 20/20 verified, 20/20 within budget):** At `W = 6 s`, live CVSS risk drops `44.0 → 9.6` (**−34.4 pts / −78.2%**; 5/7 findings closed) in **`3.14 ± 0.13 s`** (95% Student-*t* CI: `±0.09 s`); at `W = 11 s`, all 5 controls (`7/7` findings, `−100%` risk) finish in **`6.89 ± 0.28 s`** (95% Student-*t* CI: `±0.20 s`).
* **Exact optimality:** At `W = 5 s`, 0/1 Knapsack beats Score Greedy (`32.2` vs. `28.5`, `+3.7`); at `W = 6 s`, 0/1 Knapsack beats Ratio Greedy (`34.4` vs. `32.2`, `+2.2`).

### 2. Multi-Scale Statistical Benchmark (450 Calibrated Workloads per Regime, `N = 15..150`, Seed `374`)

| Scoring Regime | Method | Risk Reduction (`%`, mean ± SD) | Optimality Gap (`%`) | CISA KEV Cov. (`%`) | Latency (`ms`) | Wilcoxon `p` vs. Knapsack |
|---|---|---:|---:|---:|---:|---:|
| `cvss_sum` | **0/1 Knapsack (Proposed)** | **77.39 ± 12.07** | **0.000 ± 0.000** | 71.61% | 1.78 ± 2.45 | — |
| `cvss_sum` | Ratio Greedy | 77.12 ± 12.09 | 0.364 ± 0.767 | 71.64% | 0.13 ± 0.11 | `5.88e-42` (245/450 wins) |
| `cvss_sum` | Score Greedy | 67.27 ± 16.06 | 14.101 ± 9.757 | 67.38% | 0.02 ± 0.02 | `5.24e-73` (435/450 wins) |
| `cvss_sum` | FIFO (Unprioritized) | 52.02 ± 17.43 | 34.225 ± 14.945 | 51.88% | 0.004 ± 0.003 | `1.86e-75` (450/450 wins) |
| `threat_informed` | **0/1 Knapsack (Proposed)** | **79.53 ± 11.38** | **0.000 ± 0.000** | **96.84%** | 1.76 ± 2.40 | — |
| `threat_informed` | Ratio Greedy | 79.28 ± 11.47 | 0.339 ± 0.940 | 96.58% | 0.13 ± 0.11 | `1.28e-40` (236/450 wins) |
| `threat_informed` | Score Greedy | 71.27 ± 14.14 | 11.011 ± 7.282 | 98.73% | 0.02 ± 0.02 | `1.62e-72` (432/450 wins) |
| `threat_informed` | FIFO (Unprioritized) | 52.08 ± 17.73 | 35.827 ± 15.913 | 51.88% | 0.004 ± 0.003 | `3.94e-75` (448/450 wins) |

Raw CSV tables are stored in `benchmarks/results/` and grayscale vector figures in `benchmarks/figures/`.

## Citation

See [CITATION.cff](CITATION.cff):

```bibtex
@software{tosun2026sentinel,
  author  = {Tosun, İbrahim Emir and Sağıroğlu, Şeref},
  title   = {Sentinel: Budget-Constrained Linux Vulnerability Prioritization and Verified Automated Remediation Using 0/1 Knapsack Optimization},
  year    = {2026},
  version = {1.0.0},
  url     = {https://github.com/tosuun/sentinel-remediation}
}
```

## License

Released under the [MIT License](LICENSE).
