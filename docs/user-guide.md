# Sentinel User & Reproducibility Guide

## 1. Offline Verification & Benchmarks (No VM Required)

Run the full automated test suite (39 unit tests) and reproduce all benchmark CSV tables and grayscale SVG figures:

```sh
python3 -B -m unittest discover -s tests -v
python3 -B benchmarks/run_benchmarks.py
```

Or via Docker (Ubuntu 24.04 LTS container):

```sh
docker build -f docker/Dockerfile -t sentinel-remediation:1.0.0 .
docker compose -f docker/docker-compose.yml run --rm --no-build sentinel-repro
```

## 2. Live Ubuntu 24.04 VM Inspection & Remediation

1. Copy `config.example.json` to `config.json` and set your isolated private VM IPv4 address and SSH user.
2. Start a shared OpenSSH `ControlMaster` session:
   ```sh
   rm -f ~/.ssh/ceng374-*
   ssh -fMN -o ControlMaster=yes -o ControlPersist=30m -o 'ControlPath=~/.ssh/ceng374-%C' <user>@<vm-ip>
   ```
3. Reset the lab baseline and launch the console:
   ```sh
   python3 reset_lab_baseline.py --mode all
   python3 gui.py
   ```
4. Open `http://127.0.0.1:8765`, inspect with a 6-second maintenance budget, review the 0/1 Knapsack vs. Greedy comparison, and click **Apply selected updates and recheck**.

## 3. Running `n = 10` Live VM Benchmark Trials

With the VM running and `ControlMaster` active:

```sh
python3 benchmarks/run_live_vm_benchmark.py --warmup 1 --runs 10 --budget 6
```

Results are saved to `benchmarks/results/live_vm_runs.csv` (or `live_vm_runs_w<budget>.csv`) with per-control timing and `mean ± SD` summary statistics.
