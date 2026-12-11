# Sentinel System Architecture & STRIDE Threat Model

![Sentinel Overall Architecture](fig_architecture_bw.svg)

## 1. Five-Stage Closed-Loop Pipeline

1. **Dual-Layer Scan (`inspection.py` + `inspection_guest.py`):** Combines external Nmap TCP service detection (`nmap -sT -sV -oX -`) from the controller host with authenticated internal inspection over a shared OpenSSH `ControlMaster` tunnel (`ss -ltn`, `dpkg-query`, pip metadata, CIS configuration parsing, `/proc/sys`, and read-only `apt-get -s upgrade` security discovery).
2. **Risk Analysis (`project.py`, `data/candidates.json`):** Maps observed states to verified CVE/CIS findings, flags unexpected intermediate versions as `review`, and separates system-wide pending security updates into manual review versus the verified automation allowlist.
3. **Budget-Constrained Optimization (`selection.py`):** Solves exact 0/1 Knapsack dynamic programming in integer tenths (`score_units`) and compares against Score Greedy, Ratio Greedy, and exhaustive subset enumeration (`n <= 20`).
4. **Guarded Remediation (`inspection_guest.py`):** Enforces pre-apply identity and version drift refusal, APT simulation checks (`apt-get -s`), `sshd -t` validation before reload, Linux `pidfd_open` + `/proc` process verification for service restart, and wall-clock budget gating.
5. **Post-Remediation Recheck & Audit (`inspection.py`):** Performs a full second snapshot, compares before/after CVSS scores and resolved CVE sets, confirms all functional health checks passed, and persists an atomic JSON audit report.

## 2. STRIDE Threat Model Summary

| Threat (STRIDE) | Asset | Attack Vector | Countermeasure in Sentinel |
|---|---|---|---|
| **Spoofing** | Target Ubuntu VM | Rogue host / IP reassignment on lab subnet | `StrictHostKeyChecking=yes` + `/etc/machine-id` check before and after remediation |
| **Tampering** | Packages, CIS files, Web UI | TOCTOU version drift, rogue APT dependency, cross-site POST | Version drift abort, `apt-get -s` package-set check, `hmac.compare_digest` CSRF + `Origin`/`Host` validation, `fcntl.flock` |
| **Repudiation** | Remediation history | Unrecorded or disputed changes | Atomic JSON audit records (`os.replace`) with UTC timestamps, before/after states, and step durations |
| **Information Disclosure** | Host filesystem, `sudo` password | Path traversal / symlink escape in `/api/evidence`; credentials in HTTP/JSON | `Path.resolve().is_relative_to(...)` allowlist; `sudo` prompt restricted strictly to local controller TTY |
| **Denial of Service** | SSH access, lab app, maintenance SLA | Invalid `sshd_config`, killing wrong PID, overrun maintenance window | `sshd -t` before `systemctl reload ssh`, `pidfd_open` + `/proc/<pid>/cmdline` check, remaining-budget deferral |
| **Elevation of Privilege** | Controller & Guest root shell | Command injection via host/package strings | Shell-free `subprocess.run` argument lists + `shlex.join`; client-side allowlisted `sudo -n` commands (recommended to pair with `/etc/sudoers.d/` in production) |
