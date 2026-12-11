# Sentinel Local Console HTTP API Reference

The localhost web console (`src/sentinel/gui.py`, default `http://127.0.0.1:8765`) exposes a hardened JSON API. Every `GET` and `POST` validates the `Host` header (`127.0.0.1:<port>` or `localhost:<port>`); every `POST` additionally enforces same-origin (`Origin`) and a per-session CSRF token (`X-Console-Token`) verified via `hmac.compare_digest`.

## Endpoints

| Method | Path | Purpose | Security Controls |
|---|---|---|---|
| `GET` | `/api/state` | Returns configured target summary and session `csrf_token`. | `Host` allowlist, `Cache-Control: no-store` |
| `GET` | `/api/latest-inspection` | Returns the most recent saved inspection JSON record (or `null`). | Strict 32-hex ID validation |
| `GET` | `/api/inspections` | Lists up to 10 recent inspection runs (status, budget, score change, duration). | Strict 32-hex ID validation |
| `GET` | `/api/evidence?path=<rel>` | Returns raw JSON evidence under `results/inspections/` or `results/budget-comparisons/`. | `Path.resolve().is_relative_to(...)`, `.json` suffix check, 1 MB cap |
| `GET` | `/api/docs` | Returns `README.md` content. | Static path |
| `POST` | `/api/plan` | Computes offline `knapsack`, `score`, and `ratio` plans for `{ "budget": int, "method": str }`. | CSRF, `Origin`, 4 KB body cap, strict JSON type checks |
| `POST` | `/api/inspect` | Runs live Nmap + SSH inspection and saves a Knapsack plan for `{ "budget": int, "protected": [str] }`. | CSRF, `Origin`, exclusive `threading.Lock` (409 on conflict), rejects unknown fields |
| `POST` | `/api/apply-inspection` | Applies a saved `inspected` record `{ "id": "<32-hex>" }` and runs post-fix verification. | CSRF, `Origin`, `threading.Lock` + `fcntl.flock`, single-use record state check |
