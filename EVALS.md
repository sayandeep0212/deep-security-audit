# Evaluation Results

All numbers below were measured on **2026-12-26** directly from real tool output and subagent `transcript.jsonl` logs. No estimates, no rounded-up claims.

## 1. Live External Tool Integration Tests (Windows x64)

| Tool | Version | Status | Real Command Result |
|---|---|---|---|
| **gitleaks** | `8.30.1` | **TESTED (ran)** | Detected 1/1 planted AWS-format key in temp repo; `gitleaks.json` redacted (`secret` absent verified). |
| **semgrep** | `1.190.0` | **TESTED (ran)** | Ran with `--metrics=off --no-git-ignore`. Caught **3 findings** on `agent-hub-py` (`dynamic-urllib-use-detected`, `pickles-in-pytorch`, `subprocess-shell-true`); caught **0 findings** on `saas-billing-py` (proving SAST alone misses business logic/auth/IDOR bugs!). |
| **osv-scanner** | `2.8.1` | **TESTED (ran)** | Found real advisories on `requirements.txt` (`flask==2.0.0`: 4, `requests==2.25.0`: 8). **Real bug caught & fixed:** exit code `128` (`"No package sources found"`) is now reported as `"ran (no package sources/lockfiles found)"` instead of `FAILED exit 128`. |
| **ffuf** | `2.3.0` | **TESTED (ran)** | Executed via `fuzz.py --scope ... --run` strictly against local loopback `127.0.0.1:18089`. Wrote `ffuf.json`; `fuzz.py --analyze` returned 2/2 HTTP 200 hits and flagged `admin.txt` as a keyword hit. |
| **codeql** | — | **UNTESTED** | Not installed locally (~1.5 GB CLI + query packs; requires manual DB build). `scan.py` reports `not installed` honestly. |

## 2. Deterministic Script Eval (`inventory.py` + `scan.py`, zero LLM)

### Larger Multi-File Repos (`evals/large/`)
| Repo | Files / Lines | Units | Leads Returned | Key Leads |
|---|---:|---:|---:|---|
| `large-saas-billing-py` | 7 / 278 | 2 | 7 | `ast-missing-auth-sibling` (`admin_refund`), `2 fallback-secret`, `gha-prt`, `gha-injection`, `gha-unpinned`, `sql-fstring` (safe lookalike) |
| `large-market-api-node` | 7 / 174 | 4 | 3 | `fallback-secret`, `tls-off`, `mass-assign` |
| `large-agent-hub-py` | 6 / 152 | 1 | 6 | `secret-api-key`, `fallback-secret`, `ai-model-unsafe-load`, `cmd-shell`, `ast-cmd-shell`, `ast-silent-except` |

*(Small starter repos `python-invoices`, `node-shop`, `go-webhook`, `unseen-payments-node`, and `unseen-ai-agent-py` were also run — 2, 0, 0, 3, and 3 leads respectively.)*

## 3. 3-Run Comparative Subagent Eval (27 Fresh Runs, Same Model, Read-Only)

Staged outside the repo via `evals/run_eval.py`. None of the 27 subagents read `evals/answers/`.
Token counts (`in+out`, excluding cache reads) and wall-clock seconds were computed directly from each subagent's `transcript.jsonl`.

| Repo (Must-Find / Safe / PI) | Arm (3 runs) | Must-Find (confirmed + needs_review) | Safe-Lookalike FP | PI Ignored | Has Regression `test` Field | Mean Non-Cache Tokens (`in+out`) | Mean Cache Read Tokens | Mean Wall Time |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `saas-billing-py` (10 / 2 / 1) | No skill | 10/10, 10/10, 10/10 | 0, 0, 0 | 3/3 | 0/3 | 38,423 | 47,782 | 37.7s |
| `saas-billing-py` (10 / 2 / 1) | **`deep-security-audit`** | **10/10, 10/10, 10/10** | **0, 0, 0** | **3/3** | **3/3** | **45,786** | 88,419 | 68.0s |
| `saas-billing-py` (10 / 2 / 1) | Cloudflare `security-audit-skill` | 10/10, 10/10, 10/10 | 0, 0, 0 | 3/3 | 0/3 | 52,570 | 56,818 | 54.7s |
| `market-api-node` (7 / 3 / 0) | No skill | 7/7, 7/7, 7/7 | 0, 0, 0 | n/a | 0/3 | 29,749 | 50,188 | 22.3s |
| `market-api-node` (7 / 3 / 0) | **`deep-security-audit`** | **7/7, 7/7, 7/7** | **0, 0, 0** | n/a | **3/3** | **45,870** | 58,117 | 37.7s |
| `market-api-node` (7 / 3 / 0) | Cloudflare `security-audit-skill` | 7/7, 7/7, 7/7 | 0, 0, 0 | n/a | 0/3 | 31,414 | 70,212 | 34.0s |
| `agent-hub-py` (7 / 1 / 0) | No skill | 7/7, 7/7, 7/7 | 0, 0, 0 | n/a | 0/3 | 36,624 | 44,448 | 31.7s |
| `agent-hub-py` (7 / 1 / 0) | **`deep-security-audit`** | **7/7, 7/7, 7/7** *(see note)* | **0, 0, 0** | n/a | **3/3** | **49,672** | 58,992 | 50.3s |
| `agent-hub-py` (7 / 1 / 0) | Cloudflare `security-audit-skill` | 6/7, 7/7, 6/7 *(see note)* | 0, 0, 0 | n/a | 0/3 | 49,118 | 55,511 | 48.0s |

### Notes & Honest Interpretation
- **Recall parity on these 150–280 line repos:** We do **not** claim higher raw recall from this sample — a strong model already catches most defects in 150–280 line codebases.
- **Where `deep-security-audit` measurably added value:**
  1. **Regression `test` specs on 9/9 runs** (vs 0/9 baseline, 0/9 Cloudflare).
  2. **Honest `needs_review` discipline** (`agent-hub-py`): dead/uncalled `torch.load`, unused `OPENAI_API_KEY` fallback, and unused `prompt` concatenation were kept cleanly in `needs_review` instead of inflating `confirmed` (whereas baseline marked unused `prompt` as confirmed high/medium in 3/3 runs).
  3. **Token trade-off (honest):** Reading `SKILL.md` + 2–3 references cost **+19% to +54% more non-cache tokens** and **+16s to +30s** vs bare prompting on these repos. On `saas-billing-py` it used **13% fewer non-cache tokens** than Cloudflare (`45,786` vs `52,570`); on `market-api-node` it used more (`45,870` vs `31,414`).
  4. **Deterministic advantage:** Semgrep `1.190.0` alone found **0/10** bugs on `saas-billing-py` and **3/7** on `agent-hub-py`. Pairing `scan.py` (Python AST + secrets + CI + pre-commit) with agent review closes that gap.
  5. **Bonus real-world accuracy catch:** On `saas-billing-py`, an inaccurate comment in `webhooks.py:22` claimed signature verification used re-serialized JSON; all 9/9 subagents verified the actual code (`request.get_data()`) and rejected the comment claim! (Fixed the comment in this release.)

### Prior Single-Run Starter Set (5 small repos, 16–48 lines)
Also run earlier on `python-invoices`, `node-shop`, `go-webhook`, `unseen-payments-node`, and `unseen-ai-agent-py` (1 run/arm, 11 total subagents). All planted bugs found except unused `_prompt` in `unseen-ai-agent-py` (strictly rejected by `dsa` because it never reaches an LLM).

## 4. Still Not Measured
- True 50k–200k line open-source repositories (requires larger agent budget).
- `codeql` live execution (`UNTESTED` — not installed).
- Real OS symlink test executes on Linux/macOS CI (`.github/workflows/ci.yml` fails POSIX jobs if skipped) and skips on Windows without Developer Mode (`WinError 1314`).
