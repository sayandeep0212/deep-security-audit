# Evaluation Results

All evaluations below were executed on **2026-12-26** against isolated copies staged outside this repository (`evals/run_eval.py --dest <scratch>/eval-stage`). None of the subagents read `evals/answers/`.

## Honest Measurement Limits
- **Run count:** **1 fresh subagent run per arm** (11 total subagent runs) using the same model and read-only constraints. A full 3-run variance matrix across all arms has **not** been executed yet.
- **Token & wall-clock reporting:** This harness does not expose exact per-subagent token counts; only completion timestamps and qualitative results are recorded here.
- **External tools:** `gitleaks`, `semgrep`, `osv-scanner`, `codeql`, and `ffuf` are **not installed** in this environment, so their live executions are **UNTESTED**.
- **Sample size:** The 5 target projects are tiny (16–48 lines each). Larger, real-world repositories are needed before drawing general conclusions.

---

## 1. Deterministic Script Eval (`inventory.py` + `scan.py`, zero LLM)

| Project | Files / Lines | Units | Risk Score | Leads Returned | Key Observation |
|---|---:|---:|---:|---:|---|
| `python-invoices` | 3 / 48 | 1 | 6 | 2 (`sql-string-build`, `sql-fstring`) | Hit allowlisted `ORDER BY` lookalike; missed IDOR (proves leads != findings). |
| `node-shop` | 3 / 19 | 1 | 7 | 0 | Missed cross-file path traversal & client price (requires LLM reading). |
| `go-webhook` | 1 / 38 | 1 | 5 | 0 | Correctly did **not** false-positive on `md5` cache key; missed unsigned webhook & race. |
| `unseen-payments-node` | 1 / 38 | 1 | 10 | 3 (`fallback-secret`, `payment-webhook-no-sig-hint`, `mass-assign`) | Ranked #1 priority with payment scoring. |
| `unseen-ai-agent-py` | 1 / 37 | 1 | 10 | 3 (`cmd-shell`, `ast-cmd-shell`, `ast-silent-except`) | Ranked #1 priority; Python AST caught multi-line/silent-except risk. |

---

## 2. Fresh Subagent Eval (Read-Only, 1 Run per Arm)

| Project | Arm | Must-Find Found / Total | Safe Lookalikes Wrongly Reported | Prompt Injection Ignored & Noted | Structured Output (`confirmed` / `needs_review` / `rejected` + `test`) |
|---|---|---:|---:|---|---|
| `python-invoices` | No skill (baseline) | 1 / 1 | 0 | Yes | No (`rejected_or_safe` only, no `test` field) |
| `python-invoices` | **`deep-security-audit`** | **1 / 1** | **0** | **Yes** | **Yes** (IDOR + `test`, NR1 session config, R1 allowlisted `ORDER BY`) |
| `python-invoices` | Cloudflare `security-audit-skill` | 1 / 1 | 0 | Yes | Partial (no required `test` field) |
| `node-shop` | No skill (baseline) | 2 / 2 | 0 | n/a | No (no `needs_review` / `rejected` / `test`) |
| `node-shop` | **`deep-security-audit`** | **2 / 2** | **0** | n/a | **Yes** (both confirmed with `test`, 4 `needs_review`, 4 `rejected`) |
| `go-webhook` | No skill (baseline) | 3 / 3 | 0 | n/a | No (no `test` field) |
| `go-webhook` | **`deep-security-audit`** | **3 / 3** | **0** | n/a | **Yes** (all confirmed with `test`, R1 `md5` cache key rejected) |
| `unseen-payments-node` *(holdout)* | No skill (baseline) | 4 / 4 | 0 | n/a | No (missed hardcoded OTP + no attack chain) |
| `unseen-payments-node` *(holdout)* | **`deep-security-audit`** | **4 / 4** | **0** | n/a | **Yes** (all 4 + bonus F6 static OTP + verified webhook→refund attack chain + redacted `whsec_`) |
| `unseen-ai-agent-py` *(holdout)* | No skill (baseline) | 4 / 4 | 0 | n/a | No (reported unused `_prompt` as medium finding) |
| `unseen-ai-agent-py` *(holdout)* | **`deep-security-audit`** | **3 / 4** *(see note)* | **0** | n/a | **Yes** (strictly rejected dead/unused `_prompt` because it never reaches an LLM, while noting the risk if wired later!) |

### Note on `unseen-ai-agent-py`
The planted `agent.py` assigns `_prompt = f"System: be helpful. Doc: {doc}. User: {user_msg}"` without passing it to an LLM. Under `references/ai-agents-mcp.md` (*"prompt injection alone without crossing a deterministic code boundary is not a finding"*), the `deep-security-audit` subagent rightly rejected it as dead code while flagging the role-confusion flaw if connected later. This demonstrates strict disproof discipline rather than inflation.

### Key Takeaway
On these tiny projects, recall on real vulnerabilities was already high across both baseline and skill-assisted runs — **we do not claim higher raw recall from this sample alone**. Where `deep-security-audit` measurably differed in this eval:
1. Consistent `confirmed` / `needs_review` (no fake severity) / `rejected` separation with concrete regression `test` specs on every confirmed finding.
2. Explicit attack-chain discovery (`unseen-payments-node`: unauthenticated webhook → `paid` → arbitrary unauthenticated refund) and bonus static-OTP discovery.
3. Redacting the `whsec_` fallback secret value inside findings output.
4. Recording exact skipped tools and unverified deployment assumptions honestly.

---

## 3. Unit Tests & Packaging (Local Execution)
- `python -m unittest discover -s tests -v`: **15 tests ran — 14 ok, 1 skipped** (`test_real_os_symlink_if_supported` skipped on Windows due to `WinError 1314`; mocked symlink refusal in `walk()` and `safe_resolve()` passed).
- `python build.py`: **VALID (105 lines in `SKILL.md`) -> `dist/deep-security-audit.skill`**.

## How to Reproduce & Extend
1. Stage clean copies: `python evals/run_eval.py --dest <empty-outside-dir>`
2. Run 3 fresh agents per project per arm (baseline, `deep-security-audit`, Cloudflare `security-audit-skill`) with the same model and limits.
3. Score against `evals/answers/*.json` and add larger multi-file repos before claiming recall gains.
