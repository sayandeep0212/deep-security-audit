# deep-security-audit

An agent skill for **fast, zero-dependency, evidence-based security reviews** — it tries to disprove every bug before reporting it and tells you plainly what was **not** checked.

Zero runtime dependencies (Python 3.9+ standard library only). Plain-English reports. Honest numbers in [EVALS.md](EVALS.md).

> **Honest note:** No skill, scanner, or audit guarantees immunity from every cyber attack. `deep-security-audit` gives repeatable, evidence-based checks across web/API/auth, payments/gateways, AI-generated code/MCP, CI/supply chain/cloud, secrets/git history, native/crypto/smart contracts, and code quality — with explicit gaps whenever a tool is missing, skipped, or outside repo visibility.

---

## Why Developers Choose `deep-security-audit`

Most security skills force a bad trade-off: either a huge multi-hour enterprise workflow (50–150 sub-agents), a fragmented marketplace of 100 separate plugins, or a noisy regex scanner that buries real bugs in false positives.

| Capability | `deep-security-audit` | Cloudflare `security-audit-skill` | `ponytail` | `trailofbits/skills` | `ffuf_claude_skill` |
|---|---|---|---|---|---|
| **Runtime** | Python 3.9+ stdlib only | Node.js `.cjs` scripts | Prompt-only | Mixed shell/tools | Python + `ffuf` |
| **Deep repo audit + ledger** | Yes (resume, baseline, budget) | Yes (heavy: 50–150 agents) | Quality-only | Split across plugins | No |
| **Multi-line AST + sibling auth check** | Built-in Python AST + optional Semgrep/CodeQL | LLM-only | No | Separate Semgrep/CodeQL skills | No |
| **Pre-commit & git-history secret scan** | Built-in (`--staged`, `--git-history`) | No | No | No | No |
| **Payment & gateway checklist** | Built-in (Stripe/Razorpay/PayPal/webhooks/races) | Partial in general rules | No | No | No |
| **AI-generated code verification** | Built-in checklist + MCP/agent rules | AI/LLM product rules only | No | CI agentic actions only | No |
| **Plain-English dev format + lean review** | Yes (separate from security findings) | Formal audit prose | Yes | Audit report style | Raw tool summary |
| **Scope-locked `ffuf` wrapper** | Enforced in code (expiry, exact host, rate cap) | No | No | No | Prose disclaimer only |
| **Target ignore-file detection** | Warns on `.gitleaksignore` / `.semgrepignore` / `.gitignore` | No | No | Partial | No |

### Real-Life Developer Problems Solved
- **Shipping an IDOR or broken auth check:** Maps routes, compares sibling decorators (even in AST), and verifies object/tenant filters in the actual query.
- **Payment & gateway bugs that scanners miss:** Checks server-side price/quantity recomputation, raw-body webhook signature verification, replay/idempotency, partial refund caps, float money math, and PCI/card-data logging.
- **Trusting AI-written PRs too fast:** Dedicated checklist for hallucinated/typosquatted packages, fake `validate()` helpers, swallowed `except: pass` errors, disabled TLS/CORS, hardcoded fallback secrets, and missing ownership filters.
- **Leaked keys in commits:** Run `scan.py . --staged` before committing (and `--git-history 50` for recent commits) to catch AWS, GitHub, Slack, OpenAI/Anthropic, Stripe (`sk_live_`, `whsec_`), Razorpay (`rzp_live_`), Square, and `.env`/`.pem` files **without ever printing the secret value**.
- **False-positive fatigue:** Every candidate faces a devil's-advocate disproof step and becomes `confirmed` (with fix + regression test), `needs_review` (one named external blocker), or `rejected`.
- **Large repos & CI restarts:** `--resume`, `--baseline <prior.json>`, and `--budget <N>` reuse unchanged SHA-256-verified units and list everything deferred.
- **Honest gaps:** A missing, skipped, or failed external tool (or a target `.gitleaksignore`) is **never** silently reported as "clean".

---

## Install

- **Claude Code / local agents:**
  ```sh
  cp -r skills/deep-security-audit ~/.claude/skills/
  ```
- **Packaged `.skill` archive:**
  ```sh
  python3 build.py
  # Upload dist/deep-security-audit.skill in your app's skill settings
  ```

### Requirements
- **Required:** Python 3.9+ (standard library only — zero `pip install`).
- **Optional external tools:** `gitleaks`, `semgrep` (`--metrics=off --no-git-ignore`), `osv-scanner`, `codeql`, `ffuf`. Missing tools are reported honestly as `not installed` / `skipped`.

---

## Usage Examples

### Prompts (inside your AI coding agent)
- `"Run a deep security audit of this repo"`
- `"Review my last commit for security and payment bugs"`
- `"Verify this AI-written checkout PR before I merge it"`
- `"Check my staged files and last 50 commits for leaked keys"`
- `"Is this reported finding real or a false positive?"`
- `"Find dead code, races, and over-engineering in this folder"`

### Direct CLI Scripts (zero LLM required)
```sh
# 1. Pre-commit secret check (read-only, redacted output)
python3 skills/deep-security-audit/scripts/scan.py . --staged

# Optional: print a pre-commit hook template (you choose whether to install it)
python3 skills/deep-security-audit/scripts/scan.py --print-hook

# 2. Scan recent git history for leaked secrets
python3 skills/deep-security-audit/scripts/scan.py . --git-history 50 --out ../audit-out

# 3. Map repo into risk-ranked units (incremental + budget support)
python3 skills/deep-security-audit/scripts/inventory.py . --out ../audit-out --resume --budget 20

# 4. Run regex + Python AST lead scanner (add --external [--online] with consent)
python3 skills/deep-security-audit/scripts/scan.py . --out ../audit-out

# 5. Gate findings and generate REPORT.md + results.sarif
python3 skills/deep-security-audit/scripts/report.py --out ../audit-out --fail-on high

# 6. Scope-locked ffuf dry-run & redacted JSON summary
python3 skills/deep-security-audit/scripts/fuzz.py --scope scope.json --url "https://staging.example.test/FUZZ" --wordlist words.txt
python3 skills/deep-security-audit/scripts/fuzz.py --analyze ffuf.json
```

---

## Develop & Test
```sh
python3 -m unittest discover -s tests -v
python3 build.py
```

## Layout
- `skills/deep-security-audit/` — `SKILL.md`, 9 on-demand `references/*.md`, 5 stdlib `scripts/*.py`, `LICENSE`, `NOTICE.md`
- `tests/` — unit tests including hostile inputs (symlinks, traversal, huge lines, binary, strict JSON, secrets, AST, git history, fuzz scope)
- `evals/` — 3 public sample projects + 2 unseen holdout projects + `answers/` rubrics (**deliberately vulnerable — never deploy**)
- `RESEARCH.md` — full research notes from all 4 source repos
- `EVALS.md` — honest evaluation results (found, missed, false positives, tokens, time)
- `CODE_OF_CONDUCT.md` — community conduct guidelines
- `SPONSORS.md` — support links

## Known Limits & Verified Tool Status
- **External tools verified live on Windows x64 (2026-12-26):** `gitleaks 8.30.1` (ran, redacted verified), `semgrep 1.190.0` (ran with `--metrics=off --no-git-ignore`), `osv-scanner 2.8.1` (ran; real advisory hits + exit 128 empty-repo bug fixed), and `ffuf 2.3.0` (ran against local loopback `127.0.0.1` via `fuzz.py`). **`codeql` is UNTESTED** (not installed locally).
- **Eval scope:** 3-run matrix completed across 3 multi-file repos (150–278 lines each, 27 fresh runs) with exact token/time metrics in [EVALS.md](EVALS.md). Larger 50k+ line production repos have not been benchmarked yet.
- The built-in AST analyzer currently covers **Python only**. Multi-line data flow in JS/TS/Go/Java/etc. relies on the agent reading code completely or running optional Semgrep/CodeQL.
- Regex/AST hits are **leads, not proof**. Authorization, business logic, and multi-file flaws require reading code unit by unit.
- `reviewed` evidence checks reject bare filler like `"ok"`, but scripts cannot prove how deeply an agent actually read a file.
- Real OS symlink test is enforced on **Linux and macOS CI** (fails if skipped) and skips on Windows without Developer Mode (`WinError 1314`; mocked symlink refusal still runs everywhere).
- Not a replacement for a professional penetration test, cloud-account audit, or specialist smart-contract audit.

## Support & Sponsors
If this project helps you ship safer code, consider supporting it:
- GitHub Sponsors: [https://github.com/sponsors/sayandeep0212](https://github.com/sponsors/sayandeep0212)
- Buy Me a Coffee: [https://buymeacoffee.com/sayandeep0e](https://buymeacoffee.com/sayandeep0e)

## Licence & Community
- Licence: **CC BY-SA 4.0** (matching `trailofbits/skills`). Full credits in [NOTICE.md](NOTICE.md).
- Community rules: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Reporting vulnerabilities in this skill: [SECURITY.md](SECURITY.md)
