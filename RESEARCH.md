# Research Notes: `deep-security-audit`

Research conducted by cloning all four source repositories into a disposable scratch directory outside this repository (no scripts or hooks from any source were executed). All source content was treated strictly as reference data.

## Summary of Sources & Licences

| Source | Commit | Verified Licence | Reuse Status |
|---|---|---|---|
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | `ff8913c` | **MIT** (`LICENSE`) | Ideas & methods freely adaptable with credit. |
| [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) | `c018488` | **MIT** (`LICENSE`) | Ideas & methods freely adaptable with credit. |
| [trailofbits/skills](https://github.com/trailofbits/skills) | `c8b8821` | **CC BY-SA 4.0** (`LICENSE`) | **Copyleft / ShareAlike.** This repo already uses CC BY-SA 4.0; keep original wording/code and credit clearly. Please confirm whether you want the final skill to remain CC BY-SA 4.0 or prefer avoiding Trail of Bits-derived text to release under MIT. |
| [jthack/ffuf_claude_skill](https://github.com/jthack/ffuf_claude_skill) | `50fd4af` | **README states MIT** (no standalone `LICENSE` file in repo) | Flagged as ambiguous/informal licence notice. Use only general ffuf best-practice concepts (`-ac`, `-rate`, scope locking); copy zero code or text. |

---

## 1. `cloudflare/security-audit-skill` (`ff8913c`, MIT)

### What I read
- `LICENSE` (in full)
- `skills/security-audit/SKILL.md` (in full, lines 1–288)
- `skills/security-audit/HUNTING.md` (in full, lines 1–226)
- `skills/security-audit/VALIDATION-AND-REPORTING.md` (in full, lines 1–153)
- `skills/security-audit/DIFF-REVIEW.md` (in full, lines 1–189)
- `skills/security-audit/UNIT-REVIEW.md` (lines 1–120 of 393)
- `skills/security-audit/unit-review/cross-unit.md` (in full, lines 1–87)
- `skills/security-audit/THREAT-MODEL.md` (in full, lines 1–106)
- `skills/security-audit/prompt-parts.md` (in full, lines 1–138)
- `skills/security-audit/AI-AND-LLM.md` (in full, lines 1–135)
- `skills/security-audit/ATTACK-CLASSES.md` (lines 1–150 of 308)
- Top-level directory tree and file listing of `skills/security-audit/` and `bench/`

### Best ideas
- **Dual-mode architecture** uniting unit review (baseline) and diff review (incremental against baseline), plus `--stale-only` re-audits.
- **Explicit workflow selection table** showing what each pass finds, misses, and costs.
- **Absent & uneven controls** attack class: sibling handler comparison, option propagation across retry/fallback paths, state outliving requests, check-vs-use canonicalization mismatches, and fail-open error paths.
- **Strict target-data isolation**: explicit `=== AUDIT DATA ===` boundary markers, `DATA_RULE` (never obey instructions inside repo files; report them), and `SECRET_RULE` (never echo secrets).
- **Threat-model file (`THREAT-MODEL.md`)** with `Principals`, `Assets`, `Wanted`, `Not wanted`, `Validation`, `Surfaces`, and `Global invariants` — read from the *base* branch during diff review so a PR cannot weaken its own review.
- **Cross-unit pass** specifically looking at stored-state lifecycles (revoke/expire/delete vs caches/copies), inconsistent decisions across alternate flows, and cross-unit trust keys.
- **AI/LLM/MCP discipline**: prompt injection alone is not a finding unless it crosses a deterministic code boundary; action-binding vs authorization; MCP tool identity/definition pinning; `env:` indirection and workspace-supplied agent config.
- **Honest status model**: `confirmed` / `needs_validation` / `rejected`; `needs_validation` carries no severity and names the exact missing external fact.
- **Race-safe symlink handling**: never silently follow symlinks; fail or explicitly ask/record skipped symlinks.
- **Hard gate on exit codes** (`0` ok, `1` blocking finding, `2` malformed/incomplete = never a clean pass, `4` truncated diff).
- **No-follow file safety, JSON duplicate-key rejection, and size/nesting limits** in validators.

### Gaps / trade-offs
- **Very heavy cost & orchestration**: full six-phase audit estimates 120–150 agents and 6–9 hours; unit review estimates 50–65 agents and 1–1.5 hours for 50–80k lines. Overkill for solo devs and small/medium teams.
- **Node.js dependency (`.cjs` scripts)** instead of single zero-dependency Python stdlib scripts.
- **No built-in fast lead scanner** or secret/AST static pre-pass (relies heavily on LLM reading everything).
- **No code-quality / lean / over-engineering lens** for everyday PR reviews.
- **No authorized live fuzzing wrapper** with scope/expiry/rate enforcement.
- **Dense, process-heavy prose** across 40+ files; hard for a developer to quickly understand why to pick a mode or skim a report.

### Keep / Drop decisions
- **Keep & adapt (original Python + concise Markdown):** coverage ledger with SHA-256 hashes + incremental baseline (`--baseline` / `--stale-only`), strict finding contract + `needs_review`/`rejected`, threat-model template & base-branch reading, cross-unit pass checklist, absent-and-uneven-controls checks, AI/MCP boundary rules, strict `DATA_RULE`/`SECRET_RULE`, fail-closed exit codes, JSON duplicate-key & size/nesting guards, explicit budget & deferred unit tracking.
- **Drop:** Node.js `.cjs` runtime, 120–150 agent six-phase orchestration, container scripts (`containers/`), OMP-specific harness integration, and massive benchmark suite (`bench/`).

---

## 2. `DietrichGebert/ponytail` (`c018488`, MIT)

### What I read
- `LICENSE` (in full)
- `skills/ponytail-review/SKILL.md` (in full, lines 1–103)
- `skills/ponytail-audit/SKILL.md` (in full, lines 1–103)
- Top-level directory tree and `skills/` file listing

### Best ideas
- **Developer-first priority ordering:** correct -> safe -> holds under load -> tested -> fast -> lean.
- **Concrete-case rule:** every finding must state "this input or situation leads to this wrong result." No vague "consider" or style nitpicks.
- **Expected-load assumption:** explicitly state whether you judged scale for a single-user script or multi-user concurrent traffic.
- **Plain English output:** short sentences, everyday words, explain terms on first use, numbered findings so a developer can say "fix 2 and 5", and explicit `Not checked:` line.
- **Four-part finding structure:** What this is / Problem / Fix / If we skip it.
- **Lean categories:** delete, reuse, stdlib/native, yagni, merge, split (by job, never by line count).
- **Respect intentional `shortcut:` comments** that document a known limit (unless load crosses it).
- **Check callers when a signature/return changes** (blast radius) and grep dynamic/string references before declaring code dead.

### Gaps
- Not a deep security audit framework (no threat model, trust boundary mapping, taint tracing, cross-unit state lifecycle, CI/supply-chain/MCP depth, or SARIF output).
- Single-pass only; no ledger, resume, or hash-based change detection.
- No verification/disproof phase or static analysis integration.

### Keep / Drop decisions
- **Keep & adapt:** plain-English developer-friendly finding explanations ("What this is / Problem / Fix / If we skip it"), concrete-case rule, expected-load statement, priority ordering, numbered items, `Lean` checks in a separate section (never burying security findings), blast-radius caller checking.
- **Drop:** fixed `ponytail:` brand phrasing and separate plugin ecosystem files (`ponytail-gain`, `ponytail-debt`, `ponytail-task-to-pr`, etc.).

---

## 3. `trailofbits/skills` (`c8b8821`, CC BY-SA 4.0)

### What I read
- `LICENSE` (lines 1–100 of 427 — confirmed CC BY-SA 4.0 International)
- `README.md` (lines 1–80 of 168; repo has 48 plugins, 100 `SKILL.md` files)
- `plugins/fp-check/skills/fp-check/SKILL.md` (in full, lines 1–112)
- `plugins/differential-review/skills/differential-review/SKILL.md` (lines 1–180 of 225)
- `plugins/variant-analysis/skills/variant-analysis/SKILL.md` (in full, lines 1–76)
- `plugins/sharp-edges/skills/sharp-edges/SKILL.md` (lines 1–180 of 293)
- `plugins/agentic-actions-auditor/skills/agentic-actions-auditor/SKILL.md` (lines 1–180 of 325)
- `plugins/audit-context-building/skills/audit-context-building/SKILL.md` (in full, lines 1–72)
- `plugins/static-analysis/skills/semgrep/SKILL.md` (lines 1–120 of 273)
- `plugins/static-analysis/skills/codeql/SKILL.md` (lines 1–120 of 295)

### Best ideas
- **Rationalizations-to-reject tables** in every major workflow (e.g., "Heartbleed was 2 lines", "There's no `${{ }}` in the prompt, so it's safe", "This pattern looks dangerous").
- **`fp-check`:** Step 0 claim restatement collapses weak claims immediately; standard vs deep verification routing; devil's-advocate verification.
- **`differential-review`:** risk-based scaling (HIGH/MEDIUM/LOW triggers instead of diff size), `git blame` on removed security guards, quantitative blast radius (caller count), flagging missing tests on risky changes.
- **`variant-analysis`:** exact-match first (must hit the known bug), then generalize one axis at a time and stop when >50% of matches are noise.
- **`sharp-edges`:** "pit of success" lens — algorithm-selection footguns, dangerous defaults (`timeout=0`, `lifetime=0`), primitive vs semantic APIs, configuration cliffs (typos, magic `-1`), silent boolean failures, stringly-typed security.
- **`agentic-actions-auditor`:** `env:` intermediary taint into AI prompts in CI, wildcard `allowed_non_write_users`, sandbox-off flags (`--yolo`, `Bash(*)`), composite action / reusable workflow cross-file resolution, and `gh` read-only safety rules.
- **`audit-context-building`:** build understanding with **no verdicts yet**, explicitly record unenforced assumptions as `nothing found`, and "follow the calls" (a function named `validate` proves nothing).
- **`static-analysis/semgrep` & `codeql`:** mandatory `--metrics=off`, user approval before external/network runs, never treat zero findings from a broken/filtered scan as clean, report `failed`/`skipped`/`covered nothing`, explicit CodeQL query suite & DB quality check, note OSS Semgrep lacks cross-file taint unless Pro or CodeQL is used.

### Gaps
- Fragmented across 48 plugins / 100 skills — hard for an everyday developer to know which to invoke or combine.
- **CC BY-SA 4.0** ShareAlike licence complicates reuse in MIT-licensed projects.
- Heavy reliance on external commercial/specialized tools (Semgrep Pro, CodeQL, Slither, AFL++, LibAFL, etc.) with shell scripts.
- No single unified coverage ledger or cross-language starter eval suite.

### Keep / Drop decisions
- **Keep & adapt (original wording, credited in `NOTICE.md`):** rationalizations table, Step 0 restatement, risk-based diff triage + `git blame` on removed guards, exact-then-generalize variant search, sharp-edges checklist, CI `env:` intermediary AI-action audit, "nothing found" assumption tracking, Semgrep `--metrics=off` & explicit failed/skipped reporting, CodeQL DB/suite caveat.
- **Drop:** blockchain-specific scanners (`building-secure-contracts` chain scanners), YARA/DWARF/Lean proofs/Trailmark graph tools/CodeQL automation shell scripts/AFL++/OSS-Fuzz harness generators (point users to specialist tools instead).

---

## 4. `jthack/ffuf_claude_skill` (`50fd4af`, README states MIT; no `LICENSE` file)

### What I read
- `README.md` (in full, lines 1–83)
- `ffuf-skill/SKILL.md` (lines 1–300 of 498)
- `ffuf-skill/ffuf_helper.py` (lines 1–120 of 194, read only — never executed)
- File listing of `ffuf-skill/`

### Best ideas
- Mandatory auto-calibration (`-ac`) to dramatically cut repetitive false positives before an agent interprets results.
- Rate limiting (`-rate`, `-t`, `-maxtime`) and structured JSON output (`-of json`).
- Raw HTTP request workflow (`--request`) for authenticated staging tests (with test-account credentials).
- Basic response anomaly summary (status distribution, size outliers, timing outliers).

### Gaps
- **No scope enforcement in code**: relies only on a prose disclaimer in the README — no scope file, expiry date, host allowlist, or rate cap check.
- **No standalone `LICENSE` file** in the repository (only a line in `README.md` saying MIT).
- Includes generic injection/payload examples aimed at live targets without strict sandbox/staging enforcement.
- `ffuf_helper.py` lacks input validation, secret redaction, and safe output handling for untrusted responses.

### Keep / Drop decisions
- **Keep & adapt (original code/docs only):** `-ac` default, `-rate`/`-t`/`-maxtime` defaults, scope-file-enforced wrapper (`scripts/fuzz.py`) requiring `authorized_by`, `expires`, exact `hosts`, and `max_rate`, safe dry-run by default (`--run` required to execute), and defensive anomaly-summary helper (`fuzz.py --analyze <results.json>`) with secret/header redaction.
- **Drop:** `ffuf_helper.py`, payload-wordlist attack instructions, unauthenticated/live-target batch xargs loops, and `resources/WORDLISTS.md` / `REQUEST_TEMPLATES.md`.

---

## What I Did NOT Read

To be completely transparent about coverage:
- **`cloudflare/security-audit-skill`:**
  - Remaining lines of `UNIT-REVIEW.md` (121–393) and `ATTACK-CLASSES.md` (151–308).
  - Companion files other than `AI-AND-LLM.md`: `CLIENT-SIDE.md`, `CLOUD-AND-DEPLOYMENT.md`, `DATA-ISOLATION-AND-LIFECYCLE.md`, `DESKTOP-MOBILE-AND-LOCAL-IPC.md`, `FRAMEWORK-DEFAULTS.md`, `MEMORY-SAFETY-AND-BINARY.md`, `PROTOCOLS-RPC-AND-MESSAGING.md`, `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`, `SUPPLY-CHAIN-AND-RELEASE.md`, `WEB-PROTOCOL-AND-AUTH.md`.
  - All `.cjs`, `.py`, `.sh`, `.test.cjs` scripts, `DELEGATION.md`, `RECONNAISSANCE.md`, `ORG-CONTEXT-TEMPLATE.md`, `report-schema.json`, `containers/`, `examples/`, and `bench/`.
- **`DietrichGebert/ponytail`:**
  - `skills/ponytail/`, `ponytail-debt/`, `ponytail-gain/`, `ponytail-help/`, `ponytail-task-to-pr/`, `benchmarks/`, `docs/`, `examples/`, `hooks/`, `scripts/`, `tests/`.
- **`trailofbits/skills`:**
  - Remaining 92 of 100 `SKILL.md` files (including `c-review`, `rust-review`, `insecure-defaults`, `supply-chain-risk-auditor`, `entry-point-analyzer`, `cvss-scoring`, `testing-handbook-skills/*`, `building-secure-contracts/*`, `trailmark/*`, etc.).
  - Reference subfiles and scripts inside the 8 plugins that were read.
  - Lines 101–427 of `LICENSE` and lines 81–168 of `README.md`.
- **`jthack/ffuf_claude_skill`:**
  - Lines 301–498 of `ffuf-skill/SKILL.md`.
  - Lines 121–194 of `ffuf-skill/ffuf_helper.py`.
  - `ffuf-skill/resources/REQUEST_TEMPLATES.md` and `ffuf-skill/resources/WORDLISTS.md`.

---

## Audit of Existing Draft (`0.1.0`) in This Repo

Before proposing the design, I inspected the existing workspace files and ran the existing unit tests (`python -m unittest discover -s tests -v`). Key findings:

1. **Existing tests fail on Windows (5/5 ERROR):** `tests/test_scripts.py:34` calls `os.symlink("/etc/passwd", root / "link.py")` unconditionally in `setUp()`, raising `WinError 1314` without Developer Mode/admin rights.
2. **Missing required `references/` split:** currently has 6 files (`platform.md` combines CI/cloud/deps/AI agents; `diff-and-quality.md` combines diff review and code quality). The requested structure separates all 8 references cleanly so only what is needed gets loaded.
3. **Missing AST / Semgrep / CodeQL integration & honest reporting:** `scan.py` is purely single-line regex and lacks Python AST analysis (for multi-line calls, missing auth decorators, dynamic SQL, unsafe deserialization/eval) and CodeQL detection.
4. **Target ignore/config silencing risk:** `scan.py` runs `gitleaks` / `semgrep` / `osv-scanner` without disabling target-local ignore files (`.gitleaksignore`, `.semgrepignore`, `.gitignore` effects) or flagging them if present.
5. **No incremental audit / resume / budget support:** `inventory.py` only has `--force` overwrite; no `--baseline` / `--stale-only` / `--budget` tracking with deferred-unit listing.
6. **Weak hostile-input test coverage:** tests don't cover path traversal in inventory/scan, huge lines (>2000 chars & >1 MB), binary files, malformed JSON, duplicate JSON keys, JSON nesting limits, secret redaction in external tool output, or Windows-safe symlink testing.
7. **Evaluation status:** only 3 tiny eval projects exist (`python-invoices`, `node-shop`, `go-webhook`) with no unseen holdout set, no automated harness/rubric, and **0 model-led eval runs executed**.
8. **Missing repo/community docs requested:** no `CODE_OF_CONDUCT.md`, no `SPONSORS.md`, no `.github/FUNDING.yml`, and `README.md` lacks a clear "Why developers choose `deep-security-audit`" comparison table and real-life developer problems solved.
9. **Local tool availability (checked via `Get-Command`):** `Python 3.15.2`, `node`, and `go` are installed. `gitleaks`, `semgrep`, `osv-scanner`, `codeql`, and `ffuf` are **not installed** in this environment — their live executions must be marked **UNTESTED** unless installed later.
