# Changelog

## 0.3.0
- Verified 4 of 5 optional external tool integrations live end-to-end: `gitleaks 8.30.1` (redaction verified), `semgrep 1.190.0` (`--metrics=off --no-git-ignore`), `osv-scanner 2.8.1`, and `ffuf 2.3.0` (local loopback only). `codeql` remains `UNTESTED`.
- Fixed real `osv-scanner` exit-128 handling in `scan.py`: reports `"ran (no package sources/lockfiles found)"` instead of `FAILED exit 128` when no lockfile/manifest exists. Added unit test.
- Expanded `.github/workflows/ci.yml` to Linux (`ubuntu-24.04` Python 3.9, `ubuntu-latest` Python 3.12 & 3.15), macOS (`macos-latest` Python 3.12), and Windows (`windows-latest` Python 3.12), failing POSIX runs if `test_real_os_symlink_if_supported` is skipped.
- Added 3 larger multi-file eval repos (`evals/large/`: `saas-billing-py`, `market-api-node`, `agent-hub-py`) and completed a 27-run (3 runs × 3 arms × 3 repos) benchmark with exact token & timing metrics extracted from transcripts in `EVALS.md`.
- Updated `README.md` with honest positioning and verified tool status.

## 0.2.0
- Added Python AST multi-line analyzer (`scan.py`) covering SQL string builds, `shell=True`, `verify=False`, unsafe `yaml.load`, swallowed exceptions, fail-open `except: return True`, and sibling routes missing auth decorators.
- Added pre-commit staged secret scan (`--staged`), bounded git-history secret scan (`--git-history N`), optional `--print-hook` template, and payment gateway live-key detection (`sk_live_`, `whsec_`, `rzp_live_`, `sq0atp-`).
- Added payment/gateway rules and AI-generated code / MCP verification references (`references/web-api-auth.md`, `references/ai-agents-mcp.md`, plus 7 other focused references).
- Added incremental audits (`--baseline`), `--resume`, `--budget` deferred-unit tracking, target ignore-file warnings (`.gitleaksignore`, `.semgrepignore`, `.gitignore`), strict JSON validation (no duplicate keys, size/depth limits), and evidence-backed `reviewed` enforcement in `report.py`.
- Added safe redacted `fuzz.py --analyze` summary and stricter scope validation.
- Added Windows-safe hostile-input test suite (13 tests) and `build.py` validation.
- Added `CODE_OF_CONDUCT.md`, `SPONSORS.md`, and `.github/FUNDING.yml`.

## 0.1.0
- First draft.
