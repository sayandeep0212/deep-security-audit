# Changelog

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
