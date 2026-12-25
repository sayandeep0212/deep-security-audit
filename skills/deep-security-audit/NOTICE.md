# Credits and Licence

All text and code in this repository are newly written. No source files were copied verbatim from any upstream repository. Ideas and methods were informed by:

- **[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)** (`ff8913c`, MIT): dual unit/diff workflow, baseline & staleness tracking, threat-model file, cross-unit lifecycle checks, absent-and-uneven-controls class, AI/MCP boundary discipline, strict `DATA_RULE`/`SECRET_RULE`, fail-closed exit codes, strict JSON validation.
- **[DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail)** (`c018488`, MIT): priority ordering (correct -> safe -> load -> tested -> fast -> lean), concrete-case rule, expected-load assumption, plain-English 4-part finding format, lean refactoring categories.
- **[trailofbits/skills](https://github.com/trailofbits/skills)** (`c8b8821`, CC BY-SA 4.0): rationalizations-to-reject tables, Step 0 claim restatement (`fp-check`), risk-first diff triage & `git blame` (`differential-review`), exact-then-generalize variant search (`variant-analysis`), sharp-edges checklist, CI `env:` AI-action audit (`agentic-actions-auditor`), `nothing found` assumption tracking (`audit-context-building`), Semgrep `--metrics=off` & honest skipped/failed tool reporting.
- **[jthack/ffuf_claude_skill](https://github.com/jthack/ffuf_claude_skill)** (`50fd4af`, README states MIT; no standalone `LICENSE` file): auto-calibration (`-ac`), rate/time limits, and basic response anomaly summary concepts.

Released under **CC BY-SA 4.0**, matching the most restrictive upstream licence (`trailofbits/skills`). This project is not affiliated with or endorsed by any of the upstream authors.
