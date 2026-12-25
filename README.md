# deep-security-audit

An agent skill for security audits and code review: map the code, scan for leads, review unit by unit, try to disprove each candidate, then report with coverage stated.

## Install
- Claude Code: `cp -r skills/deep-security-audit ~/.claude/skills/`
- Claude app: run `python3 build.py`, then upload `dist/deep-security-audit.skill` in skill settings.

## Use
- "Run a deep security audit of this repo"
- "Review my last commit for security"
- "Is this finding real?"

## Requirements
Python 3.9+. Optional: gitleaks, semgrep, osv-scanner, ffuf.

## Develop
`python3 -m unittest discover -s tests -v`

## Layout
`skills/` the skill, `tests/` script tests, `evals/` sample projects with planted bugs.

## Limits
- The built-in scanner matches single lines. It gives leads, not proof, and misses authorisation and multi-file flaws; the model's review has to find those.
- "Reviewed" is reported by the agent. The scripts detect changed and new files, not shallow reading.
- External scanners may obey ignore files inside the target.
- No incremental audit yet. semgrep and osv-scanner integrations are untested.
- Not a replacement for a professional audit.

## Licence
CC BY-SA 4.0. Credits in `NOTICE.md`.
