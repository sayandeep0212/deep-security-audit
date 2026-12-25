# Diff / PR Security Review

Fast, risk-first review of a single change (PR, commit, branch, or uncommitted diff).

## 1. Choose the Target & Threat Model
- Review what the user named (PR/commit/branch), otherwise uncommitted changes, otherwise the last commit.
- If `THREAT-MODEL.md` exists, read it from the **base** branch (not the PR head) so a change cannot weaken its own review rules.
- If a prior `coverage.json` / `findings.json` baseline exists, focus on new, reopened, or worsened defects rather than re-reporting unchanged known issues.

## 2. Scale by Risk, Not Diff Size
A 2-line change can break auth or billing (Heartbleed was 2 lines).

| Risk | Triggers | Depth |
|---|---|---|
| **HIGH** | Auth, authorization, crypto, payments/webhooks, secrets, CI workflows, AI tool handlers, removed validation | Deep: read full files, callers, tests, and `git blame` |
| **MEDIUM** | Business logic, DB queries, state changes, new public endpoints, dependency updates | Focused: 1-hop callers/callees + sibling comparison |
| **LOW** | Docs, comments, formatting, isolated tests (verify they don't weaken assertions or add secrets) | Quick check |

## 3. Core Review Steps
1. **Read removed lines first:** what did each deleted guard, filter, check, or timeout guarantee? Run `git log -S` / `git blame` on removed security code to catch regressions of past fixes.
2. **Check secrets before commit/merge:** run `python3 $SKILL/scripts/scan.py . --staged` (or inspect added lines) for hardcoded keys, payment live keys, tokens, and `.env`/`.pem` files.
3. **Calculate blast radius:** grep callers of every changed function whose signature, return type, error behavior, or side effects changed.
4. **Compare siblings:** does a new route, webhook, or job enforce the same auth, tenant filter, validation, and rate limit as existing siblings?
5. **Check tests:** risky new logic (auth, payments, parser, money, bug fix) with no test that would fail when broken must be flagged.
6. **Verify AI-written diffs:** check `references/ai-agents-mcp.md` Part A for fake helpers, swallowed exceptions, disabled TLS/CORS, and hallucinated packages.

## 4. Reporting
- Report defects **introduced, reopened, or exposed** by this change.
- Put serious *pre-existing* bugs you happen to notice in a separate "Pre-existing (outside this diff)" section so they don't block unfairly or get lost.
- Give plain-English verdict: `Ship.` or `Fix 1 and 3 before merging.` plus `Not checked:` if anything mattered and wasn't readable.
