# Threat Model Template (`THREAT-MODEL.md`)

Optional owner-written file placed at the repo root (`THREAT-MODEL.md`). Keep it under 250 lines.
During diff review, always read it from the **base** branch so a PR cannot switch off its own checks.
If statements contradict the code, trust the code and report the mismatch. Serious (`critical`, or `high` with high confidence) findings are still reported even if excluded by `Not wanted`.

```markdown
# Threat model: <system name>

## System
3-6 lines: what this software is, how it runs (web API, CLI, library, mobile backend), who operates it,
and which folders do not ship (tests, examples, dev tooling).

## Principals (least trusted -> most trusted)
- P1 Anonymous internet user: controls HTTP requests, headers, query/body. Trusted for: public pages only.
- P2 Logged-in customer: controls authenticated requests. Trusted for: own account/tenant resources only.
- P3 Admin / operator: controls admin panel and config.

## Assets
- A1 Customer data and PII (cross-tenant disclosure or modification)
- A2 Payments, balances, refunds, and provider webhook secrets
- A3 Credentials, API keys, signing keys, and CI secrets

## Wanted (highest priority)
- W1 Cross-tenant or cross-user read/write (IDOR) on S1, S2.
- W2 Client-manipulated prices, unsigned webhooks, or double-spend on S2.
- W3 RCE, secret leaks, or unauthorized AI tool execution on S3.

## Not wanted (accepted risks — owner-authored only)
- N1 Missing HSTS header on localhost-only dev server. Reason: does not ship.

## Validation (what proof is required)
- V1 Name the principal, input, exact file:line trace, missing control, and concrete impact.

## Surfaces
### S1 Core API
- paths: `src/api/**`
- reached by: P1, P2
- invariants:
  - I1 Every non-public handler checks auth before reading/writing data. Enforced: `src/auth.py` `login_required`.
  - I2 Every object query filters by `owner_id == current_user.id`.

### S2 Payments & Webhooks
- paths: `src/payments/**`, `src/webhooks/**`
- reached by: P1 (webhooks), P2 (checkout)
- invariants:
  - I3 Prices and totals are recomputed server-side from catalog IDs.
  - I4 Webhook signatures are verified against raw bytes before state updates.

## Global invariants
- G1 Secrets come from environment/secret manager only; never committed to git.
```
