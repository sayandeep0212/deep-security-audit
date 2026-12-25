# Verification: Try to Disprove Every Candidate

Assume every candidate is a **false positive** until evidence proves otherwise. Prefer a fresh sub-agent that did not discover the issue.

## Step 0: Restate the Claim
Write one exact sentence:
> "<Attacker principal> sends/does <input/action> at <file:line>, bypassing <expected control>, and gains <concrete impact>."

If you cannot write that sentence clearly, reject the candidate immediately.

## Standard Disproof Checklist
1. **Trace source to sink:** read every file and function on the path (never trust names like `validate()`, `sanitize()`, or `is_safe()`). Record exact `file:line` steps.
2. **Search for stopping controls:** middleware, router guards, ORM global scopes, DB constraints, allowlists, framework defaults (verify locked version and config), type system guarantees, or proxy rules.
3. **Check reachability:** is the code live, routed, and shipped? Test-only, example, or dead code is not a production vulnerability (note it separately if relevant).
4. **Check privilege delta:** what must the attacker already have? If that role already grants the exact same effect, no trust boundary was crossed.
5. **Test safe lookalikes:**
   - Parameterized SQL or allowlisted `ORDER BY` values are safe.
   - `md5` used only as a non-security dedup/cache key is safe.
   - A CSRF-free stateless API using explicit Bearer tokens (not cookies) is safe.
   - Intentional `shortcut:` comments documenting a known limit stay decisions unless expected load crosses the limit.
6. **Optional bounded local proof:** only with user approval and an isolated sandbox, reproduce the smallest harmless effect using dummy data plus a negative control that must fail. Never hit live systems or expand impact.

## Verdicts

| Status | Meaning | Required Fields |
|---|---|---|
| `confirmed` | Complete path proven, controls checked, concrete boundary violation, disproof failed. State whether proven by reading or sandboxed execution. | `attacker`, `impact`, `trace`, `evidence`, `refutation`, `fix`, `test` |
| `needs_review` | Source path exists, but one named external fact is outside repo visibility (proxy header, deployed IAM, library version behavior). **No false confidence.** | `blocker` |
| `rejected` | A visible control, unreachability, safe pattern, or missing impact defeats the claim. | `refutation` |

## Rationalizations to Reject
- "This pattern looks dangerous, so I'll report it anyway."
- "Similar code was buggy in another file."
- "I'll mark it `needs_review` just in case" (use `needs_review` only for a real, named external fact — never as a parking lot for weak ideas).
- "The scanner flagged it" (scanner hits are leads, never proof).
