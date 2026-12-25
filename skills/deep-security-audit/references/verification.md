# Verification: assume the candidate is wrong

1. Restate it in one sentence: this attacker sends this, and gets that. If you cannot, reject it.
2. Trace entry to effect. Read each step; cite file and line.
3. Look for what stops it: middleware, router, ORM scope, type system, framework default (check the locked version and config), database constraint, proxy.
4. Is the code live: called, routed, shipped? Test-only or dead code is not a vulnerability.
5. What must the attacker already have? If that access already grants the effect, there is no boundary crossed.
6. If a sandbox is approved, reproduce the smallest harmless effect with dummy data, and run a negative control that should fail.

| Result | Meaning |
|---|---|
| `confirmed` | Complete path shown, controls checked, impact concrete. Say whether proof is by reading or by running. |
| `needs_review` | One named fact is outside reach (deployed setting, dependency behaviour). |
| `rejected` | A control, unreachability or missing impact defeats it. Record which. |

A scanner hit, a dangerous-looking function or similarity to a known CVE is not evidence.
