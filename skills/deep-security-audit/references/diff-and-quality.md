# Change review and code quality

## Diff review
1. Pick the change: named PR or commit, else uncommitted work, else last commit.
2. Read removed lines first. What did each deleted check guarantee, and is it still guaranteed?
3. Grep callers of every changed function. A change can break code it does not touch.
4. `git log -S` / `git blame` on removed guards: is an old security fix being undone?
5. New route, job or option: compare its controls with its siblings.
6. Risky logic without a test that would fail if it broke: report it.
7. Report only what the change introduced, reopened or exposed. List serious older defects separately.

## Quality lens
Order: correct, safe, holds under load, tested, fast, lean. State the load you assumed.
- Bugs: boundaries, time zones, rounding, swallowed errors, callers disagreeing on a return value.
- Scale: races, unbounded growth, query per item, quadratic work, per-process state.
- Lean: dead code (search dynamic and string references first), duplicate helpers, reinvented standard library, one-implementation abstractions, unneeded dependencies.

Every finding needs a concrete case. No style opinions. Never remove validation, error handling, auth or logging just to shorten code.

Keep quality items in a separate numbered list (Must fix / Should fix / Nice to have) so they never bury security findings. They do not go in `findings.json`.
