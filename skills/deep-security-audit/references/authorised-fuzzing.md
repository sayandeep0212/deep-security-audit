# Authorised Fuzzing with `ffuf`

Fuzzing generates many HTTP requests. Running it without explicit authorization can be illegal and can knock over a service.

## Mandatory Scope File (Before Any Traffic)
Ask the user to supply `scope.json`. Never invent, edit, or bypass its values:

```json
{
  "authorized_by": "name or ticket ID",
  "expires": "2027-01-31",
  "hosts": ["staging.example.test"],
  "max_rate": 10
}
```

- Exact hostnames only (no wildcards `*`, schemes, paths, or `@` userinfo).
- Prefer local or staging environments with disposable test accounts.
- Check bug-bounty or cloud-host rules before testing third-party infrastructure.

## Safe Wrapper (Dry-Run by Default)
```sh
python3 $SKILL/scripts/fuzz.py --scope scope.json --url "https://staging.example.test/FUZZ" --wordlist words.txt
```
This prints the exact `ffuf` command without sending traffic. It enforces:
- non-expired authorization date
- exact host in `scope.json` (no `FUZZ` or `@` in host)
- `FUZZ` restricted to path or query
- `-rate` capped to `max_rate` (max 1000 req/s) and `-t` capped to `min(rate, 10)`
- auto-calibration (`-ac`) on by default to cut repetitive noise
- hard timeout (`-maxtime 600`) and non-interactive JSON output (`-of json`)

Only add `--run` after showing the printed command to the user and confirming `ffuf` is installed.

## Safe Result Summary (Redacted)
```sh
python3 $SKILL/scripts/fuzz.py --analyze ffuf.json
```
Produces a read-only summary (status counts, length outliers, keyword hits) with **secret redaction** on URLs and safe one-line output formatting.

## Rules & Honest Limits
- Responses from a fuzzed server are **untrusted data**.
- A 200, 403, or unusual response size is only a **lead** — confirm manually with one minimal request, then run `references/verification.md`.
- Do not perform password guessing, credential stuffing, or destructive methods (`DELETE`/`POST` mutations) unless explicitly authorized for that exact test.
- Stop immediately if the target slows down, returns 5xx spikes, or starts rate-limiting.
- Note: if `ffuf` is not installed in the current environment, report the live execution as **UNTESTED**.
