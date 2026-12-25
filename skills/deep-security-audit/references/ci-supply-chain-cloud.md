# CI/CD, Supply Chain, Secrets, Cloud & Sharp Edges

## 1. Pre-Commit & Git History Secret Hygiene
Hardcoded secrets remain compromised even after deleting the line in a new commit.
- Run `python3 $SKILL/scripts/scan.py . --staged` **before committing** to block staged secrets and sensitive files (`.env`, `*.pem`, `*.key`, `credentials.json`).
- Run `python3 $SKILL/scripts/scan.py . --git-history 50` to check recent commit diffs for leaked credentials (AWS, GitHub, Slack, OpenAI/Anthropic, Stripe `sk_live_`/`whsec_`, Razorpay `rzp_live_`, Square, URL passwords, private keys).
- **Never print a leaked value.** Report only file, line, commit (if history), and key type.
- **Remediation:** rotate/revoke the key immediately at the provider first, then scrub history if required (`git filter-repo` / BFG) and add prevention (pre-commit hook + secret scanning in CI).
- Optional hook template (never auto-installed): `python3 $SKILL/scripts/scan.py --print-hook`.

## 2. CI/CD Workflows (GitHub Actions, GitLab CI, etc.)
- **Privileged triggers:** `pull_request_target`, `workflow_run`, and `issue_comment` run with base-branch secrets/write tokens. Never check out and execute untrusted PR code or run install hooks under them.
- **Expression & `env:` injection:** `${{ github.event.pull_request.title }}` (or issue/comment body, branch name, commit message) inside `run:` is shell injection. Moving it to `env:` helps only if the script quotes `"$VAR"` and never passes it to `eval`, SQL, or an AI prompt.
- **Permissions:** default `GITHUB_TOKEN` to `permissions: contents: read`; grant write scopes only to the exact job that needs them.
- **Pinning:** pin third-party actions to full 40-char commit SHAs (not `@v4` or `@main`) and verify container images by digest.
- **Caches & artifacts:** prevent untrusted PR jobs from poisoning caches/artifacts consumed by release jobs; watch self-hosted runners shared with forks.
- **AI actions in CI** (Claude Code Action, Gemini CLI, Codex): check `env:` intermediaries feeding prompts, wildcard `allowed_non_write_users: "*"`, sandbox-off flags (`--yolo`, `danger-full-access`, `Bash(*)`), and cross-file composite actions.

## 3. Supply Chain & Dependencies
- Lockfile must exist and CI must use frozen installs (`npm ci`, `pip install --require-hashes`, `cargo --locked`).
- Check install scripts (`postinstall`, `setup.py`), git/URL dependencies, dependency confusion (unclaimed private package names on public registries), and typosquatting.
- **Advisory checks require a real database** (`osv-scanner` with user consent, never memory). Check whether vulnerable functions are actually reachable in production code.
- **Watch target ignore files:** `.gitleaksignore`, `.semgrepignore`, `.gitignore`, `.trivyignore`, `.semgrep.yml` inside the target repo can silently blind external scanners. Inspect every exclusion rule.

## 4. Containers, Infrastructure & Cloud
- Avoid privileged containers, `hostNetwork: true`, `/var/run/docker.sock` mounts, and running as `USER root`.
- Check for secrets baked into Docker layers, Terraform state, ConfigMaps, or build args.
- IAM: flag wildcard `*` actions/resources, public S3/storage buckets (`public-read`), `0.0.0.0/0` admin ports (SSH/DB/Redis), and missing encryption/audit logging.
- Source configs do not prove live cloud settings — mark deployed facts `needs_review` with the exact owner check needed.

## 5. Sharp Edges & Dangerous Defaults
Audit APIs and configs for "footguns" where easy misuse breaks security:
- **Algorithm selection:** never let untrusted input pick crypto/hash/JWT algorithms.
- **Zero / empty / negative magic values:** what happens if `timeout=0`, `max_attempts=0`, `key=""`, or `session_ttl=-1`?
- **Silent failures:** verification functions returning `True` when a key is empty or inside an `except` block; callers ignoring boolean return values.
- **Configuration cliffs:** typos in boolean YAML flags, unvalidated constructor overrides, or debug flags defaulting to `True`.
- **Primitive vs semantic types:** raw strings/bytes where swapping key, nonce, user ID, and tenant ID compiles silently.
