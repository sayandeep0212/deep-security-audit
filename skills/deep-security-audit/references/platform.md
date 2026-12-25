# CI, supply chain, cloud and AI agents

## CI/CD
- `pull_request_target`, `workflow_run`, `issue_comment`: can outsider code or text run with secrets or a write token?
- `${{ github.event... }}` inside `run:` is shell injection. Passing through `env:` helps only if the script then quotes the variable.
- Token permissions, secrets exposed to fork builds, unpinned actions and images, cache or artifact poisoning, self-hosted runners.

## AI agents and LLM features
- Trace every untrusted source (issue text, documents, web pages, retrieval, tool output, stored memory) into prompts. `env:` indirection hides it.
- What can the model do once steered: tools, network, secrets, write access? Impact comes from capability.
- Authorisation must be enforced by code outside the model. A prompt instruction is not a control.
- Model output into HTML, SQL, shell or URLs is untrusted input. Markdown images can leak data.
- Retrieval must filter by the caller's permission. Check MCP server trust, approval bypass, sandbox-off flags and wildcard allowlists.

## Dependencies
Lockfile present and used in CI; install scripts; git or URL dependencies; unclaimed internal names (dependency confusion); typosquats; abandoned packages. Advisories need a scanner or an official database, never memory. State whether the vulnerable function is reachable; unreachable is lower priority, not absent.

## Containers, infrastructure, cloud
Root or privileged containers, host mounts, docker socket, secrets in image layers or state files, wildcard IAM, public buckets and databases, open management ports, missing encryption or audit logs, dangling DNS. Repository config is not proof of deployed settings: mark those `needs_review`.

## Dangerous defaults and sharp edges
What happens when a variable is unset, empty or zero? Does a security option default to off? Can a caller pick the algorithm or disable verification? Fail closed.
