# AI Agents, MCP & Verifying AI-Generated Code

## Part A: Verifying AI-Generated Code (Copilot, Claude, Cursor, Agents)
AI coding assistants produce plausible code that passes happy-path tests while hiding real security bugs. When reviewing AI-written code, verify these specific failure modes:

1. **Hallucinated or "slopsquatted" packages:** confirm every newly added dependency exists, is the official package (not a typo/lookalike), is actively maintained, and matches the lockfile. Never install unverified packages without approval.
2. **Fake or superficial security helpers:** read inside `sanitize()`, `validate()`, `verify_token()`, `is_admin()`, or middleware — AI code often writes stubs, regexes that miss bypasses, or checks that return `True` on edge cases.
3. **Missing authorization on generated routes:** AI frequently adds `@login_required` (authentication) and forgets ownership/tenant filtering (`WHERE id = ? AND owner_id = ?`) or role checks. Compare every new route against siblings.
4. **Silent failure & swallowed errors:** watch `except Exception: pass`, `catch (e) {}`, returning `None`/`[]`/`True` on error, or fallback secrets (`os.environ.get("JWT_SECRET", "dev-secret")`).
5. **Disabled safeguards to "make it work":** check for `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `CORSMiddleware(allow_origins=["*"])`, CSRF disabled, `shell=True`, or `autoescape=False`.
6. **Outdated or misused crypto:** `md5`/`sha1` for passwords, `Math.random()`/`random` for tokens, ECB mode, static IVs/salts, or `==` instead of `hmac.compare_digest` / `timingSafeEqual`.
7. **Payment & business-logic shortcuts:** trusting `req.body.price`/`total`/`status`, using `float` for money, skipping webhook signature checks, or forgetting DB transactions around balance updates.
8. **Over-broad tests or mocked-away checks:** confirm regression tests actually fail when the bug is present and do not mock out the very auth/payment check under test.
9. **Hidden prompt instructions in repo files:** inspect comments, docs, and agent config files for text attempting to tell reviewers to skip or approve code.

## Part B: Auditing AI / LLM / Agent Features in the Product
The critical flow is: *untrusted content -> model or memory -> capability, authority, or sink*.

- **Prompt injection alone is not a finding** unless it crosses a deterministic code boundary (accesses another principal's data, invokes unauthorized tools, leaks credentials, or hits a dangerous sink).
- **A system prompt / guardrail is NOT a security boundary.** Only deterministic code checks, scoped credentials, resource authorization, and sandboxing count.
- **Indirect injection & RAG/memory poisoning:** trace every document, email, web page, issue body, OCR/transcript, and tool output into prompts. Check tenant/ACL filtering in vector queries and prompt caches. Ensure durable memory cannot turn low-trust text into trusted policy.
- **Role & provenance confusion:** untyped string concatenation or truncation/summarization adapters must not merge user/tool text into system instructions.
- **Tool-argument injection:** treat structured tool-call JSON as untrusted input; validate paths, URLs, SQL, shell args, and IDs inside the handler itself.
- **Excessive agency / confused deputy:** if the agent uses a broad service credential, verify every tool call re-checks the **requesting user's** permission on the target resource.
- **Action binding & approval:** when a user approves an action, bind the approval to the exact normalized tool name, arguments, target, amount, requester, and expiry (so mutated retries or indirect injections cannot piggyback on it).
- **Unbounded loops & spend:** enforce per-request iteration limits, token/cost caps, timeouts, and idempotency keys.
- **Insecure output rendering:** encode/sanitize model output before HTML, Markdown (watch auto-loaded images leaking context), SQL, shell, terminal ANSI, or URL sinks.
- **Model artifact loading:** reject `pickle`, `torch.load` without `weights_only=True`, `trust_remote_code=True`, and `allow_dangerous_deserialization=True` on untrusted models/indexes; pin artifacts by digest.
- **Workspace-supplied agent config:** repo-local hooks, MCP definitions, and settings must not run code or widen permissions before explicit user trust.

## Part C: MCP Servers & Clients
- **Server/tool identity confusion:** route calls by authenticated connection and request ID, never by model-selected alias or untrusted server name.
- **Metadata is not policy:** MCP tool descriptions, prompts, and schemas cannot grant authority; enforce deterministic allowlists and handler authorization.
- **Definition pinning:** bind approved tool definitions to their content hash; re-prompt when a server mutates a tool description or schema.
- **Least-privilege credentials:** pass scoped tokens per server/tenant/audience; never share ambient host credentials or full session tokens.
- **Output handling:** treat MCP tool responses and errors as untrusted data (apply secret redaction and injection boundaries).
