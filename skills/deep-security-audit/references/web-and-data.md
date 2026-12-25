# Web, API, auth and data

## Access control (check first)
- Object level: is every id from the client tied to the caller or tenant in the query itself?
- Function level: admin or internal routes reachable by ordinary users; checks only in the UI.
- Field level: request bodies setting role, owner, price or verified flags; responses returning hashes or internal fields.
- Alternate paths to the same effect: batch, export, GraphQL resolver, websocket, job, old API version.
- Caches, search indexes, previews and exports that lose the permission of the source.

## Injection
Trace input to SQL/NoSQL (operator objects, ORDER BY, raw ORM calls), shell and argument injection (values starting with `-`), templates, file paths (`..`, absolute paths, symlinks, archive extraction), deserialisers, XML entities, response headers, logs, CSV formulas. Check stored data too: it was input once.

## Outbound requests (SSRF)
Host allowlist, redirect following, DNS re-resolution between check and use, IPv6 and integer IP forms, cloud metadata addresses.

## Sessions and identity
- Session rotation at login; invalidation on logout, password change, deletion.
- JWT: algorithm pinned, signature, expiry, issuer and audience checked.
- OAuth/OIDC: exact redirect URI, state, PKCE, account linking by unverified email.
- Reset and invite tokens: random, single use, expiring, bound to the account.
- Rate limits on login, OTP and reset; MFA skippable by another route.

## Browser
XSS by context (HTML, attribute, URL, script), CSRF on state changes, cookie flags, CORS with credentials, postMessage origin, open redirects.

## Business logic and concurrency
Check-then-act on balances, coupons, stock or quotas; missing transactions or idempotency; replayed or unsigned webhooks; negative quantities; skipped workflow steps; client-supplied prices.

## Availability
Unbounded body, page size, recursion, decompression or queue; catastrophic regular expressions; one cheap request causing expensive work.

## Errors
Fail-open exception handlers, swallowed errors, stack traces to clients.
