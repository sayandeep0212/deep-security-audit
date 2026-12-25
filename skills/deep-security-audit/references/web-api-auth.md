# Web, API, Auth, Business Logic & Payments

## 1. Access Control (check first)
- **Object level (IDOR):** is every client-supplied ID scoped to the caller/tenant in the query itself (`WHERE id = ? AND owner_id = ?`)?
- **Function level:** can normal users reach admin/internal routes? UI hiding is not access control.
- **Field level:** can request bodies set `role`, `owner_id`, `is_admin`, `price`, `discount`, `verified`? Do responses leak password hashes, internal notes, or other tenants' fields?
- **Alternate paths:** batch, export, import, GraphQL resolver, WebSocket, background job, webhook, or legacy `/v1/` routes often drop checks present on `/v2/`.
- **Derived copies:** caches, search indexes, previews, and PDF/CSV exports must enforce the same permission filter as the source record.

## 2. Injection & Parser Disagreements
Trace untrusted input (including headers, keys, filenames, sort columns, and previously stored data) to:
- SQL / NoSQL (operator injection like `$ne`, raw queries, `ORDER BY`/table/column names require allowlists).
- Shell / OS commands (avoid shell interpolation; watch arguments starting with `-`).
- Templates, HTML/DOM, HTTP headers (CRLF), logs, and CSV formula injection (`=`, `+`, `-`, `@`).
- Deserializers (`pickle`, `yaml.load`, `unserialize`, Java `ObjectInputStream`), XML external entities (XXE).
- File paths & archives (`..`, absolute paths, symlinks, zip-slip). Resolve and verify `is_relative_to(base)`.
- **Check-vs-use mismatch:** router, proxy, WAF, and handler must decode URLs, Unicode, case, and duplicate keys identically.

## 3. Outbound Requests (SSRF)
Host allowlist (not denylist), block redirects to internal hosts, pin DNS resolution or block private/loopback/link-local/cloud-metadata IPs (`169.254.169.254`, IPv6-mapped IPv4, decimal/octal IPs), and drop `Authorization`/cookies across host changes on redirect.

## 4. Sessions, Identity & Tokens
- Rotate session ID on login; invalidate on logout, password change, role downgrade, or account deletion (including cached copies).
- **JWT:** pin allowed algorithm server-side (never accept `none` or header-driven HS/RS confusion), verify signature, `exp`, `iss`, and `aud`.
- **OAuth / OIDC:** exact `redirect_uri` match, `state` bound to session, PKCE for public clients, never auto-link accounts by unverified email.
- **Password reset / invites / OTP:** CSPRNG tokens, single-use, short expiry, bound to account/purpose, rate-limited per account and IP.
- **MFA & step-up:** confirm alternate login, token refresh, or recovery routes cannot bypass MFA.

## 5. Browser Security
- Context-appropriate output escaping for HTML, attributes, URLs (`javascript:`), and scripts; sanitize rich HTML with an allowlist.
- CSRF protection on cookie-authenticated state changes; `HttpOnly`, `Secure`, `SameSite` cookie flags.
- CORS: never combine `Access-Control-Allow-Origin: *` (or reflected arbitrary `Origin`) with `Allow-Credentials: true`.
- `postMessage`: verify `event.origin` and target origin; check clickjacking (`frame-ancestors`).

## 6. Payments & Payment Gateways (Stripe, Razorpay, PayPal, Adyen, Square)
Check every payment flow carefully — financial bugs are rarely caught by regex scanners:
- **Never trust client money fields:** recompute price, quantity bounds (`qty > 0`, integer limits), tax, shipping, discount/coupon eligibility, and currency **server-side** from trusted catalog IDs and a stored quote version.
- **Integer minor units / Decimal:** never use floating-point (`parseFloat`, `float`) for currency calculations; watch rounding errors and negative amounts.
- **Webhook signature verification:** verify HMAC/RSA signature using the **raw unparsed request bytes** and a constant-time compare (`hmac.compare_digest` / `crypto.timingSafeEqual`) before parsing or updating state. Reject missing/invalid signatures (fail closed).
- **Webhook replay & event binding:** verify timestamp tolerance, deduplicate by provider event ID in an atomic DB constraint, and verify the event's `order_id`, `amount`, `currency`, and `status` match the stored transaction.
- **Idempotency & double-spend:** use idempotency keys on charge/refund/payout calls; perform balance/coupon/stock check-and-debit atomically inside one DB transaction (`SELECT ... FOR UPDATE` or conditional `UPDATE ... WHERE balance >= ?`).
- **State machine integrity:** payment/order status may only move forward (e.g., `pending -> paid -> refunded`); prevent skipping payment via a client-posted `status: "paid"` or replaying a callback.
- **Refund & chargeback caps:** ensure cumulative partial refunds/credits never exceed the captured amount.
- **Key & PCI hygiene:** never ship `sk_live_`, `rzp_live_`, `whsec_`, or private keys to client bundles or git; never log PAN/card numbers, CVV/CVC, or full tokens. Keep card entry on provider-hosted fields/checkout when possible.

## 7. Availability & Error Handling
- Enforce body size, page size, pagination total, upload size, recursion, and decompression limits before authentication and expensive work.
- Check for catastrophic regex backtracking (ReDoS).
- Ensure exceptions, timeouts, and unavailable dependencies **fail closed** (deny access, no leaked stack traces).
