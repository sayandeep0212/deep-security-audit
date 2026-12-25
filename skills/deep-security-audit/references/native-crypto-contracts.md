# Native Code, Cryptography & Smart Contracts

## 1. C / C++
- Check every length/count from untrusted input: integer overflow/underflow or signed/unsigned truncation before `malloc`/`calloc`/`memcpy`.
- Off-by-one writes, missing null terminators, unbounded string functions (`strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`).
- Use-after-free and double-free on error paths and early returns; uninitialized memory reads.
- Format string bugs (`printf(user_input)`), path traversal, and data races on shared state.
- When approved and sandboxed, recommend compiling tests with AddressSanitizer (`-fsanitize=address`) and UBSan (`-fsanitize=undefined`) plus a libFuzzer harness on parsers.

## 2. Rust
- Audit every `unsafe` block: state its exact safety invariant and verify whether safe callers can violate it (aliasing, lifetime extension, uninitialized memory, `Send`/`Sync`).
- Check FFI boundaries for ownership, null pointers, integer width mismatches, and panics unwinding across `extern "C"`.
- Look for `unwrap()` / `expect()`, unchecked slice indexing, and lossy `as` casts on untrusted network/file input (panic DoS or logic errors).
- Async hazards: blocking calls or holding `std::sync::MutexGuard` across `.await`.

## 3. Cryptography
- Use vetted, high-level libraries — never hand-roll ciphers, MACs, signatures, or KDFs.
- **Randomness:** CSPRNG only (`secrets`, `crypto.randomBytes`, `crypto/rand`) for tokens, nonces, OTPs, session IDs, and reset links.
- **Encryption:** authenticated encryption (AES-GCM, ChaCha20-Poly1305) with unique nonces per key; bind AAD/domain separation to tenant, key version, and purpose so ciphertexts cannot be transplanted.
- **Passwords:** slow salted password hashing (`argon2id`, `scrypt`, `bcrypt`) with current work factors; never `md5`/`sha1`/`sha256` alone.
- **Comparisons & verification:** constant-time compare (`hmac.compare_digest`, `crypto.timingSafeEqual`, `hmac.Equal`) for MACs/tokens; verify signature *before* parsing or acting on the payload.
- **False-positive check:** `md5` or `sha1` used strictly as a non-security cache key or checksum (not for passwords, signatures, or tamper resistance) is **not** a vulnerability.

## 4. Smart Contracts
- Reentrancy (checks-effects-interactions violation), missing access control on admin/mint/withdraw/upgrade functions, unchecked low-level call returns.
- `delegatecall` to untrusted/mutable targets, `tx.origin` for auth, signature replay (missing nonce/chainId/domain separator).
- Rounding/precision errors, ERC-20 non-standard return values / fee-on-transfer tokens, oracle manipulation, unprotected initializers.
- **Honest limit:** this checklist is not a specialist smart-contract audit. Recommend chain-specific static analyzers (e.g., Slither) and a formal audit before real funds are at risk.
