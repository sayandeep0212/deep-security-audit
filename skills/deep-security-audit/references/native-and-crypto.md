# Native code, cryptography, contracts

## C/C++
Length from input, integer overflow or truncation before allocation, signed/unsigned mixing, off-by-one, missing terminator, use-after-free and double free on error paths, uninitialised memory, format strings, data races. Where approved and sandboxed, build with AddressSanitizer and UBSan and fuzz parsers.

## Rust
Each `unsafe` block's invariant and whether safe callers can break it; FFI ownership and unwinding; `unwrap`, indexing and `as` casts on untrusted input; blocking or lock guards across `.await`.

## Cryptography
Vetted libraries only. CSPRNG for secrets; unique AEAD nonces; authenticated encryption; slow salted password hashing (argon2id, scrypt, bcrypt); constant-time comparison of MACs and tokens; key storage, rotation and zeroisation; signature verified before the payload is used. A weak hash used only as a cache key is not a finding.

## Smart contracts
Reentrancy, missing access control, unchecked external calls, `delegatecall`, `tx.origin`, rounding and decimal mismatches, oracle manipulation, replay, upgrade and initialiser protection. Recommend chain-specific tooling (for example Slither) and a specialist audit before funds are at risk; this checklist is not one.
