# ecosystem-identity

The shared identity and persona crate for the Mailbird, Synapse, and Lockdown ecosystem.

A person remembers **one master password** and keeps **one recovery kit**. Everything else in here is machinery behind that: a root key, one key per persona (the wall between work, personal, and business), one key per app per persona, and a crown-jewel key for the secrets that must never autofill. Any ecosystem app can create the identity alone. A later app finds it and reuses it. Lockdown adopts it without moving or re-encrypting anything.

**Spec:** [`snds/lockdown` `docs/plan/01-identity.md`](https://github.com/snds/lockdown/blob/main/docs/plan/01-identity.md) (v1.4). Decisions D10–D33 in [`docs/plan/decisions.md`](https://github.com/snds/lockdown/blob/main/docs/plan/decisions.md).

## What is in the crate

| Module | Job |
|---|---|
| `records` | Profile, Persona, Device, KeyEnvelope, Consent, Manifest as canonical CBOR, Ed25519-signed, unknown fields preserved |
| `keys` | Typed secret keys; XChaCha20-Poly1305 wraps bound to `{profile, persona, key, purpose, app}` |
| `kdf` | Argon2id with signed, per-surface floors that may only rise; HKDF-SHA-512 for the Account Unlock Key |
| `kem` | Hybrid X25519 + ML-KEM-768 (X-Wing) for device and persona receiving keys |
| `store` | The on-disk layout with a signed, hash-chained manifest; rollback and tamper detection |
| `attach` | `create`, `attach`, `open_or_create`, `recover_with_kit`, `recover_with_account`, personas, app keys, `adopt` |
| `kit` | Recovery kit: Secret Key + recovery code, Crockford base32 |
| `handshake` | Same-device enrolment between two ecosystem apps: transport and verifier traits, commit-then-reveal, six-digit code, Unix-socket transport (Linux, macOS) and named-pipe transport (Windows), peer checked by process identity on all three |
| `memlock` | Every secret key type on pages locked out of swap (`mlock` / `VirtualLock`), counted per page; refusals counted in `memlock::report()`, never fatal. On Windows it raises the process's own working-set minimum before it counts a refusal |
| `secret_stack` | Where keys built by value are built: a locked, guarded stack that is wiped after each call. Apps can run their own key work on it |
| `auth`, `keystore` | OPAQUE and platform-keystore traits; file keystore for desktop and CI; hardware backends declared |
| `schema/` | JSON Schema for every record; a test fails when stale |

## Use it

```toml
[dependencies]
ecosystem-identity = { git = "https://github.com/snds/ecosystem-identity", rev = "<commit>" }
```

Pin a commit (or the `v0.1.0` tag once it is on the remote). The format major (`FORMAT = "ecosystem-identity/1"`) is the compatibility promise; readers refuse a higher major with a clear message.

## Develop

```
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
UPDATE_SCHEMAS=1 cargo test --test schema   # regenerate schema/ after a record change
```

Tests run with the `insecure-test-kdf` feature through the crate's self dev-dependency. Never enable it in an app.

## Provenance

Built first inside [`snds/Mailbird`](https://github.com/snds/Mailbird) (`crates/identity`, PRs #44 and #46, ADR-0049 and ADR-0050) per Lockdown decision D12, and extracted here on 2026-10-16. The two ADRs are carried in `docs/decisions/` as 0001 and 0002; 0003 is the Windows handshake and the locked key types; 0004 is the secret stack and room for locks on Windows.

## Licence

Apache-2.0. No employer code or data; see NOTICE.
