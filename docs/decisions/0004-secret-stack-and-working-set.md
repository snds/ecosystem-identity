# Decision 0004 · Keys built by value leave no copy behind, and Windows makes room for locks

- **Status:** Proposed
- **Date:** 2026-12-31
- **Builds on:** [decision 0003](0003-windows-peer-and-locked-keys.md) (the key types locked out of swap)
- **Decided elsewhere:** Lockdown's decisions D668 and D676 recorded these two gaps. The design is Lockdown's own: D660-D669 (`docs/plan/58-stack-wipe.md`) and D670-D675 (`docs/plan/59-win-working-set.md`) in `snds/lockdown`.

## Decision

### 1. The secret stack (D668)

`ed25519_dalek::SigningKey::from_bytes` and the KEM's key expansion return a key by value. The stack frame that built it kept a copy, unlocked and unwiped, until that stack was reused.

The new `secret_stack` module is Lockdown's primitive, moved here. Work runs on a stack of its own: locked out of swap, with a no-access guard below it, and wiped before the call returns. Unix switches with `psm`. Windows uses a fiber. WASI runs in place and then scrubs, best effort.

Now on it:

| Where | Calls |
|---|---|
| `FileKeystore` | `open_or_create`, `sign`, `device_pub`, `kem_pub`, `kem_secret`, `unlock` |
| `attach` | `signing_key`, the new `locked_signing_key`, each persona's receiving key |
| `records` | every record signature |
| `kem` | `keypair`, `encapsulate`, `decapsulate`, both schemes |

`signing_key` still returns a bare key, because apps call it. `locked_signing_key` returns it boxed on a locked page, and the crate now uses only that one.

One thing differs from Lockdown's copy. A Windows thread that is already another library's fiber can't be switched, so the call is scrubbed in place. That scrub reached 64 KiB, which is more than Lockdown's own 48 KiB block. It now stops short of the end of the stack it is on.

### 2. Room in the working set (D676)

Windows lets a process lock about 42 pages by default. When `VirtualLock` fails for that reason (`ERROR_WORKING_SET_QUOTA`), `memlock` raises the process's own minimum by what the lock still needs plus 256 KiB, and asks once more. Only a second refusal is counted. It all happens under the page table's lock.

- At most 32 MiB is added (`memlock::WORKING_SET_BOUND`). A lock that needs more is refused and counted, as before.
- The room is given back as locks are released.
- The minimum stays soft, and no administrator rights are needed.
- Limits are read each time and moved by a difference, so a change made elsewhere in the process is kept.

## API

Additive: the `secret_stack` module, `locked_signing_key`, and on Windows `memlock::{WORKING_SET_BOUND, working_set_room}`. The feature `insecure-test-unwiped` lets a test switch the wipe off, so an app's own wipe tests can keep their control; like `insecure-test-kdf`, no app may enable it. No signature, record, stored format or wire message changed. One new dependency, `psm` 0.1.32 (MIT OR Apache-2.0, Unix only), which Lockdown already ships and vetted (D666). It compiles a small assembly file, so a Unix build needs a C compiler.

## Not covered

- The 32-byte outputs of `kdf::stretch` and `kdf::subkey`, and a key just unwrapped, still pass over the caller's stack before they become a typed key.
- A secret an app passes in or copies out by value is the app's to wipe.

## For each app

Each app pins a commit, so nothing changes until it moves its pin.

- **Lockdown** pins `35d2a56`. When it moves, it should drop its own `secret_stack` and `locked/working_set.rs` in the same change and use these. Two copies would work, but would keep two sets of blocks and two owners of the working-set limits.
- **Vale** pins `96434d1`, from before decision 0003. Nothing it calls changed.
- **Synapse** does not depend on this crate.
