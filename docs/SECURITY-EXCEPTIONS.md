# Temporary Soroban advisory acceptances

Two advisories in Soroban's dependency graphs are accepted temporarily rather than fixed:
[RUSTSEC-2026-0387](#rustsec-2026-0387-crypto-bigint) and
[RUSTSEC-2026-0620](#rustsec-2026-0620-curve25519-dalek-avx-512-backend). Each has an owner, an
expiry and normalized lock inventories in `scripts/advisory-exception.json`. An inventory covers
the affected packages and the packages that depend on them directly: a crates.io package with its
version, source, checksum and dependencies, and one of this tree's own crates, whose version every
release bumps, by its name and the affected packages it depends on.
`scripts/check-advisory-exception.py` enforces them before the required gate runs cargo-deny,
together with the premise an acceptance rests on where the tree can show it. Removing an
advisory from `deny.toml` restores its normal failure behavior; remove its record when retiring
the exception.

## RUSTSEC-2026-0387: crypto-bigint

This is explicit risk acceptance for [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html),
not a fix to crypto-bigint or a claim of constant-time execution. It requires acceptance by
the maintainer approving the change. IvanBelyakoff owns reassessment and removal, tracked
in [issue #94](https://github.com/gateway-fm/oz-policy-builder/issues/94).

The exception expires at **2027-03-04 00:00 UTC** (extended on 11 November and 4 December 2026,
below). The required supply-chain gate refuses an expired exception and refuses changes to the
reviewed affected packages or their direct dependents in any audited lockfile: the three
workspaces' and the one every generated policy embeds. Other advisory, source and license
failures remain failures. The root workspace's reviewed affected-package inventory is empty;
introducing this dependency there also causes refusal. Every cargo-deny audit uses `--locked`,
so metadata resolution cannot silently replace a reviewed lockfile after the inventory check.

### Reviewed scope

The application baseline is public revision `c25aa212e1413f44df9f81c3cbdd42f7e07f98b5`.
Independent source review covered:

| Workspace | Dependency path |
| --- | --- |
| Contracts, native tests (original baseline) | soroban-sdk 26.1.0 → soroban-env-host 26.1.3 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5 |
| Native execution | soroban-sdk / soroban-env-host 29.0.1 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5 |
| Root CLI/MCP | No crypto-bigint dependency in the locked graph |

The affected native arithmetic is reachable. Host production call sites in both versions
parse signatures, verify P256 signatures and recover secp256k1 public keys; no operation
receiving an ECDSA private key was identified. See the respective host crates'
`src/crypto/mod.rs:99–260` and `src/host.rs` verification/recovery entry points. ECDSA
0.16.9 `src/hazmat.rs:270–291` and `src/recovery.rs:281–315` derive verification/recovery
scalars from signatures and digests. Repository signing uses ed25519-dalek instead.

The native runtime dependency is **not test-only**. ECDSA signing features are enabled
transitively even though no project signing call site was found. Offline Wasm normal/build
graphs for the contract workspace and both generated policies contain no crypto-bigint;
that does not remove the native runtime dependency.

### Contracts dependency reassessment (28 October 2026)

| Reassessed workspace | Dependency path on 28 October |
| --- | --- |
| Contracts, native tests | soroban-sdk 28.0.0 → soroban-env-host 28.0.2 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5 |

The original baseline table above remains historical; the current contracts lock inventory
records this reassessment. Root/runtime inventories and the original expiry are unchanged.

The generated policy and native contract-test dependencies move to SDK 28.0.0 /
stellar-accounts 0.8.0. The contracts host resolves to 28.0.2. Its `src/crypto/mod.rs`
is byte-identical to the previously reviewed hosts 26.1.3 and 29.0.1; its curve dependency
requirements still select the same elliptic-curve, ECDSA, P256, K256 and crypto-bigint
implementations. The affected verification/recovery arithmetic therefore remains reachable.
The accounts policy interface is used by generated policies; native mock-account tests now
exercise the 0.8 account implementation. Actual deployed-account compatibility is checked
separately against the recognized 0.7.3 account Wasm.

The contracts fingerprint is reassessed for this dependency update. Root and runtime
inventories, accepted limitations and the 10 November expiry remain unchanged. This is
continued bounded risk acceptance, not advisory remediation. See
[dependency compatibility](SOROBAN-DEPENDENCIES.md).

### Native runtime reassessment (4 November 2026)

The protocol-30 worker uses soroban-sdk 30.0.0-rc.1 and stable soroban-env-host 30.0.0.
Generated contracts remain on SDK 28. The runtime inventory records this source/dependency
reassessment; the original **10 November 2026 expiry is unchanged**.

Host 30's P256 verification, ECDSA signature parsing and K256 public-key recovery code is
byte-identical to host 29.0.1; `src/crypto/mod.rs` adds only the ML-DSA module declaration.
The verification/recovery host wrappers and elliptic-curve dependency requirements are also
unchanged. The locked affected versions remain crypto-bigint 0.5.5, elliptic-curve 0.13.8,
ECDSA 0.16.9, K256 0.13.4, P256 0.13.2 and primeorder 0.13.6. Affected public-input
verification/recovery arithmetic remains reachable; project signing still uses Ed25519.

The new ML-DSA functions decode verifying keys and signatures and verify them; their dependency
closure contains no crypto-bigint or elliptic-curve. This adds no ECDSA private-key operation.
The locked ML-DSA and ctutils versions are outside their published affected ranges; no
additional advisory exception is introduced. This is static source/dependency review, not a
timing or machine-code proof, and it does not fix RUSTSEC-2026-0387. The existing acceptance
limits and maintainer approval requirement remain in force.

### Expiry extension (11 November 2026)

The exception expired on 10 November with no compatible fixed chain available, so it is
extended to **11 December 2026 00:00 UTC**. Nothing else changes: the lock inventories, the
reviewed scope and the limits below are those of the 4 November reassessment, and the guard
still refuses any change to them.

Rechecked on crates.io on 11 November 2026: the newest published Soroban host, 30.0.0,
still requires p256 ^0.13.2, k256 ^0.13, ecdsa ^0.16.7 and elliptic-curve ^0.13.5, which
select crypto-bigint 0.5.x. The fixed crypto-bigint range (0.7.6 and later) is used by the
elliptic-curve 0.14 line (p256 and k256 0.14), which no published Soroban host depends on.
No project change since the 4 November reassessment adds a secret-scalar, signing or ECDH
use of the affected arithmetic; project signing still uses Ed25519.

The dated sections above state the expiry that was in force when each was written. This is
continued bounded risk acceptance, not remediation; the maintainer approving this change
accepts it, and [issue #94](https://github.com/gateway-fm/oz-policy-builder/issues/94)
stays open until the exception can be removed.

### Dependency inventory reassessment (3 December 2026)

The lock inventories for contracts and native execution were recalculated after the
Dalek updates. In contracts, the additional Dalek major version qualifies existing
lockfile references with version numbers. The resolved dependencies and checksums of
the reviewed packages and their direct callers are identical. In native execution,
the only resolved edge change in that inventory is `soroban-env-host` 30.0.0 moving
its direct `curve25519-dalek` dependency from 5.0.0 to 5.1.0. The host package and
the affected ECDSA and elliptic-curve package versions and checksums are identical.
The scope, owner and **11 December 2026 expiry** still apply to this acceptance.

### Generated policy lockfile (4 December 2026)

Every generated policy embeds `contracts/golden-transfer-policy/Cargo.lock`, with only its root
package renamed. That crate is excluded from the contracts workspace and resolved on its own, and
until now no cargo-deny pass read its lockfile. The gate now runs the licence and advisory passes
over it, holds its inventory, and refuses a committed single-policy lockfile that differs from it
in more than the root package name. Its affected chain is the one the 28 October reassessment
reviewed for contracts: soroban-sdk 28.0.0 → soroban-env-host 28.0.2 → elliptic-curve 0.13.8 →
crypto-bigint 0.5.5, with ECDSA 0.16.9, K256 0.13.4, P256 0.13.2 and primeorder 0.13.6, reached
on the host through `soroban-sdk`; `cargo tree` for `wasm32v1-none` finds no crypto-bigint. The
reviewed scope, owner and **11 December 2026 expiry** are unchanged.

### Expiry extension (4 December 2026)

The exception would expire on 11 December with no compatible fixed chain available, so it is
extended to **4 March 2027 00:00 UTC**. Nothing else changes: the lock inventories are the ones
recorded on 3 December for the three workspaces and on 4 December for the generated policy
lockfile, the reviewed scope and the limits below are unchanged, and the guard still refuses any
change to them.

Rechecked on crates.io on 4 December 2026: the newest published Soroban host, 30.0.1, still
requires p256 ^0.13.2, k256 ^0.13.3, ecdsa ^0.16.7 and elliptic-curve ^0.13.5, which select
crypto-bigint 0.5.x. No code or manifest in this tree uses p256, k256, ecdsa, elliptic-curve or
crypto-bigint directly; project signing still uses Ed25519.

This is continued bounded risk acceptance, not remediation. It requires acceptance by the
maintainer approving this change, and
[issue #94](https://github.com/gateway-fm/oz-policy-builder/issues/94) stays open until the
exception can be removed.

### Limits and removal

This review does not prove constant-time execution, exclude disclosure of confidential
offline inputs, or establish absence of every possible side channel. No timing study,
machine-code analysis or exhaustive dynamic reachability proof was performed. The risk
accepted is continued use of the vulnerable upstream package under the reviewed usage.

The advisory's published fixed range begins at 0.7.6; the pinned elliptic-curve 0.13.8
dependency requires crypto-bigint 0.5.x. A direct lockfile bump cannot satisfy it. An
unreviewed cryptographic backport or a changed Soroban host would require a separate
compatibility and security review.

Remove the exception as soon as a compatible fixed dependency chain is available. Reassess
before any new secret-scalar use, cryptographic signing/ECDH use, dependency change or
expiry extension. The lock inventory guard detects dependency changes; it does not inspect
source semantics or prove that future application changes preserve this review.

## RUSTSEC-2026-0620: curve25519-dalek AVX-512 backend

[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html): on x86_64,
curve25519-dalek's AVX-512 backend can compute a scalar multiplication on an attacker-chosen
Edwards or Ristretto point incorrectly. For ed25519-dalek the advisory's worst case is that a
valid signature under an attacker-chosen public key appears invalid. Versions 4.0.0 to 4.1.3 use
that backend only when compiled with a nightly compiler and run on a CPU with AVX-512 IFMA and VL.
5.1.0 fixes it; for 4.x the advisory's workaround is a stable compiler, or
`--cfg curve25519_dalek_backend="serial"`.

This is risk acceptance limited to builds with a stable compiler, not a fix. It requires
acceptance by the maintainer approving the change. IvanBelyakoff owns reassessment and removal.
The exception expires at **2027-03-04 00:00 UTC**. The required supply-chain gate refuses it once
expired, refuses changes to curve25519-dalek, ed25519-dalek or their direct dependents in the
three lockfiles below that lock 4.1.3, and refuses the tree when the applicability guard fails.

### Scope

| Lockfile | Uses of curve25519-dalek 4.1.3 |
| --- | --- |
| `contracts/Cargo.lock` (native tests) | soroban-env-host 28.0.2, directly and through ed25519-dalek 2.1.1, which soroban-sdk 28.0.0 and the differential test crate also use |
| `contracts/golden-transfer-policy/Cargo.lock` (every generated policy) | soroban-env-host 28.0.2, directly and through ed25519-dalek 2.2.0, which soroban-sdk 28.0.0 also uses |
| `execution-runtime/Cargo.lock` (native worker) | ed25519-dalek 2.2.0, used by soroban-env-host 30.0.0, soroban-sdk 30.0.0-rc.1 and the runtime crate itself; the host's own curve25519-dalek is 5.1.0 |
| `Cargo.lock` (CLI, MCP server) | None: it locks only 5.1.0 |

### Why stable builds and Wasm are unaffected

In 4.0.0 to 4.1.3 the AVX-512 backend is compiled only by a nightly compiler; a stable build
selects the AVX2 or the serial backend at run time, which the advisory lists as unaffected. The
backend exists only on x86_64, so arm64 builds are unaffected whatever the compiler. Every
`rust-toolchain.toml` in the tree pins 1.91.1, which the contracts workspace, the native worker
and each generated policy build with, and the container image builds from `rust:1.91.1`. No Wasm
build contains the crate: `cargo tree --target wasm32v1-none` finds no curve25519-dalek for the
generated policies or for the two contracts the workspace builds as Wasm, because soroban-sdk
pulls the host only into native builds.

### Applicability guard

The acceptance holds only while every build uses a stable compiler. Before cargo-deny runs,
`scripts/check-advisory-exception.py` refuses the tree, as git lists it (tracked files, and
untracked ones unless ignored), when:

- a `rust-toolchain` or `rust-toolchain.toml` pins anything but a numbered stable release;
- a workflow, shell script or Dockerfile selects a nightly toolchain (`+nightly…`,
  `rustup run nightly…`, `rustup override set nightly…` or its alias `add`,
  `rustup default nightly…`) for anything but `fmt`;
- a workflow, shell script or Dockerfile sets `RUSTUP_TOOLCHAIN` to anything but a numbered
  release or a value it reads from `rust-toolchain.toml`;
- there is a `.cargo/config` or `.cargo/config.toml`, which could change the compiler or its
  flags for every build;
- `deployment/cargo-config.toml`, which the image's entrypoint installs as
  `$CARGO_HOME/config.toml`, sets `build.rustc` or a rustc wrapper, any `rustflags`, or an `[env]`
  table (whose variables reach rustc too), or does not parse;
- a Dockerfile's Rust base image does not name a numbered stable release, or comes from a build
  argument;
- the root `Cargo.lock` holds a curve25519-dalek below 5.1.0: an ignore in `deny.toml` applies to
  every cargo-deny run, and the root workspace is outside this acceptance.

Setting the backend to `serial`, the advisory's workaround, stays allowed. The guard reads the
tree and nothing else: a toolchain chosen outside it, by a builder's environment or
`~/.cargo/config.toml`, or by whoever builds a generated policy with `+nightly`, is outside this
acceptance. This is a review of dependency paths and build configuration; no build of the
affected backend was run.

### Removal

Remove the exception when every audited lockfile resolves only curve25519-dalek 5.1.0 or later:
Soroban moving to ed25519-dalek 3 or later (or otherwise to curve25519-dalek 5.1.0 or later), and
this tree's differential test crate and native runtime, which depend on ed25519-dalek 2 directly,
moving with it. On crates.io on 4 December 2026, the newest Soroban host, 30.0.1, still requires
ed25519-dalek ^2.0.0, and SDK 30.0.0 ed25519-dalek ^2.1.1. Reassess before any change to the
inventories or the toolchain pins, before any build with a nightly compiler, and before extending
the expiry.
