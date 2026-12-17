# Scout scan of the Soroban contracts

CoinFabrik Scout 0.3.19, a Soroban static analyzer on Stellar's
[list of security tools](https://developers.stellar.org/docs/tools/developer-tools/security-tools),
ran on 17 December 2026 against commit `f4bfdb4385f699bbe56ae403fa21d4251d4ffa51`. It analysed
the six contract crates in `contracts/`: the four reference generated policies, the live install
helper and a test-only target. This is the self-service tooling scan that the
[Audit Bank rules](https://stellar.gitbook.io/scf-handbook/supporting-programs/audit-bank/official-rules)
ask an applicant to bring, with a remediation plan for critical, high and medium findings.

Scout reported 10 critical, 1 medium, no minor and 9 enhancement items. Each critical and medium
item was checked against the code it names, and all 11 are false positives. Nothing in the scan
calls for a code change.

## Results

| Crate (`contracts/…`) | Scout status | Critical | Medium | Minor | Enhancement |
| --- | --- | ---: | ---: | ---: | ---: |
| `golden-transfer-policy` | Analyzed | 2 | 0 | 0 | 1 |
| `range-transfer-policy` | Analyzed | 2 | 0 | 0 | 1 |
| `soroswap-swap-policy` | Analyzed | 2 | 0 | 0 | 1 |
| `two-payment-policy` | Analyzed | 2 | 0 | 0 | 1 |
| `atomic-live-helper` | Analyzed | 1 | 1 | 0 | 1 |
| `authorized-target-fixture` | Analyzed | 1 | 0 | 0 | 4 |
| Total | | 10 | 1 | 0 | 9 |

Every crate reports Scout's `Analyzed` status, and every finding names a line in that crate, so
the analyzer compiled and read each one. Version 0.3.16 could not build these contracts at all
([ECOSYSTEM-CONFORMANCE.md](ECOSYSTEM-CONFORMANCE.md) §7).

## Each finding

Line numbers are at the scanned commit.

| Crate | Scout rule | Severity | Where | Disposition |
| --- | --- | --- | --- | --- |
| each generated policy | `integer_overflow_or_underflow` | critical | `src/contract.rs`, `count + 1u32` (golden and range 367, two-payment 369, Soroswap 371) | False positive |
| each generated policy | `integer_overflow_or_underflow` | critical | `src/contract.rs`, `MAX_CALLS - (count + 1u32)` (the next line) | False positive |
| `atomic-live-helper` | `integer_overflow_or_underflow` | critical | `src/lib.rs:148`, `roles[i + 1..]` | False positive |
| `atomic-live-helper` | `dos_unexpected_revert_with_storage` | medium | `src/lib.rs:173`, `policies.set(…)` | False positive |
| `authorized-target-fixture` | `integer_overflow_or_underflow` | critical | `src/lib.rs:24`, `balance - amount` | False positive |
| all six | `soroban_version` | enhancement | `src/lib.rs:1` | Not taken now |
| `authorized-target-fixture` | `assert_violation` | enhancement | `src/lib.rs:16` and `:23` | Not taken |
| `authorized-target-fixture` | `storage_change_events` | enhancement | `src/lib.rs:14` | Not taken |

**The call counter in the generated policies.** Just before both expressions, `enforce` panics
with `CallCountExceeded` when `count >= MAX_CALLS`. Any execution that reaches them therefore has
`count + 1 <= MAX_CALLS <= u32::MAX`. The increment fits in a `u32`, and the subtraction cannot
go below zero. The generator emits the guard and both expressions as one block
(`crates/codegen/src/lib.rs`), so no generated policy has one without the other. The boundary is
tested: `generated_suite_commits_permits_and_rolls_back_a_later_denial`
(`contracts/differential/tests/generated_suite.rs`) runs the cap's last permitted call and then
expects `CallCountExceeded` on the next one.

**The helper's alias check.** `i` indexes a fixed array of six addresses, so `i + 1` is at most 6,
and `roles[6..]` is an empty slice.

**The helper's policy map.** The rule fires on a `Map::set` in a function that calls no
`require_auth`, because an unauthenticated caller could grow stored data. Here `policies` is a
`Map` built in memory during the call, holding one entry, and passed to the account's
`add_context_rule` as an argument. It is never written to contract storage.

**The test target's subtraction.** The function first asserts `amount > 0` and
`balance >= amount`, so `balance - amount` lies between zero and `balance`.

**SDK version.** Scout flags `soroban-sdk` 28.0.0 as older than 30.0.0, without naming an
advisory. Generated policies implement the `stellar-accounts` policy interface. Its latest
release, 0.8.0, requires `soroban-sdk` 28, and so does OpenZeppelin's 0.9.0-rc.1 release
candidate of 4 December 2026. The contracts move to a newer SDK together with a
`stellar-accounts` release that uses it ([SOROBAN-DEPENDENCIES.md](SOROBAN-DEPENDENCIES.md)).

**The test target's style suggestions.** `authorized-target-fixture` is a test-only contract that
the pinned-account gate (`scripts/test-pinned-account-authorization.sh`) builds and runs. Typed
errors and a storage event would not change what that gate checks.

## Remediation plan

Scout found no real critical, high or medium issue, so nothing from this scan has to be fixed
before the audit.
The eight policy findings are false only because the counter guard sits in front of the
arithmetic. A change to the emitted counter block has to keep that guard, and the boundary test
above holds it.

Run the scan again on the audit's revision if any crate in `contracts/` or its lockfile has
changed since `f4bfdb43`. A policy generated from another spec has not been scanned, and the
four reference policies do not exercise every branch of the templates.

## How it was run

The source is a `git archive` of the scanned commit. It is mounted read-only into CoinFabrik's
`coinfabrik/scout` image, pinned by digest. Scout reads its detector sources from the image
(`--local-detectors`, `--scout-source`) and builds them with `nightly-2025-09-18`.
`SCOUT_OFFLINE=1` turns off its telemetry and update checks, but not all network access: rustup
installed the policies' pinned Rust 1.91.1 from their `rust-toolchain.toml`, and Scout built its
lint driver after resolving that driver's dependencies from crates.io. The digest fixes the
analyzer and its detector sources, then, but a later run can build the driver from newer
dependencies. With `--locked`, each policy is built from its own committed lockfile, and the
helper and the test target from `contracts/Cargo.lock`.

```sh
rev=f4bfdb4385f699bbe56ae403fa21d4251d4ffa51
stage=$(mktemp -d)
git archive --format=tar "$rev" contracts crates Cargo.toml Cargo.lock | tar -xf - -C "$stage"
mkdir -p scout-reports
docker run --rm --platform linux/amd64 --cap-drop ALL --security-opt no-new-privileges \
  -e SCOUT_OFFLINE=1 -v "$stage:/source:ro" -v "$PWD/scout-reports:/reports" \
  --entrypoint /bin/bash \
  coinfabrik/scout@sha256:cd0cf6ae9687a340b8a511449c6594a7618475a94addacfb42ed233dd566647a -c '
set -uo pipefail
export CARGO_TARGET_DIR=/build-target CARGO_TERM_COLOR=never
mkdir -p /scan-output
for name in golden-transfer-policy range-transfer-policy soroswap-swap-policy \
            two-payment-policy atomic-live-helper authorized-target-fixture; do
  cd "/source/contracts/$name" || exit 1
  args=(--locked)
  case "$name" in
    atomic-live-helper|authorized-target-fixture) args+=(--package "ozpb-$name") ;;
  esac
  cargo scout-audit --local-detectors /scout-audit/nightly --scout-source /scout-audit \
    --output-format json --output-path "/scan-output/$name.json" -- "${args[@]}" \
    > "/reports/$name.log" 2>&1
  printf "%s\t%s\n" "$name" "$?" >> /reports/exit-status.tsv
  cp /scan-output/"$name".json /reports/
done'
```

All six runs exited 0. An earlier attempt asked for JSON and SARIF together and wrote straight
to the mounted directory. It stopped with a broken-pipe error after analysing the first crate. The
command above asks for JSON only, writes inside the container and copies each report out. Each
JSON report lists the findings in the tables above.

Scout is not a gate. It ran once, by hand, and CI does not run it. Whether 0.3.19 still exits 0
after analysing nothing has not been measured.
