#!/usr/bin/env bash
# Run `cargo test --locked` with the given arguments, and fail unless each named test passed.
#
# Cargo exits 0 when its filters match no test, so a run of #[ignore]d tests stays green after
# the test it exists for is renamed, removed or no longer ignored. This shows Cargo's output and
# then requires the line `test NAME ... ok` for every NAME, which is the test's full path
# (`tests::name` for a unit test in a `tests` module).
#
# usage: bash scripts/run-required-tests.sh NAME... -- [CARGO_TEST_ARGUMENT...]
set -euo pipefail

usage() {
    echo "usage: bash scripts/run-required-tests.sh NAME... -- [CARGO_TEST_ARGUMENT...]" >&2
    exit 2
}

required=()
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    case "$1" in
        "" | -*) usage ;;
    esac
    required+=("$1")
    shift
done
[ "$#" -gt 0 ] && [ "${#required[@]}" -gt 0 ] || usage
shift

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo test --locked "$@" | tee "$log"
for name in "${required[@]}"; do
    grep -Fqx -- "test $name ... ok" "$log" || {
        echo "required test did not run and pass: $name" >&2
        exit 1
    }
done
