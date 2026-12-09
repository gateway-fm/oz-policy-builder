#!/usr/bin/env bash
# License & supply-chain gate (architecture §4.11 engineering gate).
#
# Enforces the RFP's "open source, permissive license" requirement across the ENTIRE
# dependency tree — our own crates (Apache-2.0 OR MIT) plus every transitive dependency — for
# the toolkit, on-chain contracts and native execution workspaces, and for the lockfile every
# generated policy embeds. Also verifies crates come only from allowed sources and flags known
# security advisories. Config: deny.toml.
#
# licenses/bans/sources are deterministic and offline. The advisory check needs the RustSec
# database (network), and this release/CI gate fails closed when that database cannot be checked.
# Use `scripts/verify-phase1.sh --offline` for the explicitly reduced, network-free gate.
#
# The first failing pass stops the gate. `--keep-going` is the daily advisory run's mode
# (.github/workflows/advisories.yml): every pass runs and the gate fails at the end, naming each
# pass that failed, so a failure in one lockfile does not hide a new advisory in another. It
# switches no pass off and fails whenever the default mode would.
set -euo pipefail
cd "$(dirname "$0")/.."

keep_going=false
case "$*" in
    "") ;;
    --keep-going) keep_going=true ;;
    *) echo "usage: check-licenses.sh [--keep-going]" >&2; exit 2 ;;
esac
failures=""
pass() {
    local label=$1 status=0
    shift
    "$@" || status=$?
    [ "$status" -eq 0 ] && return 0
    "$keep_going" || exit "$status"
    echo "FAILED: $label (exit $status); the remaining passes still run" >&2
    failures+="  $label"$'\n'
}

# Check each accepted advisory's expiry, reviewed inventories and applicability before any is ignored.
pass "advisory exceptions: expiry, inventories and applicability" \
    python3 scripts/check-advisory-exception.py

# Every generated policy embeds contracts/golden-transfer-policy/Cargo.lock with only its root
# package renamed (codegen's emit_lockfile), and the other committed single-policy crates must
# carry exactly that file, so the passes over the generated lockfile below speak for all of them.
pass "committed policy lockfiles match the one generated policies embed" python3 -I - <<'PY'
import pathlib, sys, tomllib

def root_line(crate):
    return 'name = "%s"\n' % tomllib.loads((crate / "Cargo.toml").read_text())["package"]["name"]

generated = pathlib.Path("contracts/golden-transfer-policy")
text = (generated / "Cargo.lock").read_text()
line = root_line(generated)
if text.count(line) != 1:
    sys.exit(f"{generated}/Cargo.lock: its root package line {line.strip()!r} must appear exactly once")
for lock in sorted(pathlib.Path("contracts").glob("*/Cargo.lock")):
    if lock.parent != generated and lock.read_text() != text.replace(line, root_line(lock.parent)):
        sys.exit(f"{lock} differs from {generated}/Cargo.lock in more than its root package name; "
                 "generated policies embed that lockfile, so copy it and rename the root package")
PY

# Pinned: advisory-database handling and lint defaults are part of this gate's meaning, so a
# different version can legitimately produce a different verdict. CI installs exactly this one.
EXPECTED_DENY_VERSION="0.20.2"
if ! command -v cargo-deny >/dev/null 2>&1; then
    echo "cargo-deny not installed:"
    echo "  cargo install cargo-deny --locked --version ${EXPECTED_DENY_VERSION}"
    exit 1
fi
HAVE=$(cargo deny --version 2>/dev/null | awk '{print $2}')
if [ "$HAVE" != "$EXPECTED_DENY_VERSION" ]; then
    echo "  note: cargo-deny ${HAVE} (CI pins ${EXPECTED_DENY_VERSION}); verdicts may differ"
fi

echo "== toolkit workspace: licenses · bans · sources =="
pass "toolkit workspace: licenses · bans · sources" cargo deny --locked check licenses bans sources

echo "== contracts workspace (on-chain deliverables): licenses · bans · sources =="
# One shared config over two very different dependency graphs, so each run reports entries the
# OTHER one needs as "not encountered". Silenced per side rather than globally, because the day an
# entry is unused by BOTH trees that warning is the only thing that says so — and it is still
# emitted by the side that owns the entry.
#
# Here: every allowed licence and the `webpki-roots` exception belong to the toolkit tree, so this
# run has nothing to say about them. A rejected licence or a disallowed source still fails.
pass "contracts workspace: licenses · bans · sources" \
    cargo deny --locked --manifest-path contracts/Cargo.toml --config deny.toml check licenses bans sources \
    -A license-not-encountered -A license-exception-not-encountered

echo "== native execution workspace: licenses · bans · sources =="
pass "native execution workspace: licenses · bans · sources" \
    cargo deny --locked --manifest-path execution-runtime/Cargo.toml --config deny.toml check licenses bans sources \
    -A license-not-encountered -A license-exception-not-encountered

echo "== lockfile every generated policy embeds: licenses · bans · sources =="
# Excluded from the contracts workspace and resolved on its own, so its versions can differ from
# contracts/Cargo.lock even though `differential` builds the same crate there.
pass "generated policy lockfile: licenses · bans · sources" \
    cargo deny --locked --manifest-path contracts/golden-transfer-policy/Cargo.toml --config deny.toml \
    check licenses bans sources -A license-not-encountered -A license-exception-not-encountered

echo "== security advisories (RustSec; all workspaces; fail closed) =="
# Runs over all workspaces — contracts and native execution have separate
# Soroban SDK dependency graphs. A missing/unreachable database is not evidence that the dependency
# tree is safe, so cargo-deny's non-zero verdict is propagated unchanged.
# Three shared ignores belong to the Soroban trees (the temporary crypto-bigint and
# curve25519-dalek exceptions and an unmaintained build-time macro crate), so this run cannot
# match them; it is the shared-config artefact above, silenced on the side that does not own
# them. The contracts run below keeps the warning, which is where a stale Soroban ignore would
# surface.
# The chrono ignore (RUSTSEC-2026-0543) is the reverse: it belongs to this toolkit tree,
# reached through rmcp, so the contracts run always warns that it was not detected there —
# expected, not a stale entry. Silencing the warning here means nothing reports the chrono
# ignore going stale: re-check it by hand on every rmcp upgrade, as its entry in deny.toml says.
pass "toolkit workspace: advisories" cargo deny --locked check advisories -A advisory-not-detected
pass "contracts workspace: advisories" \
    cargo deny --locked --manifest-path contracts/Cargo.toml --config deny.toml check advisories
pass "native execution workspace: advisories" \
    cargo deny --locked --manifest-path execution-runtime/Cargo.toml --config deny.toml check advisories -A advisory-not-detected
# The contracts run above is where a stale Soroban ignore surfaces; this one silences it like the
# native run, since the toolkit's chrono ignore is never detected here either.
pass "generated policy lockfile: advisories" \
    cargo deny --locked --manifest-path contracts/golden-transfer-policy/Cargo.toml --config deny.toml \
    check advisories -A advisory-not-detected

if [ -n "$failures" ]; then
    printf 'LICENSE & SUPPLY-CHAIN GATE FAILED; the passes that failed:\n%s' "$failures" >&2
    exit 1
fi
echo "LICENSE & SUPPLY-CHAIN GATE PASSED"
