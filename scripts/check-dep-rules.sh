#!/usr/bin/env bash
# Architecture §4.11: dependency rules are enforced in CI, not by convention.
# - evaluator must NEVER depend on codegen (differential-testing independence)
# - core crates must be transport- and async-free
set -euo pipefail
cd "$(dirname "$0")/.."

# The resolved graph with every feature on, so a forbidden crate is found however far down it
# sits and whichever feature brings it in. --locked: the gate must not rewrite the lockfile.
META="$(cargo metadata --format-version 1 --locked --all-features)"

# From a crate, every dependency it declares (normal, build or dev), then the normal and build
# dependencies of each crate reached: what building or testing it compiles. Prints a shortest path
# to each forbidden crate reached; exits 3 when the crate is not a workspace member.
WALK='
import json, sys
metadata, crate, forbidden = json.load(sys.stdin), sys.argv[1], set(sys.argv[2:])
names = {package["id"]: package["name"] for package in metadata["packages"]}
roots = [member for member in metadata["workspace_members"] if names[member] == crate]
if not roots:
    sys.exit(3)
edges = {node["id"]: node["deps"] for node in metadata["resolve"]["nodes"]}
paths, queue = {roots[0]: [crate]}, [roots[0]]
for package in queue:
    for dependency in edges[package]:
        kinds = {kind["kind"] for kind in dependency["dep_kinds"]}
        if package != roots[0] and not kinds & {None, "build"}:
            continue
        if dependency["pkg"] not in paths:
            paths[dependency["pkg"]] = paths[package] + [names[dependency["pkg"]]]
            queue.append(dependency["pkg"])
for path in sorted(paths.values()):
    if len(path) > 1 and path[-1] in forbidden:
        print(" -> ".join(path))
'

fail=0
# A rule that names a crate the workspace does not have is not a satisfied rule, it is an
# unasked question: the lookup returns nothing, no forbidden edge is found, and the gate
# reports success. That makes every rule here disableable by a typo, and makes a crate leaving
# the workspace silently take its rules with it. So an absent package stops the gate, and says
# something different from a violation — the two have opposite remedies. Removing a crate on
# purpose therefore means removing its name here too, which is the intended, visible step.
check_forbidden() {
    local crate="$1" reached status=0
    reached="$(printf '%s' "$META" | python3 -c "$WALK" "$@")" || status=$?
    if [ "$status" -eq 3 ]; then
        echo "NOT IN THE WORKSPACE: $crate — the rule naming it is checking nothing"
        echo "  (renamed, removed, or misspelled; if removed on purpose, drop its name here)"
        fail=1
        return
    fi
    [ "$status" -eq 0 ] || { echo "could not walk the dependency graph from $crate" >&2; exit 1; }
    if [ -n "$reached" ]; then
        printf '%s\n' "$reached" | sed 's/^/FORBIDDEN DEPENDENCY: /'
        fail=1
    fi
}

# Differential independence: the reference evaluator (and the harness that drives it)
# share nothing with codegen.
check_forbidden ozpb-evaluator ozpb-codegen
check_forbidden ozpb-harness ozpb-codegen

# Functional cores: no async runtimes, no transports, no RPC clients.
CORES="ozpb-domain ozpb-recorder-core ozpb-policy-spec ozpb-synthesizer ozpb-evaluator ozpb-codegen ozpb-harness ozpb-call-surface-core"
for c in $CORES; do
    check_forbidden "$c" tokio rmcp reqwest ureq stellar-rpc-client hyper axum
done

if [ "$fail" -ne 0 ]; then
    echo "dependency rules VIOLATED"
    exit 1
fi
echo "dependency rules OK"
