#!/usr/bin/env bash
# The negative case for `check-publication-allowlist.sh`, and the one that runs anywhere.
#
# `docs/architecture.md` §6.5 states that CI verifies the negative case — "a planted sentinel
# file/fingerprint must fail publication". That promise had no implementation. In CI the private
# root does not exist, so the byte-for-byte half cannot run at all, and the only thing left was
# two money-shaped regexes over the tree: a gate reporting OK about a comparison it never made.
#
# This is that missing test. It plants sentinels into a scratch tree and asserts the gate refuses
# them, which needs no private root and so means the same thing on a developer machine and on a
# CI runner. It tests the real script against real git objects, not a mock of it.
set -uo pipefail
cd "$(dirname "$0")/.."
# Both change what the gate reads: a root set in the caller's environment would replace the
# scratch root below with a real one, and a scan mode would change every case's meaning.
unset OZPB_PRIVATE_ROOT OZPB_PUBLICATION_SCAN

GATE="$PWD/scripts/check-publication-allowlist.sh"
fail=0

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A scratch repository with its own private root beside it, laid out the way the gate expects:
# the root is the parent of the checkout, and the gate finds it from `--git-common-dir`.
ROOT="$WORK/root"
REPO="$ROOT/repo"
mkdir -p "$REPO"
git -C "$REPO" init -q -b main
git -C "$REPO" config user.email test@example.invalid
git -C "$REPO" config user.name "Gate Test"
mkdir -p "$REPO/scripts"
cp "$GATE" "$REPO/scripts/check-publication-allowlist.sh"

# The private document the public tree must never carry, and a hidden one, since hidden files
# were once skipped when reading the root.
printf 'internal planning, do not publish\n' > "$ROOT/SENTINEL-PRIVATE.md"
printf 'SENTINEL_TOKEN=do-not-publish\n' > "$ROOT/.sentinel-env"

commit_and_run() {
    git -C "$REPO" add -A
    git -C "$REPO" commit -q -m "case" --no-verify
    ( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )
}

expect_refused() {
    local label="$1" needle="$2" output
    output="$(commit_and_run)"
    local status=$?
    if [ "$status" -eq 0 ]; then
        echo "FAIL: $label — the gate passed a tree it must refuse"
        printf '%s\n' "$output" | sed 's/^/    /'
        fail=1
    elif ! grep -qF -- "$needle" <<<"$output"; then
        echo "FAIL: $label — refused, but not for the stated reason (wanted /$needle/)"
        printf '%s\n' "$output" | sed 's/^/    /'
        fail=1
    else
        echo "ok: $label"
    fi
}

expect_clean() {
    local label="$1" output
    output="$(commit_and_run)"
    local status=$?
    if [ "$status" -ne 0 ]; then
        echo "FAIL: $label — the gate refused a tree that carries nothing private"
        printf '%s\n' "$output" | sed 's/^/    /'
        fail=1
    else
        echo "ok: $label"
    fi
}

# The control comes first: without it, every case below could be passing because the gate
# refuses everything.
printf '# public readme\n' > "$REPO/README.md"
expect_clean "a tree with nothing planted is accepted"

# 1. The private document, under its own name.
cp "$ROOT/SENTINEL-PRIVATE.md" "$REPO/SENTINEL-PRIVATE.md"
expect_refused "a private document committed under its own name" "FORBIDDEN FILE committed to the public tree"
rm "$REPO/SENTINEL-PRIVATE.md"

# 2. The same bytes under an innocuous name — the case a filename list cannot catch.
cp "$ROOT/SENTINEL-PRIVATE.md" "$REPO/docs-release-notes.md"
expect_refused "the same bytes under another name" "byte-identical"
rm "$REPO/docs-release-notes.md"

# 3. Its name merely cited, without the bytes.
printf 'see SENTINEL-PRIVATE.md for the plan\n' > "$REPO/notes.md"
expect_refused "a private document cited by name" "PRIVATE DOCUMENT named in the public tree"
rm "$REPO/notes.md"

# 4. A hidden private file's bytes, under a visible name. Hidden files were once skipped when
#    reading the private root, which made this exact tree pass.
cp "$ROOT/.sentinel-env" "$REPO/config-sample.txt"
expect_refused "a hidden private file's bytes under a visible name" "byte-identical"
rm "$REPO/config-sample.txt"

# 5. The fingerprint, with no file involved at all — the half that runs where there is no
#    private root, so this is the case CI would otherwise be relying on alone.
# The figure is assembled at run time from parts that are not money-shaped on their own, so
# this file carries no such literal itself. Writing one here would put exactly the shape the
# gate exists to keep out into a tracked file — the mistake the gate's own header records.
printf 'the award was $%s,%s in total\n' 12 345 > "$REPO/pitch.md"
expect_refused "a money-shaped figure in the tree" "FORBIDDEN CONTENT fingerprint"
# Removed in a commit of its own, so the cases below start from a clean tree and each refusal
# is for the reason that case plants.
rm "$REPO/pitch.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "removes the figure" --no-verify

# 6. A secret that is in the commit but not in the working copy. This is the shape the gate was
#    blind to while it hashed the filesystem: the read failed, the loop continued, OK was
#    printed. Built by writing the tree directly, so the path never exists on disk.
blob="$(git -C "$REPO" hash-object -w --no-filters -- "$ROOT/SENTINEL-PRIVATE.md")"
idx="$WORK/scratch.index"
GIT_INDEX_FILE="$idx" git -C "$REPO" read-tree HEAD
GIT_INDEX_FILE="$idx" git -C "$REPO" update-index --add --cacheinfo "100644,$blob,docs/notes.md"
tree="$(GIT_INDEX_FILE="$idx" git -C "$REPO" write-tree)"
commit="$(echo planted | git -C "$REPO" commit-tree "$tree" -p HEAD)"
if [ -e "$REPO/docs/notes.md" ]; then
    echo "FAIL: the planted path exists on disk, so this case would not prove anything"
    fail=1
elif output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh "$commit" 2>&1 )"; then
    echo "FAIL: a secret present in the commit and absent from the working copy was passed"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
elif ! grep -qF "docs/notes.md is byte-identical" <<<"$output"; then
    echo "FAIL: a secret in the commit was refused, but not for its bytes"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: a secret in the commit but not in the working copy"
fi

# 7. A secret added in one commit and deleted in the next. The tip tree is clean, so scanning
#    only the tip passes it — while pushing the branch publishes the blob in history.
git -C "$REPO" checkout -q -b add-then-delete
cp "$ROOT/SENTINEL-PRIVATE.md" "$REPO/transient.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "adds it" --no-verify
added="$(git -C "$REPO" rev-parse HEAD)"
rm "$REPO/transient.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "deletes it" --no-verify
tip="$(git -C "$REPO" rev-parse HEAD)"
if ! ( cd "$REPO" && bash scripts/check-publication-allowlist.sh "$tip" >/dev/null 2>&1 ); then
    echo "FAIL: the tip tree should be clean, so this case is not testing what it claims"
    fail=1
elif ( cd "$REPO" && bash scripts/check-publication-allowlist.sh "$added" "$tip" >/dev/null 2>&1 ); then
    echo "FAIL: a blob added and then deleted in the same range was passed"
    fail=1
else
    echo "ok: a secret added in one commit and deleted in the next"
fi
git -C "$REPO" checkout -q main

# 8. A ref whose name contains a slash. `sed "s/^${REF}://"` made `/` the delimiter, sed failed,
#    `|| true` swallowed it and the fingerprint scan was skipped while the gate printed OK.
git -C "$REPO" checkout -q -b feature/slashed
printf 'the total was $%s,%s\n' 12 345 > "$REPO/pitch.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "planted" --no-verify
if ( cd "$REPO" && bash scripts/check-publication-allowlist.sh feature/slashed >/dev/null 2>&1 ); then
    echo "FAIL: a slash in the ref name skipped the fingerprint scan"
    fail=1
else
    echo "ok: a ref name containing a slash still scans"
fi
git -C "$REPO" checkout -q main
git -C "$REPO" branch -qD feature/slashed

# 9. A private document the script cannot read must fail closed: omitting it would drop it from
#    the comparison, and a copy of it committed under another name would then pass.
chmod 000 "$ROOT/SENTINEL-PRIVATE.md"
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "FAIL: an unreadable private document was skipped rather than failing closed"
    fail=1
elif ! grep -qF "could not be read" <<<"$output"; then
    echo "FAIL: an unreadable private document was refused, but not for being unreadable"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: an unreadable private document fails closed"
fi
chmod 644 "$ROOT/SENTINEL-PRIVATE.md"

# 10. A private root that exists but holds nothing to compare must not report success: that is
#    indistinguishable from the strong half having run and found nothing.
EMPTY_ROOT="$WORK/empty"
EMPTY_REPO="$EMPTY_ROOT/repo"
mkdir -p "$EMPTY_REPO/scripts"
git -C "$EMPTY_REPO" init -q -b main
git -C "$EMPTY_REPO" config user.email test@example.invalid
git -C "$EMPTY_REPO" config user.name "Gate Test"
cp "$GATE" "$EMPTY_REPO/scripts/check-publication-allowlist.sh"
printf '# nothing to see\n' > "$EMPTY_REPO/README.md"
git -C "$EMPTY_REPO" add -A
git -C "$EMPTY_REPO" commit -q -m "empty root" --no-verify
if output="$( cd "$EMPTY_REPO" && bash scripts/check-publication-allowlist.sh --require-private-root HEAD 2>&1 )"; then
    echo "FAIL: an empty private root reported success where the comparison was demanded"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: an empty private root is refused rather than passed"
fi

# 11. The mirror of case 10, and the one that matters most for CI: without the flag, a checkout
#     whose parent holds no private documents must pass. A runner's checkout sits under a
#     workspace directory that exists and is empty of them, and making that a failure broke
#     every clean build until this case existed to say so.
if output="$( cd "$EMPTY_REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "ok: a checkout with no private root beside it passes when the comparison is not demanded"
else
    echo "FAIL: a runner-shaped checkout was refused — this breaks CI on every clean build"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
fi

# 12. A file below the private root's top level, under any name. Its name says nothing (they are
#     README.md and the like), so its bytes are what is compared. Kept in a subdirectory, the
#     same bytes were never read at all.
mkdir -p "$ROOT/evidence/run-1"
printf 'nested private evidence, not for publication\n' > "$ROOT/evidence/run-1/notes.txt"
cp "$ROOT/evidence/run-1/notes.txt" "$REPO/report.txt"
expect_refused "a nested private file's bytes under another name" \
    "report.txt is byte-identical to $ROOT/evidence/run-1/notes.txt"
rm "$REPO/report.txt"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "removes the copy" --no-verify

# 13. A private copy of a file that is already public is not a leak: the blob is reachable from
#     the remote's main branch. Kept nested and at the top level, as retained evidence is.
mkdir -p "$REPO/docs"
printf '# a published guide\n' > "$REPO/docs/guide.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "publishes a guide" --no-verify
git -C "$REPO" update-ref refs/remotes/origin/main HEAD
cp "$REPO/docs/guide.md" "$ROOT/evidence/run-1/guide.md"
cp "$REPO/docs/guide.md" "$ROOT/GUIDE-COPY.md"
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "ok: private copies of a blob already on origin/main are not refused"
else
    echo "FAIL: a private copy of a file already public on origin/main was refused"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
fi

# 14. A copy of a file bound for publication, not yet on main, is declared in the private root's
#     allow list by blob id and reason. Without the entry the same tree is refused, so the entry
#     is what passes it.
printf 'release notes draft, bound for publication\n' > "$ROOT/RELEASE-DRAFT.md"
cp "$ROOT/RELEASE-DRAFT.md" "$REPO/docs/release-notes.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "adds release notes" --no-verify
draft="$(git -C "$REPO" hash-object -- "$ROOT/RELEASE-DRAFT.md")"
printf '# blob id, reason\n%s release notes, published with the next release\n' "$draft" \
    > "$ROOT/.publication-allowlist"
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "ok: an allow-listed copy is not refused"
else
    echo "FAIL: a copy declared in the private allow list was refused"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
fi
printf '# no entries\n' > "$ROOT/.publication-allowlist"
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "FAIL: the same copy passed without its allow-list entry, so case 14 proves nothing"
    fail=1
elif ! grep -qF "docs/release-notes.md is byte-identical" <<<"$output"; then
    echo "FAIL: the copy without its entry was refused for another reason"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: without its allow-list entry the copy is refused"
fi
printf 'not an entry\n' > "$ROOT/.publication-allowlist"
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )" \
        || ! grep -qF "allow list" <<<"$output"; then
    echo "FAIL: a malformed allow list did not stop the gate"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: a malformed allow list stops the gate"
fi
rm "$ROOT/.publication-allowlist" "$REPO/docs/release-notes.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "removes the notes" --no-verify

# 15. An empty private file is the empty blob, which every empty tracked file also is. It says
#     nothing about either, so it is not compared, at the top level or below it.
: > "$ROOT/EMPTY-PLACEHOLDER.md"
: > "$ROOT/evidence/run-1/empty.log"
: > "$REPO/.keep"
expect_clean "an empty private file matches no empty tracked file"
rm "$ROOT/EMPTY-PLACEHOLDER.md" "$ROOT/evidence/run-1/empty.log"

# 16. A figure in a file with a NUL byte. `git grep -I` treats such a file as binary and skips
#     it, so the figure passed.
printf 'header\0the award was $%s,%s\n' 12 345 > "$REPO/data.bin"
expect_refused "a money-shaped figure in a file with a NUL byte" "FORBIDDEN CONTENT fingerprint"
rm "$REPO/data.bin"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "removes the binary" --no-verify

# 17. History. CI checks out one commit's history and scans every blob in it, because a figure
#     added in one commit and removed in the next is published with the history all the same.
#     In a repository with no private root, so only the fingerprint can refuse.
if output="$( cd "$EMPTY_REPO" && OZPB_PUBLICATION_SCAN=history bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "ok: a history with nothing planted passes the history scan"
else
    echo "FAIL: the history scan refused a history with nothing planted"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
fi
printf 'the total was $%s,%s\n' 12 345 > "$EMPTY_REPO/pitch.md"
git -C "$EMPTY_REPO" add -A && git -C "$EMPTY_REPO" commit -q -m "adds a figure" --no-verify
rm "$EMPTY_REPO/pitch.md"
git -C "$EMPTY_REPO" add -A && git -C "$EMPTY_REPO" commit -q -m "removes it" --no-verify
if ! ( cd "$EMPTY_REPO" && bash scripts/check-publication-allowlist.sh HEAD >/dev/null 2>&1 ); then
    echo "FAIL: the tip tree should pass, so case 17 is not testing history"
    fail=1
elif output="$( cd "$EMPTY_REPO" && OZPB_PUBLICATION_SCAN=history bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "FAIL: a figure removed from the tip but kept in history passed the history scan"
    fail=1
elif ! grep -qF "FORBIDDEN CONTENT fingerprint" <<<"$output" || ! grep -qF "pitch.md" <<<"$output"; then
    echo "FAIL: the history scan refused, but not for the figure in pitch.md"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: a figure only in history is refused by the history scan"
fi
if ( cd "$EMPTY_REPO" && OZPB_PUBLICATION_SCAN=everything bash scripts/check-publication-allowlist.sh HEAD >/dev/null 2>&1 ); then
    echo "FAIL: an unknown scan mode was accepted"
    fail=1
else
    echo "ok: an unknown scan mode stops the gate"
fi

# 18. A shallow clone's history stops at its boundary, so a history scan there reads only part of
#     what pushing publishes. It must refuse rather than report the part as the whole; the tree
#     scan reads only the tip, which a shallow clone holds in full.
SHALLOW="$WORK/shallow/repo"
git clone -q --depth 1 "file://$EMPTY_REPO" "$SHALLOW"
if output="$( cd "$SHALLOW" && OZPB_PUBLICATION_SCAN=history bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "FAIL: a history scan in a shallow clone reported success"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
elif ! grep -qF "shallow" <<<"$output"; then
    echo "FAIL: a history scan in a shallow clone was refused, but not for being shallow"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: a history scan refuses a shallow clone"
fi
if ( cd "$SHALLOW" && bash scripts/check-publication-allowlist.sh HEAD >/dev/null 2>&1 ); then
    echo "ok: the tree scan still runs in a shallow clone"
else
    echo "FAIL: the tree scan refused a shallow clone"
    fail=1
fi

# 19. Another repository's checkout under the private root, such as the confidential source's.
#     The walk does not enter a directory holding `.git`, but the files that checkout tracks at
#     HEAD are compared by content. A remote that only resembles this repository's name does not
#     exempt it.
PRIVATE_REPO="$ROOT/private-repo"
mkdir -p "$PRIVATE_REPO/docs"
git -C "$PRIVATE_REPO" init -q -b main
git -C "$PRIVATE_REPO" config user.email test@example.invalid
git -C "$PRIVATE_REPO" config user.name "Gate Test"
git -C "$PRIVATE_REPO" remote add origin git@github.com:gateway-fm/oz-policy-builder-private.git
printf 'private repository plan, not for publication\n' > "$PRIVATE_REPO/docs/plan.md"
git -C "$PRIVATE_REPO" add -A && git -C "$PRIVATE_REPO" commit -q -m "private" --no-verify
cp "$PRIVATE_REPO/docs/plan.md" "$REPO/roadmap.md"
expect_refused "a file another checkout under the private root tracks" \
    "roadmap.md is byte-identical to $PRIVATE_REPO/docs/plan.md"
rm "$REPO/roadmap.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "removes the roadmap" --no-verify

# 20. Checkouts of this repository itself are not private: a worktree of it, and a clone whose
#     origin names it, carry its own files, and an unpushed branch must not read as a leak. The
#     same clone with another origin is compared, which is what makes the pass mean something.
printf 'a public draft not yet on main\n' > "$REPO/docs/draft.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "adds a draft" --no-verify
git -C "$REPO" worktree add -q --detach "$ROOT/repo-worktree" HEAD
git clone -q "$REPO" "$ROOT/repo-clone"
git -C "$ROOT/repo-clone" remote set-url origin https://github.com/gateway-fm/oz-policy-builder.git
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "ok: this repository's own worktree and clone are not compared"
else
    echo "FAIL: a checkout of this repository was compared as private"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
fi
git -C "$ROOT/repo-clone" remote set-url origin https://example.invalid/another-repository.git
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "FAIL: a clone of another origin was not compared, so case 20 proves nothing"
    fail=1
elif ! grep -qF "docs/draft.md is byte-identical to $ROOT/repo-clone/docs/draft.md" <<<"$output"; then
    echo "FAIL: the clone of another origin was refused for another reason"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: a clone with another origin is compared"
fi
git -C "$REPO" worktree remove --force "$ROOT/repo-worktree"
rm -rf "$ROOT/repo-clone" "$REPO/docs/draft.md"
git -C "$REPO" add -A && git -C "$REPO" commit -q -m "removes the draft" --no-verify

# 21. A checkout this gate cannot read may hold the document the comparison is for, so it stops
#     the gate rather than being skipped.
mkdir -p "$ROOT/broken-checkout"
printf 'gitdir: %s\n' "$WORK/no-such-gitdir" > "$ROOT/broken-checkout/.git"
if output="$( cd "$REPO" && bash scripts/check-publication-allowlist.sh HEAD 2>&1 )"; then
    echo "FAIL: an unreadable checkout under the private root was skipped"
    fail=1
elif ! grep -qF "$ROOT/broken-checkout" <<<"$output"; then
    echo "FAIL: an unreadable checkout was refused, but not by name"
    printf '%s\n' "$output" | sed 's/^/    /'
    fail=1
else
    echo "ok: an unreadable checkout under the private root stops the gate"
fi
rm -rf "$ROOT/broken-checkout"

if [ "$fail" -ne 0 ]; then
    echo "publication allowlist self-test FAILED"
    exit 1
fi
echo "publication allowlist self-test passed (the planted sentinel fails publication)"
