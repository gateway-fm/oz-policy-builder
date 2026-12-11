#!/usr/bin/env bash
# Architecture §6.5: the public repository is produced from an explicit allowlist, and this is
# the NEGATIVE test — confidential/program-internal material must never appear in the public
# tree. A backstop, not the primary control; the primary control is that this repository lives
# in its own directory, separate from the confidential source.
#
# Two checks, and which of them can run depends on where the script is:
#
#   * where the private root is present — a working machine — what is about to be published is
#     compared against what is *actually* in that root. No list of forbidden names is kept
#     anywhere, so a private document written tomorrow is covered the moment it exists. The
#     root's top-level files are matched by name, by content and by being cited; every file
#     below the top level is matched by content only, since its name (README.md, notes.txt) is
#     generic. The walk skips hidden directories, `node_modules` and `target`, follows no
#     symlink, and ignores empty files. It does not enter a directory that holds `.git`, whose
#     working files and build output are not what it keeps: the files that checkout tracks at
#     HEAD are matched by content instead, unless it is a checkout of this repository (sharing
#     its git directory, or with an origin naming gateway-fm/oz-policy-builder), which carries
#     this repository's own files. A checkout that cannot be read stops the gate. A content
#     match is not refused when its blob is already reachable from `origin/main`, because that
#     blob is public already, or when the private root's `.publication-allowlist` lists it
#     (`<blob id> <reason>` per line): that is how a private copy of a file bound for
#     publication is declared before it reaches main.
#   * everywhere, including CI, where `..` holds nothing: content patterns for the shapes
#     confidential deal material takes. Shapes, never values. An earlier version of this file
#     listed the award figure itself as the string to search for, in a tracked file, and passed
#     its own scan because the script excludes itself from it — green while carrying the one
#     number it exists to keep out. Binary files are scanned too: a figure in a file with one
#     NUL byte is still published.
#
# The consequence is deliberate: the strong check belongs on the machine where the accident
# happens, which is also the only place it is possible. `.githooks/pre-push` runs it there.
#
# What this gate does NOT catch, stated so that its passing is not read as more than it is: it
# matches bytes and shapes, never meaning. Prose describing private material without quoting it
# — a changelog referring to revisions of an unpublished document, or a sentence revealing that
# an internal discussion is planned — passes cleanly, and so does a private document that was
# edited before it was committed, sits in a directory the walk skips, or is in another
# checkout's working files without being tracked at its HEAD. Review is the control for that.
#
# Scope is what is committed: the trees of the refs given (HEAD by default), and with
# `OZPB_PUBLICATION_SCAN=history`, every blob reachable from them, which is what pushing them
# publishes. CI sets that, over a full clone: in a shallow one the history scan refuses to run,
# since the history it can read ends early. Names and citations are checked in the trees only.
# What is not committed is not published, and scanning build output instead costs minutes and
# produces findings about files no reader will ever see.
set -euo pipefail
cd "$(dirname "$0")/.."

SELF="scripts/check-publication-allowlist.sh"

# What is about to be published, read as a **tree** rather than as the working copy. Reading the
# filesystem was a hole: a secret could sit in the commit while the path was deleted or edited
# locally, and this gate would hash the clean file and pass. `.githooks/pre-push` passes the
# commit it is about to push; CI and `verify-phase1.sh` default to what is committed here.
#
# `--require-private-root` says the caller knows the byte-for-byte half must run here, so a
# missing or empty private root is a failure rather than a skip. `.githooks/pre-push` passes it,
# because a developer machine is where a private document can be committed by accident and is
# also the only place the comparison is possible. CI does not: a runner checks out one
# repository, its parent is a workspace directory holding nothing, and demanding the comparison
# there would fail every clean build — which it did, before this flag existed.
# Several refs, because one is not enough. A push introducing a commit that adds a private file
# and a later one that deletes it leaves a clean tip tree while publishing the blob in history,
# so `.githooks/pre-push` passes every commit it is about to introduce and each is scanned.
REFS=()
REQUIRE_PRIVATE_ROOT=0
for arg in "$@"; do
    case "$arg" in
        --require-private-root) REQUIRE_PRIVATE_ROOT=1 ;;
        -*) echo "publication allowlist: unknown option $arg" >&2; exit 2 ;;
        *)  REFS+=("$arg") ;;
    esac
done
[ "${#REFS[@]}" -eq 0 ] && REFS=(HEAD)
for ref in "${REFS[@]}"; do
    if ! git rev-parse --verify --quiet "$ref^{tree}" >/dev/null; then
        echo "publication allowlist: '$ref' does not name a tree" >&2
        exit 1
    fi
done
# Only ever widens the scan, so no value of it can switch a check off.
case "${OZPB_PUBLICATION_SCAN:-}" in
    "" | history) ;;
    *) echo "publication allowlist: OZPB_PUBLICATION_SCAN is 'history' or unset, not '$OZPB_PUBLICATION_SCAN'" >&2
       exit 2 ;;
esac

# The private root is the directory the repository itself sits in — and "the repository" means
# its main checkout, not wherever this copy happens to be. Both repositories carry registered
# worktrees under `.claude/worktrees/`, so `..` there is a directory of sibling worktrees and
# the comparison below would find no private documents and quietly downgrade itself to the
# pattern-only half. `--git-common-dir` points at the one `.git` all worktrees share, so its
# parent is the main checkout and its grandparent is the root we mean, from anywhere.
# `OZPB_PRIVATE_ROOT` states the root outright. Set, it is authoritative and holding nothing is
# a fault; unset, the path below is a guess about the layout, and a guess that lands on a
# directory with no private documents means "not that layout here", not "misconfigured".
if [ -n "${OZPB_PRIVATE_ROOT:-}" ]; then
    PRIVATE_ROOT="$OZPB_PRIVATE_ROOT"
    REQUIRE_PRIVATE_ROOT=1
else
    PRIVATE_ROOT="$(dirname "$(dirname "$(cd "$(git rev-parse --git-common-dir)" && pwd)")")"
fi

# `architecture.md` exists in both roots on purpose: the public copy under docs/ is a
# deliverable and the private root holds its working copy. Comparison must not flag it.
SHARED_NAMES="architecture.md"

# Budget figures, tranche amounts and the like belong only in the private root. A pattern that
# matches any money-shaped figure catches the leak and states nothing, which is the difference
# between this list and the one it replaced. Each is read by `git grep -E` over trees and by
# Python's `re` over history blobs, so a pattern must mean the same in POSIX ERE and in `re`:
# no `[[:classes:]]`, no backreferences.
FORBIDDEN_FINGERPRINT_PATTERNS=(
    '\$[0-9]{1,3},[0-9]{3}'          # an award/tranche figure in USD
    '[0-9]{1,3},[0-9]{3} in XLM'     # the same figure denominated in XLM
)

# One `python3` rather than a `shasum`/`sha256sum` per file: the two spellings are not both
# present on macOS and on the CI image, and this reads whole documents rather than short
# strings. `python3` is already a dependency of the quoted-hash gate.
SHARED_NAMES="$SHARED_NAMES" PRIVATE_ROOT="$PRIVATE_ROOT" SELF="$SELF" \
    REQUIRE_PRIVATE_ROOT="$REQUIRE_PRIVATE_ROOT" SCAN="${OZPB_PUBLICATION_SCAN:-tree}" \
    REFS="$(printf '%s\n' "${REFS[@]}")" \
    PATTERNS="$(printf '%s\n' "${FORBIDDEN_FINGERPRINT_PATTERNS[@]}")" \
    exec python3 -I - <<'PYEOF'
import hashlib, os, re, stat, subprocess, sys, tempfile
from pathlib import Path

refs = [r for r in os.environ["REFS"].splitlines() if r]
self_path = os.environ["SELF"]
private_root = Path(os.environ["PRIVATE_ROOT"])
require_root = os.environ["REQUIRE_PRIVATE_ROOT"] == "1"
history = os.environ["SCAN"] == "history"
shared = set(os.environ["SHARED_NAMES"].split())
patterns = [p for p in os.environ["PATTERNS"].splitlines() if p]
ALLOWLIST = ".publication-allowlist"
SKIPPED_DIRECTORIES = {"node_modules", "target"}
OID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
THIS_REPOSITORY = re.compile(r"(?:^|[:/])gateway-fm/oz-policy-builder(?:\.git)?/?$", re.IGNORECASE)


class Stop(Exception):
    """Something this gate cannot vouch past. It fails closed and says why."""


def git(arguments, statuses=(0,), stdin=None):
    done = subprocess.run(["git", *arguments], stdin=stdin, capture_output=True)
    if done.returncode not in statuses:
        raise Stop(f"git {arguments[0]} failed ({done.returncode}): "
                   f"{done.stderr.decode('utf-8', 'replace').strip()}")
    return done


def text(raw):
    return raw.decode("utf-8", "surrogateescape")


def tree_blobs():
    """{oid: (size, [paths])} for the blobs in the refs' trees, read from the object store."""
    blobs = {}
    for ref in refs:
        # `<mode> SP <type> SP <oid> SP <size> TAB <path>`, NUL-terminated. `-z` because the
        # line form C-quotes a path with a control character or a non-ASCII byte, and a private
        # document with a legal but awkward name would not then match its own path.
        for record in git(["ls-tree", "-r", "-l", "-z", "--full-tree", ref]).stdout.split(b"\0"):
            if not record:
                continue
            meta, _, path = record.partition(b"\t")
            _mode, kind, oid, size = meta.split()
            if kind == b"blob":
                paths = blobs.setdefault(oid.decode(), (int(size), []))[1]
                if text(path) not in paths:
                    paths.append(text(path))
    return blobs


def history_blobs():
    """{oid: (size, [path])} for every blob reachable from the refs: what pushing them publishes,
    including a blob a later commit deleted. The path is the one git reports for it first."""
    named, last = {}, None
    for line in git(["rev-list", "--objects", *refs, "--"]).stdout.split(b"\n"):
        head = line[:64].split(b" ", 1)[0]
        if OID.fullmatch(text(head)) and line[len(head):len(head) + 1] in (b"", b" "):
            last = text(head)
            named[last] = text(line[len(head) + 1:])
        elif line and last is not None:
            named[last] += "\n" + text(line)       # a path with a newline in it
    listing = "".join(f"{oid}\n" for oid in named).encode()
    with tempfile.TemporaryFile() as oids:
        oids.write(listing)
        oids.seek(0)
        kinds = git(["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
                    stdin=oids).stdout.decode().splitlines()
    if len(kinds) != len(named):
        raise Stop("git cat-file did not describe every object rev-list listed")
    blobs = {}
    for line in kinds:
        fields = line.split()
        if len(fields) != 3:
            raise Stop(f"git cat-file could not describe an object: {line}")
        oid, kind, size = fields
        if kind == "blob":
            blobs[oid] = (int(size), [named[oid]])
    return blobs


def read_blobs(oids):
    """Yield (oid, content) for each blob, streamed from one `git cat-file --batch`."""
    with tempfile.TemporaryFile() as listing:
        listing.write("".join(f"{oid}\n" for oid in oids).encode())
        listing.seek(0)
        process = subprocess.Popen(["git", "cat-file", "--batch"], stdin=listing,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        seen = 0
        for oid in oids:
            header = process.stdout.readline().split()
            if len(header) != 3 or header[0].decode() != oid or header[1] != b"blob":
                process.kill()
                raise Stop(f"git cat-file --batch did not return blob {oid}")
            content = process.stdout.read(int(header[2]))
            process.stdout.read(1)
            seen += 1
            yield oid, content
        error = process.stderr.read()
        if process.wait() != 0 or seen != len(oids):
            raise Stop(f"git cat-file --batch failed: {error.decode('utf-8', 'replace').strip()}")


def private_files():
    """(top-level files, nested files, checkouts) of the private root: each file as (relative
    path, size), each checkout a directory holding `.git`, which the walk does not enter."""
    faults, top, nested, checkouts = [], [], [], []
    for directory, subdirectories, files in os.walk(private_root, onerror=faults.append):
        here = Path(directory)
        # Pruned in place, which is how os.walk is told not to descend. Symlinks are never
        # followed, so nothing outside the root is read as part of it.
        kept = []
        for name in sorted(subdirectories):
            if name.startswith(".") or name in SKIPPED_DIRECTORIES or os.path.islink(here / name):
                continue
            if os.path.lexists(here / name / ".git"):
                checkouts.append(here / name)
            else:
                kept.append(name)
        subdirectories[:] = kept
        for name in sorted(files):
            try:
                info = os.lstat(here / name)
            except OSError as error:
                faults.append(error)
                continue
            if stat.S_ISREG(info.st_mode):
                relative = (here / name).relative_to(private_root).as_posix()
                (top if here == private_root else nested).append((relative, info.st_size))
    # A directory that cannot be listed may hold the one document the comparison is for.
    if faults:
        raise Stop(f"the private root could not be read in full: {faults[0]}")
    return top, nested, checkouts


def checkout_blobs(checkouts, algorithm):
    """{oid: [path under the private root]} for each non-empty file another repository's checkout
    tracks at HEAD, read from that repository's object store."""
    ours = os.path.realpath(text(git(["rev-parse", "--path-format=absolute",
                                      "--git-common-dir"]).stdout).strip())
    # Without this a hook's GIT_DIR would point every command below at this repository.
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    blobs = {}
    for checkout in checkouts:
        def run(*arguments, statuses=(0,)):
            done = subprocess.run(["git", "-C", str(checkout), *arguments], env=environment,
                                  capture_output=True)
            if done.returncode not in statuses:
                raise Stop(f"a checkout in the private root could not be read, so the comparison "
                           f"would have been\n  incomplete: {checkout} — "
                           f"{text(done.stderr).strip() or f'git {arguments[0]} failed'}")
            return done
        common, object_format = text(run("rev-parse", "--path-format=absolute", "--git-common-dir",
                                         "--show-object-format").stdout).splitlines()
        origin = run("config", "--get", "remote.origin.url", statuses=(0, 1))
        if os.path.realpath(common) == ours or THIS_REPOSITORY.search(text(origin.stdout).strip()):
            continue
        if object_format != algorithm:
            raise Stop(f"{checkout} uses {object_format} object ids and this repository {algorithm}, "
                       "so their files cannot be compared by id")
        if run("rev-parse", "--verify", "--quiet", "HEAD^{tree}", statuses=(0, 1)).returncode:
            continue  # no commit yet, so nothing tracked at HEAD
        shown = checkout.relative_to(private_root).as_posix()
        for record in run("ls-tree", "-r", "-l", "-z", "--full-tree", "HEAD").stdout.split(b"\0"):
            if not record:
                continue
            meta, _, path = record.partition(b"\t")
            mode, kind, oid, size = meta.split()
            # A symlink's blob is its target's name, and the walk follows no symlink either.
            if kind == b"blob" and mode != b"120000" and size != b"0":
                blobs.setdefault(oid.decode(), []).append(f"{shown}/{text(path)}")
    return blobs


def blob_id(path, algorithm):
    """git's id for the file's bytes, as `git hash-object` gives it, computed here so that
    thousands of files do not cost a process each."""
    digest = hashlib.new(algorithm)
    size = path.stat().st_size
    digest.update(b"blob %d\0" % size)
    read = 0
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
            read += len(chunk)
    if read != size:
        raise OSError(f"{path} changed while it was read")
    return digest.hexdigest()


def allowlist():
    path = private_root / ALLOWLIST
    if not os.path.lexists(path):
        return {}
    entries = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        oid, _, reason = line.partition(" ")
        if not OID.fullmatch(oid) or not reason.strip():
            raise Stop(f"the private allow list {path} line {number} is not '<blob id> <reason>'")
        entries[oid] = reason.strip()
    return entries


def public_on_main():
    """Every object reachable from the remote's main branch, or None without one."""
    ref = "refs/remotes/origin/main"
    if git(["rev-parse", "--verify", "--quiet", ref + "^{commit}"], statuses=(0, 1)).returncode:
        return None
    return set(git(["rev-list", "--objects", "--no-object-names", ref]).stdout.decode().split())


def strip_ref(record):
    """`git grep <ref>` prefixes each hit with `<ref>:`. Stripped as a literal prefix, not by
    splitting on the first colon, which a path containing one would break."""
    for ref in sorted(refs, key=len, reverse=True):
        if record.startswith(ref + ":"):
            return record[len(ref) + 1:]
    raise Stop(f"git grep reported a hit outside the refs it was given: {record!r}")


def mentions(names):
    """{(path, name)} for each tracked file citing a private document by name: one `git grep` for
    every name and ref, `-a` so a binary file is read too."""
    found = set()
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".names") as listing:
        listing.write("".join(f"{name}\n" for name in names))
        listing.flush()
        output = git(["grep", "-a", "-o", "-z", "-F", "-f", listing.name, *refs, "--", "."],
                     statuses=(0, 1)).stdout
    # `<ref>:<path> NUL <matched name> LF`, repeated.
    position = 0
    while position < len(output):
        end = output.index(b"\0", position)
        newline = output.index(b"\n", end)
        path = strip_ref(text(output[position:end]))
        if path != self_path:
            found.add((path, text(output[end + 1:newline])))
        position = newline + 1
    return found


def fingerprints_in_trees(pattern):
    hits = []
    # Exit 1 is "no line matched"; any other non-zero status is an error, and an error read
    # as "no match" is a scan reported as clean that never ran.
    output = git(["grep", "-a", "-l", "-z", "-E", "-e", pattern, *refs, "--", "."],
                 statuses=(0, 1)).stdout
    for record in output.split(b"\0"):
        if record:
            path = strip_ref(text(record))
            if path != self_path and path not in hits:
                hits.append(path)
    return hits


def main():
    refusals, notes = [], []
    # A shallow clone's history ends at its boundary, so a history scan there reads only part of
    # what pushing publishes and would report that part as the whole.
    if history and text(git(["rev-parse", "--is-shallow-repository"]).stdout).strip() != "false":
        raise Stop("this clone is shallow: its history stops at the shallow boundary, so a history "
                   "scan would\n  read only part of what pushing publishes. Fetch the full history "
                   "(git fetch --unshallow;\n  fetch-depth: 0 in a checkout action) and run it again.")
    tree = tree_blobs()
    published = history_blobs() if history else tree
    algorithm = text(git(["rev-parse", "--show-object-format"]).stdout).strip()

    # ── The comparison, where there is something to compare against ──────────────────────
    # Absent and empty are different answers and get different verdicts. CI checks out one
    # repository and has no private root at all, which is expected; a root that exists but
    # yields nothing to compare means the path was miscomputed or the documents moved, and
    # silently downgrading to the pattern-only half is how a gate reports success about nothing.
    missing = None
    if not private_root.is_dir():
        missing = "no private root"
    else:
        top, nested, checkouts = private_files()
        top = [(name, size) for name, size in top if name not in shared]
        tracked = checkout_blobs(checkouts, algorithm)
        if not top and not nested and not tracked:
            missing = "no private documents"
    if missing:
        # Whether that is a fact about the environment or a fault depends on who is asking: a
        # runner has no private root and never did, while a pre-push hook asked for the
        # comparison precisely because it can be made here.
        if require_root:
            raise Stop(f"{missing} to compare at {private_root}\n"
                       "  the byte-for-byte half cannot run, so this gate would only be the pattern scan,\n"
                       "  and it was asked to run. Point OZPB_PRIVATE_ROOT at the private root, or run\n"
                       "  from a checkout whose parent is it.")
        notes.append(f"  (no private documents at {private_root}: the byte-for-byte half cannot run here)")
    else:
        sizes = {size for size, _ in published.values()}
        private_by_oid = {}
        # Every top-level document is read, so one this script cannot read stops it even when
        # no tracked blob has its size; below the top level, a file is read only when some
        # published blob has its size, since bytes of another length cannot be identical.
        candidates = [(name, size) for name, size in top if size] + \
                     [(name, size) for name, size in nested if size and size in sizes]
        for name, size in candidates:
            try:
                private_by_oid.setdefault(blob_id(private_root / name, algorithm), []).append(name)
            except OSError as error:
                raise Stop(f"a private document could not be read, so the comparison would have been\n"
                           f"  incomplete: {private_root / name} — {error.strerror or error}")
        for oid, paths in tracked.items():
            private_by_oid.setdefault(oid, []).extend(paths)
        names = {name for name, _ in top}
        allowed = allowlist()
        on_main = None
        exempt = {"on origin/main": 0, "in the private allow list": 0}

        named = sorted({path for _, paths in tree.values() for path in paths
                        if os.path.basename(path) in names})
        for path in named:
            refusals.append(f"FORBIDDEN FILE committed to the public tree: {path}")
        for oid, (_, paths) in sorted(published.items()):
            if oid not in private_by_oid:
                continue
            if on_main is None:
                # Read once, and only when something matched: most runs match nothing.
                on_main = public_on_main()
                why = ("not on origin/main" if on_main is not None
                       else "no origin/main here to show it is public") + \
                    " and not in the private allow list"
                on_main = on_main or set()
            if oid in on_main:
                exempt["on origin/main"] += 1
                continue
            if oid in allowed:
                exempt["in the private allow list"] += 1
                continue
            where = private_by_oid[oid]
            also = f" (and {len(where) - 1} more)" if len(where) > 1 else ""
            for path in paths:
                if path in named:
                    continue
                refusals.append(
                    f"FORBIDDEN FILE committed under another name: {path} is byte-identical to "
                    f"{private_root / where[0]}{also} (blob {oid}: {why})")
        if any(exempt.values()):
            notes.append("  (content matches not refused: " + ", ".join(
                f"{count} {why}" for why, count in exempt.items() if count) + ")")

        # A private document need not be copied in to be disclosed: citing it by name tells a
        # reader it exists and invites them to ask for it. Free to check here, where the names
        # are known. Hidden files are deliberately out of this half. Their names are generic —
        # `.env`, `.DS_Store`, `.gitignore` — and appear in ignore files and setup docs for
        # reasons that disclose nothing, so a name match there is noise rather than signal.
        # Their *bytes* stay covered above.
        cited = sorted(name for name in names if not name.startswith(".") and "\n" not in name)
        if cited:
            for path, name in sorted(mentions(cited)):
                refusals.append(f"PRIVATE DOCUMENT named in the public tree: {path} cites {name}")

    # ── The shapes, everywhere ───────────────────────────────────────────────────────────
    # Over what is committed, for the same reason the hashes above are blob ids: a figure can
    # sit in the commit while the working copy is clean. `git grep <ref>` also fixes what made
    # this gate slow — the recursive filesystem form walked `target/` and every registered
    # worktree, tens of gigabytes of build output, once per pattern.
    if history:
        # Each blob once, however many commits carry it: reading every commit's tree costs
        # minutes on a long history, reading every blob about two seconds.
        compiled = [(pattern, re.compile(pattern.encode())) for pattern in patterns]
        found = {pattern: [] for pattern in patterns}
        oids = sorted(oid for oid, (_, paths) in published.items() if self_path not in paths)
        for oid, content in read_blobs(oids):
            for pattern, expression in compiled:
                if expression.search(content):
                    found[pattern].append(f"{published[oid][1][0]} (blob {oid})")
    else:
        found = {pattern: fingerprints_in_trees(pattern) for pattern in patterns}
    for pattern, hits in found.items():
        if hits:
            refusals.append(f"FORBIDDEN CONTENT fingerprint present, matching /{pattern}/\n"
                            + "\n".join(f"  {hit}" for hit in hits))

    for note in notes:
        print(note)
    if refusals:
        for refusal in refusals:
            print(refusal)
        print("publication allowlist VIOLATED — confidential material must stay in the private root")
        return 1
    scope = "every blob in the history of" if history else "the tree of"
    print(f"publication allowlist OK (no confidential material in {scope} {', '.join(refs)})")
    return 0


try:
    sys.exit(main())
except Stop as stop:
    print(f"publication allowlist: {stop}", file=sys.stderr)
    sys.exit(1)
PYEOF
