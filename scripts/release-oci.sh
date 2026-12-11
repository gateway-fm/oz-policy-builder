#!/usr/bin/env bash
# Publish one release's images by digest. Each platform digest is the one this job's own push
# reported, the index is built from those digests and checked before it is pushed, and the release
# tag moves to the index digest the workflow attested. Tags are names written here, never read to
# decide what is published: someone else with push access can create or move one, so an existing
# staging tag is overwritten by our push (or the push fails where tags are immutable), and an
# existing release tag is kept only if it names an image this workflow attested, under that
# repository's name, for this commit and tag.
#
#   stage IMAGE STAGING_TAG                          push; print the digest the push reported
#   index REPOSITORY INDEX_TAG AMD64_DIGEST ARM64_DIGEST   push the index of exactly those two; print its digest
#   promote REPOSITORY RELEASE_TAG INDEX_DIGEST REVISION   point the release tag at it; print what it names
set -euo pipefail

usage() {
    echo "usage: release-oci.sh stage IMAGE STAGING_TAG" >&2
    echo "       release-oci.sh index REPOSITORY INDEX_TAG AMD64_DIGEST ARM64_DIGEST" >&2
    echo "       release-oci.sh promote REPOSITORY RELEASE_TAG INDEX_DIGEST REVISION" >&2
    exit 2
}

fail() {
    echo "release-oci.sh: $*" >&2
    exit 1
}

DIGEST='^sha256:[0-9a-f]{64}$'
REPOSITORY='^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+$'
TAG='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'
REVISION='^([0-9a-f]{40}|[0-9a-f]{64})$'
is_digest() { [[ $1 =~ $DIGEST ]]; }
is_repository() { [[ $1 =~ $REPOSITORY ]]; }
is_tag() { [[ $1 =~ $TAG ]]; }
is_reference() { is_repository "${1%:*}" && is_tag "${1##*:}"; }

# The digest a tag names now. Only for the release tag, whose contents are then checked.
resolve() {
    docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' |
        python3 -I -c 'import json, re, sys
value = json.load(sys.stdin)["digest"]
if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
    raise SystemExit("invalid OCI manifest digest")
print(value)'
}

stage() {
    local image=$1 staging=$2 output line pushed=""
    local reported='^([^ ]+): digest: (sha256:[0-9a-f]{64}) size: [0-9]+$'
    [[ $image != -* ]] && is_reference "$staging" || usage
    docker tag "$image" "$staging"
    output=$(docker push "$staging")
    printf '%s\n' "$output" >&2
    while IFS= read -r line; do
        if [[ $line =~ $reported ]] && [ "${BASH_REMATCH[1]}" = "${staging##*:}" ]; then
            [ -z "$pushed" ] || fail "the push of $staging reported two digests"
            pushed=${BASH_REMATCH[2]}
        fi
    done <<<"$output"
    [ -n "$pushed" ] || fail "the push of $staging reported no digest"
    # The daemon must agree that the image it pushed is the local one this job tested.
    docker image inspect "$image" --format '{{json .RepoDigests}}' |
        python3 -I -c 'import json, sys
def familiar(name):
    for prefix in ("docker.io/", "index.docker.io/", "library/"):
        name = name[len(prefix):] if name.startswith(prefix) else name
    return name
repository, digest = sys.argv[1:]
recorded = {(familiar(entry.rsplit("@", 1)[0]), entry.rsplit("@", 1)[1])
            for entry in json.load(sys.stdin) or [] if "@" in entry}
if (familiar(repository), digest) not in recorded:
    raise SystemExit("the tested image does not record the digest its push reported")' "${staging%:*}" "$pushed"
    printf '%s\n' "$pushed"
}

index() {
    local repository=$1 index_tag=$2 amd64=$3 arm64=$4 built
    is_repository "$repository" && is_reference "$index_tag" && [ "${index_tag%:*}" = "$repository" ] &&
        is_digest "$amd64" && is_digest "$arm64" || usage
    # Not local: the exit trap runs after this function returns.
    planned=$(mktemp)
    pushed=$(mktemp)
    trap 'rm -f "$planned" "$pushed"' EXIT
    docker buildx imagetools create --dry-run "$repository@$amd64" "$repository@$arm64" >"$planned"
    built=$(python3 -I -c 'import hashlib, json, sys
path, amd64, arm64 = sys.argv[1:]
raw = open(path, "rb").read().removesuffix(b"\n")
manifests = json.loads(raw).get("manifests") or []
bound = {(m.get("platform", {}).get("os"), m.get("platform", {}).get("architecture"), m.get("digest"))
         for m in manifests}
if len(manifests) != 2 or bound != {("linux", "amd64", amd64), ("linux", "arm64", arm64)}:
    raise SystemExit("the index would not bind exactly the two pushed platform images")
print("sha256:" + hashlib.sha256(raw).hexdigest())' "$planned" "$amd64" "$arm64")
    docker buildx imagetools create --tag "$index_tag" "$repository@$amd64" "$repository@$arm64" >&2
    # Read back by the digest of the checked bytes, not by the tag just written.
    docker buildx imagetools inspect "$repository@$built" --raw >"$pushed"
    python3 -I -c 'import sys
planned, pushed = (open(path, "rb").read().removesuffix(b"\n") for path in sys.argv[1:])
if planned != pushed:
    raise SystemExit("the registry holds another index under the checked digest")' "$planned" "$pushed"
    printf '%s\n' "$built"
}

promote() {
    local repository=$1 release_tag=$2 index=$3 revision=$4 final published
    is_repository "$repository" && is_tag "$release_tag" && is_digest "$index" &&
        [[ $revision =~ $REVISION ]] || usage
    : "${GITHUB_REPOSITORY:?}"
    final="$repository:$release_tag"
    if published=$(resolve "$final" 2>/dev/null); then
        # An earlier attempt moved the tag. Keep it only if this workflow attested what it names
        # for this commit and tag; whoever else moved it does not get a pass. The verification
        # finds attestations by digest and never compares the name they were made for, so the
        # subject's name is checked here: otherwise the other image's attested index, copied
        # under this tag, would be kept.
        local verified
        verified=$(gh attestation verify "oci://$repository@$published" --repo "$GITHUB_REPOSITORY" \
            --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/publish-image.yml" \
            --source-ref "refs/tags/$release_tag" --source-digest "$revision" \
            --deny-self-hosted-runners --format json) &&
            printf '%s' "$verified" | python3 -I -c 'import json, sys
name, digest = sys.argv[1], sys.argv[2].removeprefix("sha256:")
subjects = [subject for result in json.load(sys.stdin)
            for subject in result["verificationResult"]["statement"]["subject"]]
if not any(s.get("name") == name and s.get("digest", {}).get("sha256") == digest for s in subjects):
    raise SystemExit("attested as " + ", ".join(sorted({str(s.get("name")) for s in subjects})))' \
                "$repository" "$published" ||
            fail "$final already names $published, which this workflow did not attest as $repository for $revision"
        printf '%s\n' "$published"
        return
    fi
    docker buildx imagetools create --tag "$final" "$repository@$index" >&2
    [ "$(resolve "$final")" = "$index" ] || fail "$final does not name $index after promotion"
    printf '%s\n' "$index"
}

case "${1:-}" in
    stage) [ $# -eq 3 ] || usage; stage "$2" "$3" ;;
    index) [ $# -eq 5 ] || usage; index "$2" "$3" "$4" "$5" ;;
    promote) [ $# -eq 5 ] || usage; promote "$2" "$3" "$4" "$5" ;;
    *) usage ;;
esac
