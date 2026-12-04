#!/usr/bin/env python3
"""Exercise image staging, indexing and promotion against a stand-in registry.

The stand-in's tags are mutable and anyone may push, as on a registry where the release workflow
is not the only writer: a test plays the other writer by changing the state between commands.
What it checks is that a tag read never decides what is promoted or attested.
"""
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("release-oci.sh").resolve()
REVISION = "f" * 40
REPO = "docker.io/example/toolkit"
WORKFLOW = "example/toolkit/.github/workflows/publish-image.yml"
RUN = "v1.0.0-{arch}-run-42-attempt-1"

DOCKER = r"""#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
db = Path(os.environ["OCI_FAKE_STATE"])
state = json.loads(db.read_text())
local, images, tags, blobs = (state[k] for k in ("local", "images", "tags", "manifests"))
a = sys.argv[1:]

def short(repository):
    return repository.removeprefix("docker.io/")

def resolve(ref):
    if "@" in ref:
        repository, digest = ref.split("@")
        if digest not in blobs:
            sys.exit(f"ERROR: {ref}: not found")
        return digest
    if ref not in tags:
        sys.exit(f"ERROR: {ref}: not found")
    return tags[ref]

def put(raw):
    digest = "sha256:" + hashlib.sha256(raw.encode()).hexdigest()
    blobs[digest] = raw
    return digest

def tag(ref, digest):
    if state.get("immutable") and ref in tags and tags[ref] != digest:
        sys.exit(f"tag {ref} is immutable")
    tags[ref] = digest

def combine(sources):
    digests = [resolve(source) for source in sources]
    if len(digests) == 1:
        return blobs[digests[0]]
    return json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
        {"digest": d, "platform": {"os": "linux", "architecture": json.loads(blobs[d])["architecture"]}}
        for d in digests]}, separators=(",", ":"))

if a[:3] == ["buildx", "imagetools", "inspect"]:
    digest = resolve(a[3])
    print(blobs[digest] if "--raw" in a else json.dumps({"digest": digest}))
elif a[:3] == ["buildx", "imagetools", "create"]:
    if a[3] == "--dry-run":
        print(combine(a[4:]))
    else:
        assert a[3] == "--tag", a
        tag(a[4], put(combine(a[5:])))
elif a[:2] == ["image", "inspect"]:
    image = images[local[a[2]]]
    print(json.dumps(image["repo_digests"]) if "RepoDigests" in a[-1] else local[a[2]])
elif a[0] == "tag":
    local[a[2]] = local[a[1]]
elif a[0] == "push":
    repository, name = a[1].rsplit(":", 1)
    identity = local[a[1]]
    digest = put(json.dumps({"config": identity, "architecture": images[identity]["architecture"]}))
    tag(a[1], digest)
    if not state.get("forget_repo_digests"):
        images[identity]["repo_digests"].append(f"{short(repository)}@{digest}")
    print(f"The push refers to repository [{repository}]")
    print("5f70bf18a086: Pushed")
    if not state.get("quiet_push"):
        print(f"{name}: digest: {digest} size: 529")
else:
    raise AssertionError(a)
db.write_text(json.dumps(state))
"""

# As loose as `gh attestation verify` for an OCI subject: it finds attestations by the image's
# digest and checks who made them, never the name they were made under. It prints what it
# verified only when asked for JSON.
GH = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
assert a[:2] == ["attestation", "verify"], a
options, rest = {}, a[3:]
while rest:
    option = rest.pop(0)
    options[option] = True if option == "--deny-self-hosted-runners" else rest.pop(0)
assert options.get("--deny-self-hosted-runners"), a
want = {"repo": options["--repo"], "workflow": options["--signer-workflow"],
        "ref": options["--source-ref"], "commit": options["--source-digest"]}
digest = a[2].removeprefix("oci://").rsplit("@", 1)[1]
state = json.loads(open(os.environ["OCI_FAKE_STATE"]).read())
verified = [entry for entry in state["attested"]
            if entry["digest"] == digest and all(entry[key] == value for key, value in want.items())]
if not verified:
    sys.exit(1)
if options.get("--format") == "json":
    print(json.dumps([{"verificationResult": {"statement": {"subject": [
        {"name": entry["name"], "digest": {"sha256": entry["digest"].removeprefix("sha256:")}}]}}}
        for entry in verified]))
"""


def digest_of(raw):
    return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


class Publication(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name, body in (("docker", DOCKER), ("gh", GH)):
            (root / name).write_text(body, encoding="utf-8")
            (root / name).chmod(0o700)
        self.state_file = root / "state.json"
        images = {"sha256:" + "a" * 64: "amd64", "sha256:" + "b" * 64: "arm64",
                  "sha256:" + "e" * 64: "amd64"}
        self.write({"local": {"tested-amd64": "sha256:" + "a" * 64, "tested-arm64": "sha256:" + "b" * 64,
                              "other": "sha256:" + "e" * 64},
                    "images": {i: {"architecture": arch, "repo_digests": []} for i, arch in images.items()},
                    "tags": {}, "manifests": {}, "attested": []})
        self.env = dict(os.environ, PATH=f"{root}{os.pathsep}{os.environ['PATH']}",
                        OCI_FAKE_STATE=str(self.state_file), GITHUB_REPOSITORY="example/toolkit")
        # What someone else with push access already put in the registry.
        self.foreign = self.push_foreign("amd64")

    def read(self):
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def write(self, state):
        self.state_file.write_text(json.dumps(state), encoding="utf-8")

    def change(self, edit):
        state = self.read()
        edit(state)
        self.write(state)

    def push_foreign(self, arch):
        raw = json.dumps({"config": "sha256:" + "9" * 64, "architecture": arch})
        self.change(lambda s: s["manifests"].__setitem__(digest_of(raw), raw))
        return digest_of(raw)

    def run_script(self, *args, check=True):
        result = subprocess.run(["bash", str(SCRIPT), *args], env=self.env, text=True, capture_output=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def stage_both(self):
        return {arch: self.run_script("stage", f"tested-{arch}", f"{REPO}:{RUN.format(arch=arch)}").stdout.strip()
                for arch in ("amd64", "arm64")}

    def test_a_preseeded_staging_tag_is_overwritten_and_never_promoted(self):
        staging = f"{REPO}:{RUN.format(arch='amd64')}"
        self.change(lambda s: s["tags"].__setitem__(staging, self.foreign))
        digests = self.stage_both()
        self.assertNotEqual(digests["amd64"], self.foreign)
        self.assertEqual(self.read()["tags"][staging], digests["amd64"])
        index = self.run_script("index", REPO, f"{REPO}:v1.0.0-index-run-42-attempt-1",
                                digests["amd64"], digests["arm64"]).stdout.strip()
        manifests = json.loads(self.read()["manifests"][index])["manifests"]
        self.assertEqual({m["digest"] for m in manifests}, set(digests.values()))
        self.assertEqual(self.run_script("promote", REPO, "v1.0.0", index, REVISION).stdout.strip(), index)
        self.assertEqual(self.read()["tags"][f"{REPO}:v1.0.0"], index)

    def test_a_preseeded_staging_tag_on_an_immutable_registry_stops_the_release(self):
        staging = f"{REPO}:{RUN.format(arch='amd64')}"
        self.change(lambda s: (s["tags"].__setitem__(staging, self.foreign), s.__setitem__("immutable", True)))
        result = self.run_script("stage", "tested-amd64", staging, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_tags_repointed_after_our_push_cannot_change_what_is_promoted(self):
        digests = self.stage_both()
        foreign_arm = self.push_foreign("arm64")
        self.change(lambda s: s["tags"].update({f"{REPO}:{RUN.format(arch='amd64')}": self.foreign,
                                                f"{REPO}:{RUN.format(arch='arm64')}": foreign_arm}))
        index_tag = f"{REPO}:v1.0.0-index-run-42-attempt-1"
        index = self.run_script("index", REPO, index_tag, digests["amd64"], digests["arm64"]).stdout.strip()
        manifests = json.loads(self.read()["manifests"][index])["manifests"]
        self.assertEqual({(m["platform"]["architecture"], m["digest"]) for m in manifests},
                         {("amd64", digests["amd64"]), ("arm64", digests["arm64"])})
        # The index tag re-pointed too: promotion moves the release tag to the digest it was
        # given, the one the workflow attested.
        self.change(lambda s: s["tags"].__setitem__(index_tag, self.foreign))
        self.assertEqual(self.run_script("promote", REPO, "v1.0.0", index, REVISION).stdout.strip(), index)
        self.assertEqual(self.read()["tags"][f"{REPO}:v1.0.0"], index)

    def test_stage_takes_the_digest_from_its_own_push_or_stops(self):
        def only(flag):
            def edit(state):
                state.update({"quiet_push": False, "forget_repo_digests": False, flag: True})
                for image in state["images"].values():
                    image["repo_digests"] = []
            return edit

        for flag in ("quiet_push", "forget_repo_digests"):
            with self.subTest(flag=flag):
                self.change(only(flag))
                result = self.run_script("stage", "tested-amd64", f"{REPO}:{RUN.format(arch='amd64')}", check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_index_refuses_what_it_cannot_bind(self):
        digests = self.stage_both()
        for amd64, arm64 in (("sha256:" + "a" * 63, digests["arm64"]), (digests["amd64"], "latest"),
                             (digests["amd64"], digests["amd64"]), (digests["arm64"], digests["amd64"]),
                             ("sha256:" + "7" * 64, digests["arm64"])):
            with self.subTest(amd64=amd64, arm64=arm64):
                result = self.run_script("index", REPO, f"{REPO}:v1.0.0-index-run-42-attempt-1", amd64, arm64,
                                         check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_a_retry_after_promotion_succeeds_only_against_an_attested_release_tag(self):
        digests = self.stage_both()
        index = self.run_script("index", REPO, f"{REPO}:v1.0.0-index-run-42-attempt-1",
                                digests["amd64"], digests["arm64"]).stdout.strip()
        published = self.push_foreign("amd64")
        self.change(lambda s: s["tags"].__setitem__(f"{REPO}:v1.0.0", published))
        attestation = {"name": REPO, "digest": published, "repo": "example/toolkit", "workflow": WORKFLOW,
                       "ref": "refs/tags/v1.0.0", "commit": REVISION}
        # The last is the same digest attested for the other image's repository, as when someone
        # with push access copies the proxy's attested index under the API's release tag.
        for wrong in ({}, {"commit": "e" * 40}, {"workflow": WORKFLOW.replace("publish-image", "other")},
                      {"ref": "refs/tags/v0.9.0"}, {"digest": index}, {"name": f"{REPO}-proxy"}):
            with self.subTest(attested=wrong):
                self.change(lambda s: s.__setitem__("attested", [dict(attestation, **wrong)] if wrong else []))
                result = self.run_script("promote", REPO, "v1.0.0", index, REVISION, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.read()["tags"][f"{REPO}:v1.0.0"], published)
        self.change(lambda s: s.__setitem__("attested", [attestation]))
        self.assertEqual(self.run_script("promote", REPO, "v1.0.0", index, REVISION).stdout.strip(), published)
        self.assertEqual(self.read()["tags"][f"{REPO}:v1.0.0"], published)

    def test_unknown_commands_and_arguments_are_refused(self):
        for args in (("restore", "tested-amd64", f"{REPO}:x", REVISION, "https://example"), ("stage",),
                     ("promote", REPO, "v1.0.0", "latest", REVISION)):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_script(*args, check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
