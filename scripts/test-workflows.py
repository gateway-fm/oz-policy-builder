#!/usr/bin/env python3
"""Read the workflow definitions and exercise their local release-attempt guards.

The release workflows verify a release before they build or publish it, and the verdict is only
as good as the job that reaches it: a build script compiled in that job can append to
`$GITHUB_PATH` or `$GITHUB_ENV` and change what its later steps run, `gh` included. So no job that
holds a GitHub token compiles anything, the token is set on the steps that call `gh` and nowhere
else, and the supply-chain check that compiles cargo-deny has a job of its own with no token,
which building and publishing need, for the same run attempt. The other classes hold how images
are published, the daily advisory run, and which pull requests run the nightly differential suite.

The reader below covers the block-style YAML these files are written in, and raises on anything
else rather than misreading it. CI's Python is not guaranteed to have PyYAML; where it is
installed, the last test checks the reader against it.
"""
import importlib.util
import re
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github/workflows"
KEY = re.compile(r"([A-Za-z0-9_.-]+):(?:[ \t]+(.*))?$")


class Reader:
    def __init__(self, text):
        self.lines = text.split("\n")
        self.index = 0

    def fail(self, message):
        raise ValueError(f"line {self.index + 1}: {message}")

    def peek(self):
        """(column, text) of the next line that is neither blank nor a comment."""
        while self.index < len(self.lines):
            stripped = self.lines[self.index].strip()
            if stripped and not stripped.startswith("#"):
                line = self.lines[self.index]
                if "\t" in line[:len(line) - len(line.lstrip())]:
                    self.fail("tab in indentation")
                return len(line) - len(line.lstrip(" ")), stripped
            self.index += 1
        return None

    def node(self, column):
        head = self.peek()
        if head[1] == "-" or head[1].startswith("- "):
            return self.sequence(column)
        return self.mapping(column)

    def mapping(self, column):
        result = {}
        while (head := self.peek()) is not None and head[0] >= column:
            if head[0] > column:
                self.fail("unexpected indentation")
            if head[1] == "-" or head[1].startswith("- "):
                break
            match = KEY.match(head[1])
            if not match:
                self.fail(f"expected 'key: value', found {head[1]!r}")
            key = match.group(1)
            if key in result:
                self.fail(f"duplicate key {key!r}")
            self.index += 1
            result[key] = self.value(match.group(2) or "", column)
        return result

    def sequence(self, column):
        result = []
        while (head := self.peek()) is not None and head[0] == column and (
                head[1] == "-" or head[1].startswith("- ")):
            item = head[1][1:].lstrip(" ")
            if not item or item.startswith("#"):
                self.index += 1
                nested = self.peek()
                result.append(self.node(nested[0]) if nested and nested[0] > column else None)
            elif KEY.match(item):
                # `- key: value` opens a mapping at the item's own column.
                self.lines[self.index] = " " * (column + len(head[1]) - len(item)) + item
                result.append(self.mapping(column + len(head[1]) - len(item)))
            else:
                self.index += 1
                result.append(self.inline(item))
        if head is not None and head[0] > column:
            self.fail("unexpected indentation")
        return result

    def value(self, rest, column):
        rest = strip_comment(rest)
        if rest == "":
            head = self.peek()
            if head is None or head[0] < column:
                return None
            if head[0] == column:
                return self.sequence(column) if head[1] == "-" or head[1].startswith("- ") else None
            return self.node(head[0])
        if rest in ("|", "|-"):
            return self.block_scalar(column, rest)
        return self.inline(rest)

    def block_scalar(self, column, indicator):
        body = []
        while self.index < len(self.lines):
            line = self.lines[self.index]
            if line.strip() and len(line) - len(line.lstrip(" ")) <= column:
                break
            body.append(line)
            self.index += 1
        while body and not body[-1].strip():
            body.pop()
        if not body:
            return ""
        indent = min(len(line) - len(line.lstrip(" ")) for line in body if line.strip())
        text = "\n".join(line[indent:] for line in body)
        return text if indicator == "|-" else text + "\n"

    def inline(self, text):
        text = strip_comment(text)
        if text.startswith(("[", "{")):
            if text == "{}":
                return {}
            if not text.startswith("[") or not text.endswith("]") or re.search(r"[\[\]{}]", text[1:-1]):
                self.fail(f"a flow collection this reader does not handle: {text!r}")
            inner = text[1:-1].strip()
            return [scalar(part.strip()) for part in inner.split(",")] if inner else []
        if text[:1] in ("&", "*", "!", "%", "@", "`", ">", "|"):
            self.fail(f"a YAML feature this reader does not handle: {text!r}")
        return scalar(text)


def strip_comment(text):
    text = text.strip()
    if text[:1] in ("'", '"'):
        end = closing_quote(text)
        rest = text[end + 1:].strip()
        if rest and not rest.startswith("#"):
            raise ValueError(f"text after a quoted scalar: {text!r}")
        return text[:end + 1]
    match = re.search(r"\s#", text)
    return text[:match.start()].rstrip() if match else text


def closing_quote(text):
    quote, index = text[0], 1
    while index < len(text):
        if text[index] == "\\" and quote == '"':
            index += 2
            continue
        if text[index] == quote:
            if quote == "'" and text[index + 1:index + 2] == "'":
                index += 2
                continue
            return index
        index += 1
    raise ValueError(f"unterminated quoted scalar: {text!r}")


def scalar(text):
    if text[:1] == "'":
        return text[1:-1].replace("''", "'")
    if text[:1] == '"':
        if "\\" in text[1:-1]:
            raise ValueError(f"escapes in a double-quoted scalar are not read: {text!r}")
        return text[1:-1]
    return text


def load(path):
    reader = Reader(path.read_text(encoding="utf-8"))
    document = reader.node(0)
    if reader.peek() is not None:
        reader.fail("unexpected text after the document")
    return document


def as_list(value):
    return value if isinstance(value, list) else [value]


def github_token(env):
    """True if an env block hands the job's GitHub token to what runs under it."""
    return any(re.search(r"github\.token|secrets\.GITHUB_TOKEN", str(value))
               for value in (env or {}).values())


def secret(env):
    return any("secrets." in str(value) or "github.token" in str(value) for value in (env or {}).values())


# Commands that compile or install third-party code, whose build scripts run as this job.
BUILDS = re.compile(r"(?:^|[\s;&|(])(?:cargo|npm|npx|pnpm|pip3?)\s")
SUPPLY_CHAIN = "supply-chain"
INSTALL_DENY = "cargo install cargo-deny --locked --version 0.20.2"
# (workflow, the job that verifies the release before anything is built)
RELEASES = (("publish-image.yml", "verify-release"), ("release-binaries.yml", "verify-revision"))
# `gh` itself, or one of this tree's scripts that calls it.
GH_CALLERS = r"(?:^|[\s;&|(])gh\s|scripts/require-release-checks\.sh|scripts/release-oci\.sh promote"


def fails_with_a_workflow_level_token(test_class, *checks):
    """The checks of `test_class` that still pass once a token is planted in each workflow's
    top-level `env`, which reaches every step of every job."""
    passed = []
    for check in checks:
        case = test_class(check)
        case.planted = {"GH_TOKEN": "${{ github.token }}"}
        result = unittest.TestResult()
        case.run(result)
        if result.errors or not result.failures:
            passed.append(check)
    return passed


class ReleaseVerification(unittest.TestCase):
    planted = None

    def workflow(self, name):
        document = load(WORKFLOWS / name)
        if self.planted:
            document["env"] = {**(document.get("env") or {}), **self.planted}
        return document

    def jobs(self, name):
        return self.workflow(name)["jobs"]

    def test_a_github_token_is_set_only_on_the_steps_that_call_gh(self):
        for workflow, _ in RELEASES:
            with self.subTest(workflow=workflow):
                self.assertFalse(github_token(self.workflow(workflow).get("env")),
                                 "a workflow-level token reaches every step of every job")
            for name, job in self.jobs(workflow).items():
                with self.subTest(workflow=workflow, job=name):
                    self.assertFalse(github_token(job.get("env")),
                                     "a job-level token reaches every step of the job")
                    for step in job.get("steps", []):
                        if github_token(step.get("env")):
                            self.assertRegex(step.get("run", ""), GH_CALLERS,
                                             f"step {step.get('name')!r} holds a token it does not use")

    def test_no_job_that_holds_a_github_token_compiles_anything(self):
        for workflow, _ in RELEASES:
            document = self.workflow(workflow)
            for name, job in document["jobs"].items():
                steps = job.get("steps", [])
                if not (github_token(document.get("env")) or github_token(job.get("env"))
                        or any(github_token(s.get("env")) for s in steps)):
                    continue
                for step in steps:
                    with self.subTest(workflow=workflow, job=name, step=step.get("name")):
                        self.assertNotRegex(step.get("run", ""), BUILDS)

    def test_the_supply_chain_check_has_a_job_of_its_own_with_no_token(self):
        for workflow, _ in RELEASES:
            document = self.workflow(workflow)
            jobs = document["jobs"]
            with self.subTest(workflow=workflow):
                running = [name for name, job in jobs.items()
                           if any(INSTALL_DENY in step.get("run", "") for step in job.get("steps", []))]
                self.assertEqual(running, [SUPPLY_CHAIN])
                job = jobs[SUPPLY_CHAIN]
                self.assertEqual(job.get("permissions"), {"contents": "read"})
                self.assertFalse(secret(document.get("env")) or secret(job.get("env"))
                                 or any(secret(s.get("env")) for s in job["steps"]))
                self.assertTrue(any(step.get("run", "").strip() == "bash scripts/check-licenses.sh"
                                    or "\nbash scripts/check-licenses.sh" in "\n" + step.get("run", "")
                                    for step in job["steps"]))

    def test_building_and_publishing_need_both_checks_from_this_attempt(self):
        for workflow, verify in RELEASES:
            jobs = self.jobs(workflow)
            for checker in (verify, SUPPLY_CHAIN):
                with self.subTest(workflow=workflow, checker=checker):
                    self.assertIn(checker, list(jobs), "no such job")
                    step_id = re.fullmatch(r"\$\{\{ steps\.([\w-]+)\.outputs\.attempt }}",
                                           jobs[checker]["outputs"]["attempt"]).group(1)
                    binding = [s for s in jobs[checker]["steps"] if s.get("id") == step_id]
                    self.assertEqual(len(binding), 1)
                    self.assertEqual(binding[0]["run"], 'echo "attempt=$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"')
                    # The binding comes last, so nothing after it can change what it vouches for.
                    self.assertIs(jobs[checker]["steps"][-1], binding[0])
                    for consumer in ("build", "publish"):
                        self.assertIn(checker, as_list(jobs[consumer]["needs"]), consumer)
                    # `!cancelled()` runs a job whatever its needs concluded, so the condition
                    # must name each check's result itself.
                    self.assertIn(f"needs.{checker}.result == 'success'", jobs["build"]["if"])

    def test_publication_requires_both_checks_from_the_current_attempt(self):
        for workflow, verifier in RELEASES:
            jobs = self.jobs(workflow)
            consumers = ["build", "publish"] if workflow == "publish-image.yml" else ["publish"]
            for name in consumers:
                guard = jobs[name]["steps"][0]
                self.assertEqual(guard["env"], {
                    "VERIFIED_ATTEMPT": f"${{{{ needs.{verifier}.outputs.attempt }}}}",
                    "CHECKED_ATTEMPT": "${{ needs.supply-chain.outputs.attempt }}",
                })
                if name == "build":
                    self.assertEqual(guard["if"], "github.event_name == 'release'")
                else:
                    self.assertNotIn("if", guard)
                for verified, checked, expected in [
                    ("2", "2", 0), ("1", "2", 1), ("", "2", 1),
                    ("2", "1", 1), ("2", "", 1), ("", "", 1),
                ]:
                    with self.subTest(workflow=workflow, job=name, verified=verified, checked=checked):
                        result = subprocess.run(
                            ["/bin/bash", "-ec", guard["run"]], capture_output=True, text=True,
                            env={"PATH": "/nonexistent", "GITHUB_RUN_ATTEMPT": "2",
                                 "VERIFIED_ATTEMPT": verified, "CHECKED_ATTEMPT": checked},
                        )
                        self.assertEqual(result.returncode, expected, result.stderr)

    def test_a_workflow_level_token_fails_every_token_check(self):
        self.assertEqual(fails_with_a_workflow_level_token(
            ReleaseVerification,
            "test_a_github_token_is_set_only_on_the_steps_that_call_gh",
            "test_no_job_that_holds_a_github_token_compiles_anything",
            "test_the_supply_chain_check_has_a_job_of_its_own_with_no_token"), [])


class ImagePublication(unittest.TestCase):
    """The images published are the ones this attempt pushed, indexed and attested.

    A tag on Docker Hub can be created or moved by anyone with push access, so no step reads one
    to decide what to publish: digests come from this attempt's own pushes and travel to `publish`
    under names that carry the attempt, and the release tag moves only to an attested index.
    """

    def setUp(self):
        self.jobs = load(WORKFLOWS / "publish-image.yml")["jobs"]

    def running(self, job, text):
        return [step for step in self.jobs[job]["steps"] if text in step.get("run", "")]

    def using(self, job, action):
        return [step for step in self.jobs[job]["steps"] if step.get("uses", "").startswith(f"actions/{action}@")]

    def test_no_step_adopts_an_image_already_under_a_tag(self):
        commands = {command for job in self.jobs.values() for step in job.get("steps", [])
                    for command in re.findall(r"scripts/release-oci\.sh (\S+)", step.get("run", ""))}
        self.assertEqual(commands, {"stage", "index", "promote"})

    def test_tags_and_hand_offs_belong_to_this_attempt(self):
        for job, command in (("build", "stage"), ("publish", "index")):
            with self.subTest(job=job):
                [step] = self.running(job, f"scripts/release-oci.sh {command}")
                self.assertIn("-run-$GITHUB_RUN_ID-attempt-$GITHUB_RUN_ATTEMPT", step["run"])
        uploads, downloads = self.using("build", "upload-artifact"), self.using("publish", "download-artifact")
        self.assertEqual((len(uploads), len(downloads)), (1, 2))
        for step in uploads + downloads:
            self.assertTrue(step["with"]["name"].endswith("-attempt-${{ github.run_attempt }}"), step["with"])

    def test_the_release_tag_moves_only_to_an_attested_index(self):
        steps = self.jobs["publish"]["steps"]
        [index] = self.running("publish", "scripts/release-oci.sh index")
        [promote] = self.running("publish", "scripts/release-oci.sh promote")
        attests = self.using("publish", "attest-build-provenance")
        digests = {f"${{{{ steps.{index['id']}.outputs.{image}_digest }}}}" for image in ("api", "proxy")}
        self.assertEqual({step["with"]["subject-digest"] for step in attests}, digests)
        # A retry keeps a release tag only if its image was attested under the name promote is
        # given, so each attestation's name is that repository.
        names = {f"${{{{ steps.{index['id']}.outputs.{image}_name }}}}" for image in ("api", "proxy")}
        self.assertEqual({step["with"]["subject-name"] for step in attests}, names)
        for image, repository in (("api", "$REPOSITORY"), ("proxy", "$REPOSITORY-proxy")):
            self.assertIn(f'echo "{image}_name={repository}"', index["run"])
            self.assertIn(f'promote "{repository}" ', promote["run"])
        position = [id(step) for step in steps].index
        self.assertTrue(all(position(id(step)) < position(id(promote)) for step in attests))
        self.assertLessEqual(digests, set(promote["env"].values()))


class ScheduledAdvisoryCheck(unittest.TestCase):
    """An advisory published after a change merged reaches no pull request; a daily run finds it."""

    planted = None

    def test_the_pinned_dependency_check_runs_daily_with_no_token(self):
        workflow = load(WORKFLOWS / "advisories.yml")
        if self.planted:
            workflow["env"] = {**(workflow.get("env") or {}), **self.planted}
        self.assertEqual(set(workflow["on"]), {"schedule", "workflow_dispatch"})
        [schedule] = workflow["on"]["schedule"]
        self.assertEqual(schedule["cron"].split()[2:], ["*", "*", "*"], "once a day, every day")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        [job] = workflow["jobs"].values()
        self.assertEqual(job.get("permissions", workflow["permissions"]), {"contents": "read"})
        checkout = job["steps"][0]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(checkout["with"], {"persist-credentials": "false"})
        runs = [step.get("run", "").strip() for step in job["steps"]]
        # Every pass, so one failing lockfile does not hide another's new advisory.
        self.assertLess(runs.index(INSTALL_DENY), runs.index("bash scripts/check-licenses.sh --keep-going"))
        self.assertFalse(secret(workflow.get("env")) or secret(job.get("env"))
                         or any(secret(step.get("env")) for step in job["steps"]))

    def test_a_workflow_level_token_fails_the_check(self):
        self.assertEqual(fails_with_a_workflow_level_token(
            ScheduledAdvisoryCheck, "test_the_pinned_dependency_check_runs_daily_with_no_token"), [])


def workspace_of(directory):
    """The directory of the nearest manifest at or above a crate that declares a workspace."""
    return next(candidate for candidate in (directory, *directory.parents)
                if (candidate / "Cargo.toml").exists()
                and "workspace" in tomllib.loads((candidate / "Cargo.toml").read_text(encoding="utf-8")))


def path_dependencies(directory, with_dev):
    """The directories of a crate's path dependencies, as its manifest and workspace name them."""
    manifest = tomllib.loads((directory / "Cargo.toml").read_text(encoding="utf-8"))
    workspace = workspace_of(directory)
    shared = tomllib.loads((workspace / "Cargo.toml").read_text(encoding="utf-8"))["workspace"].get("dependencies", {})
    kinds = ("dependencies", "build-dependencies") + (("dev-dependencies",) if with_dev else ())
    for table in [manifest, *manifest.get("target", {}).values()]:
        for kind in kinds:
            for name, spec in table.get(kind, {}).items():
                base = directory
                if isinstance(spec, dict) and spec.get("workspace"):
                    base, spec = workspace, shared.get(name, {})
                if isinstance(spec, dict) and "path" in spec:
                    yield (base / spec["path"]).resolve()


class NightlyPathFilter(unittest.TestCase):
    """A pull request that changes what the nightly differential suite builds must run it."""

    def test_the_filter_covers_the_differential_suites_path_dependencies(self):
        # Cargo builds the dev-dependencies of the crate under test only, so they are followed
        # from the suite and not from its dependencies.
        start = (ROOT / "contracts/differential").resolve()
        closure, pending = {start}, [(start, True)]
        while pending:
            directory, with_dev = pending.pop()
            for dependency in path_dependencies(directory, with_dev):
                if dependency not in closure:
                    closure.add(dependency)
                    pending.append((dependency, False))
        self.assertGreater(len(closure), 10, "the closure walk found too little to be trusted")
        needed = {f"{crate.relative_to(ROOT)}/" for crate in closure}
        needed |= {str((workspace_of(crate) / "Cargo.toml").relative_to(ROOT)) for crate in closure}
        patterns = load(WORKFLOWS / "nightly-live.yml")["on"]["pull_request"]["paths"]
        for path in sorted(needed):
            with self.subTest(path=path):
                self.assertTrue(any(path == pattern or pattern.endswith("/**") and path.startswith(pattern[:-2])
                                    for pattern in patterns), f"{path} is outside the pull_request paths")


class TheReader(unittest.TestCase):
    def test_every_workflow_is_read(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            with self.subTest(workflow=path.name):
                self.assertIn("jobs", load(path))

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is not installed")
    def test_the_reader_agrees_with_pyyaml(self):
        import yaml

        def plain(value):
            if isinstance(value, dict):
                return {("on" if key is True else str(key)): plain(item) for key, item in value.items()}
            if isinstance(value, list):
                return [plain(item) for item in value]
            if isinstance(value, bool):
                return "true" if value else "false"
            return value if value is None else str(value)

        for path in sorted(WORKFLOWS.glob("*.yml")):
            with self.subTest(workflow=path.name):
                self.assertEqual(load(path), plain(yaml.safe_load(path.read_text(encoding="utf-8"))))


if __name__ == "__main__":
    unittest.main()
