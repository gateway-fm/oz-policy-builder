#!/usr/bin/env python3
"""Ignored-test runs pass only when each test they exist for has run and passed.

Cargo exits 0 when its filters match no test, so a run of #[ignore]d tests stays green after the
test it was for is renamed, removed or no longer ignored. `scripts/run-required-tests.sh` requires
each named test's own `ok` line; this drives it through a stand-in `cargo`, and checks that the
release gates and the nightly real-compile step run their ignored tests through it, naming every
ignored test in what they run.
"""
import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
RUNNER = "scripts/run-required-tests.sh"
BASH = shutil.which("bash")
# Records its arguments, prints STANDIN_OUTPUT and exits with STANDIN_EXIT.
CARGO = """
import os, sys
with open(os.environ["STANDIN_ARGUMENTS"], "w") as log:
    log.write("\\n".join(sys.argv[1:]))
sys.stdout.write(os.environ["STANDIN_OUTPUT"])
sys.exit(int(os.environ["STANDIN_EXIT"]))
"""
PASSED = ("running 2 tests\ntest tests::first ... ok\ntest tests::second ... ok\n\n"
          "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 40 filtered out\n")
NOTHING = ("running 0 tests\n\n"
           "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 42 filtered out\n")


class TheRunner(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.bin = Path(temporary.name)
        cargo = self.bin / "cargo"
        cargo.write_text(f"#!{sys.executable}\n{CARGO}", encoding="utf-8")
        cargo.chmod(0o755)
        self.arguments = self.bin / "arguments"

    def run_tests(self, *arguments, output=PASSED, status=0):
        environment = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                           STANDIN_ARGUMENTS=str(self.arguments), STANDIN_OUTPUT=output,
                           STANDIN_EXIT=str(status))
        return subprocess.run([BASH, str(ROOT / RUNNER), *arguments], env=environment,
                              capture_output=True, text=True, check=False)

    def test_it_passes_when_each_named_test_passed_and_shows_cargos_output(self):
        result = self.run_tests("tests::first", "tests::second", "--", "-p", "crate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, PASSED)

    def test_a_named_test_that_did_not_run_and_pass_fails_the_run(self):
        for output, missing in [
            (NOTHING, "tests::first"),
            (PASSED.replace("tests::second ... ok", "tests::second ... ignored"), "tests::second"),
            (PASSED.replace("tests::second ... ok", "tests::second ... FAILED"), "tests::second"),
            (PASSED.replace("tests::second", "tests::second_case"), "tests::second"),
            (PASSED.replace("tests::second", "other::tests::second"), "tests::second"),
        ]:
            with self.subTest(missing=missing, output=output):
                result = self.run_tests("tests::first", "tests::second", "--", "-p", "crate",
                                        output=output)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"required test did not run and pass: {missing}", result.stderr)

    def test_cargos_own_failure_fails_the_run(self):
        result = self.run_tests("tests::first", "--", "-p", "crate", status=101)
        self.assertEqual(result.returncode, 101, result.stderr)

    def test_cargo_runs_locked_with_exactly_the_arguments_given(self):
        result = self.run_tests("tests::first", "--", "-p", "crate", "--test", "suite", "--",
                                "--ignored", "--test-threads=1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.arguments.read_text().split("\n"),
                         ["test", "--locked", "-p", "crate", "--test", "suite", "--", "--ignored",
                          "--test-threads=1"])

    def test_a_call_that_names_no_test_runs_nothing(self):
        for arguments in [(), ("--",), ("--", "-p", "crate"), ("tests::first",),
                          ("tests::first", "-p", "crate"), ("-p", "crate", "--", "--ignored"),
                          ("", "--", "-p", "crate")]:
            with self.subTest(arguments=arguments):
                result = self.run_tests(*arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.arguments.exists())


# An #[ignore] attribute, its reason string included, any attributes after it, then the test name.
IGNORED = re.compile(r'#\[ignore\b(?:[^\]"]|"(?:[^"\\]|\\[\s\S])*")*\]'
                     r'\s*(?:#\[[^\]]*\]\s*)*fn\s+(\w+)')


def package_directory(name):
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "*Cargo.toml"],
                            capture_output=True, text=True, check=True).stdout
    for manifest in filter(None, listed.split("\0")):
        package = tomllib.loads((ROOT / manifest).read_text(encoding="utf-8")).get("package", {})
        if package.get("name") == name:
            return (ROOT / manifest).parent
    raise AssertionError(f"no package named {name}")


def ignored_tests(cargo):
    """The #[ignore]d test functions in what `cargo test -p PACKAGE [--test TARGET]` builds."""
    selection = cargo[:cargo.index("--")]
    directory = package_directory(selection[selection.index("-p") + 1])
    if "--test" in selection:
        sources = [directory / "tests" / f"{selection[selection.index('--test') + 1]}.rs"]
    else:
        sources = [*directory.glob("src/**/*.rs"), *directory.glob("tests/**/*.rs")]
    return {name for source in sources
            for name in IGNORED.findall(source.read_text(encoding="utf-8"))}


def ignored_runs(text):
    """For each shell line that runs ignored tests: (names, cargo arguments), or None if bare."""
    runs = []
    for line in re.sub(r"\\\n\s*", " ", text).splitlines():
        if "--ignored" not in line:
            continue
        _, runner, rest = line.partition(RUNNER)
        if not runner:
            runs.append(None)
            continue
        words = shlex.split(rest)
        while words and words[-1] == ")":
            words.pop()
        separator = words.index("--")
        runs.append((words[:separator], words[separator + 1:]))
    return runs


def workflow(name):
    specification = importlib.util.spec_from_file_location("workflows",
                                                           SCRIPTS / "test-workflows.py")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module.load(ROOT / ".github/workflows" / name)


class TheGates(unittest.TestCase):
    def test_each_ignored_test_run_requires_every_ignored_test_it_runs(self):
        steps = [step for job in workflow("nightly-live.yml")["jobs"].values()
                 for step in job.get("steps", []) if "ozpb-build-runner" in step.get("run", "")]
        self.assertEqual(len(steps), 1)
        gates = [(name, (ROOT / name).read_text(encoding="utf-8"))
                 for name in ["scripts/verify-phase1.sh", "scripts/verify-phase2.sh"]]
        for where, text in [*gates, ("nightly-live.yml real-compile step", steps[0]["run"])]:
            with self.subTest(where=where):
                runs = ignored_runs(text)
                self.assertTrue(runs, f"{where} runs no ignored tests")
                for run in runs:
                    self.assertIsNotNone(run, f"{where} runs ignored tests without naming them")
                    names, cargo = run
                    self.assertIn("--ignored", cargo[cargo.index("--"):])
                    expected = ignored_tests(cargo)
                    self.assertTrue(expected)
                    self.assertEqual({name.rsplit("::", 1)[-1] for name in names}, expected)


if __name__ == "__main__":
    unittest.main()
