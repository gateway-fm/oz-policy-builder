#!/usr/bin/env python3
"""Run scripts/check-licenses.sh against a stand-in cargo-deny, in a scratch tree.

On a pull request or a release the first failing pass stops the gate. The daily advisory run
passes `--keep-going`: every pass runs, each failure is named, and the gate still fails at the
end, so one failing lockfile does not hide another's new advisory.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-licenses.sh").resolve()

# Logs each check it is asked for and fails the ones FAKE_DENY_FAIL names, as [manifest, kind].
CARGO = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
assert a[0] == "deny", a
if a[1:] == ["--version"]:
    print("cargo-deny 0.20.2")
    sys.exit(0)
manifest = a[a.index("--manifest-path") + 1] if "--manifest-path" in a else "Cargo.toml"
kind = "advisories" if "advisories" in a else "licenses"
with open(os.environ["FAKE_DENY_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps([manifest, kind]) + "\n")
sys.exit(1 if [manifest, kind] in json.loads(os.environ.get("FAKE_DENY_FAIL", "[]")) else 0)
"""

GUARD = "import os, sys\nsys.exit(int(os.environ.get('FAKE_GUARD_STATUS', '0')))\n"

MANIFESTS = ("Cargo.toml", "contracts/Cargo.toml", "execution-runtime/Cargo.toml",
             "contracts/golden-transfer-policy/Cargo.toml")
EVERY_PASS = [[manifest, kind] for kind in ("licenses", "advisories") for manifest in MANIFESTS]


class CheckLicenses(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "tree"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(SCRIPT, self.root / "scripts/check-licenses.sh")
        (self.root / "scripts/check-advisory-exception.py").write_text(GUARD, encoding="utf-8")
        golden = self.root / "contracts/golden-transfer-policy"
        golden.mkdir(parents=True)
        (golden / "Cargo.toml").write_text('[package]\nname = "golden"\n', encoding="utf-8")
        (golden / "Cargo.lock").write_text('[[package]]\nname = "golden"\n', encoding="utf-8")
        bin_dir = Path(directory.name) / "bin"
        bin_dir.mkdir()
        for name, body in (("cargo", CARGO), ("cargo-deny", "#!/bin/sh\nexit 0\n")):
            (bin_dir / name).write_text(body, encoding="utf-8")
            (bin_dir / name).chmod(0o700)
        self.log = Path(directory.name) / "deny.log"
        self.env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                        FAKE_DENY_LOG=str(self.log))

    def run_gate(self, *args, failing=(), guard=0):
        env = dict(self.env, FAKE_DENY_FAIL=json.dumps([list(check) for check in failing]),
                   FAKE_GUARD_STATUS=str(guard))
        result = subprocess.run(["bash", str(self.root / "scripts/check-licenses.sh"), *args],
                                env=env, text=True, capture_output=True)
        ran = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()] \
            if self.log.exists() else []
        self.log.unlink(missing_ok=True)
        return result, ran

    def test_by_default_the_first_failing_pass_stops_the_gate(self):
        result, ran = self.run_gate(failing=[EVERY_PASS[0]])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(ran, EVERY_PASS[:1])
        result, ran = self.run_gate(guard=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(ran, [])

    def test_keep_going_runs_every_pass_and_fails_at_the_end(self):
        failing = [EVERY_PASS[0], EVERY_PASS[5]]
        result, ran = self.run_gate("--keep-going", failing=failing)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(ran, EVERY_PASS)
        self.assertNotIn("GATE PASSED", result.stdout + result.stderr)
        summary = result.stderr[result.stderr.index("GATE FAILED"):]
        self.assertIn("toolkit workspace: licenses", summary)
        self.assertIn("contracts workspace: advisories", summary)
        self.assertNotIn("native execution workspace", summary)

    def test_keep_going_runs_past_a_failing_exception_guard(self):
        result, ran = self.run_gate("--keep-going", guard=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(ran, EVERY_PASS)
        self.assertIn("advisory exceptions", result.stderr[result.stderr.index("GATE FAILED"):])

    def test_keep_going_passes_a_clean_tree(self):
        result, ran = self.run_gate("--keep-going")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(ran, EVERY_PASS)
        self.assertIn("LICENSE & SUPPLY-CHAIN GATE PASSED", result.stdout)

    def test_an_unknown_argument_is_refused(self):
        for args in (["--skip-advisories"], ["--keep-going", "--keep-going"]):
            with self.subTest(args=args):
                result, ran = self.run_gate(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(ran, [])


if __name__ == "__main__":
    unittest.main()
