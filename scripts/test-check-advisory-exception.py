#!/usr/bin/env python3
"""Exercise the exception boundary without fetching crates or compiling Rust."""
import datetime
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

spec = importlib.util.spec_from_file_location("guard", Path(__file__).with_name("check-advisory-exception.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
TODAY = datetime.date(2026, 10, 27)
REPO = Path(__file__).resolve().parent.parent
POLICIES = ("golden-transfer-policy", "range-transfer-policy", "soroswap-swap-policy", "two-payment-policy")


class ExceptionTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        (self.root / "scripts").mkdir()
        (self.root / "deny.toml").write_text('[advisories]\nignore = [{id = "' + guard.ADVISORY + '"}]\n')
        self.packages = [
            {"name": "crypto-bigint", "version": "0.5.5", "checksum": "reviewed", "dependencies": []},
            {"name": "elliptic-curve", "version": "0.13.8", "dependencies": ["crypto-bigint"]},
            {"name": "paste", "version": "1.0.15", "checksum": "reviewed"},
        ]
        self.policy = {"advisory": guard.ADVISORY, "owner": "reviewing maintainer",
                       "expires_utc": "2026-11-10", "lock_inventories": {},
                       "standalone_lock_inventories": {}}
        for name in guard.LOCKS:
            packages = [] if name == "Cargo.lock" else self.packages
            self.write_lock(name, packages)
            self.policy["lock_inventories"][name] = guard.fingerprint({"package": packages})
        for name in POLICIES:
            manifest = self.root / "contracts" / name / "Cargo.toml"
            lock = f"contracts/{name}/Cargo.lock"
            self.write_lock(lock, self.packages)
            manifest.touch()
            self.policy["standalone_lock_inventories"][lock] = guard.standalone_fingerprint(self.root / lock)
        for name in ("Cargo.toml", "deny-standalone.toml"):
            shutil.copyfile(REPO / "contracts" / name, self.root / "contracts" / name)
        self.write_policy()

    def write_lock(self, name, packages):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('version = 4\n' + ('package = []\n' if not packages else '') + ''.join(
            '\n[[package]]\n' + ''.join(f'{key} = {json.dumps(value)}\n' for key, value in package.items())
            for package in packages))

    def write_policy(self):
        (self.root / "scripts/advisory-exception.json").write_text(json.dumps(self.policy))

    def test_reviewed_inventory_before_expiry_passes(self):
        guard.check(self.root, TODAY)

    def test_expiry_day_and_later_fail(self):
        for day in (datetime.date(2026, 11, 10), datetime.date(2026, 11, 11)):
            with self.subTest(day=day), self.assertRaisesRegex(ValueError, "expired"):
                guard.check(self.root, day)

    def test_omitted_workspace_fails(self):
        del self.policy["lock_inventories"]["Cargo.lock"]
        self.write_policy()
        with self.assertRaisesRegex(ValueError, "all three"):
            guard.check(self.root, TODAY)

    def test_new_root_dependency_fails(self):
        self.write_lock("Cargo.lock", self.packages)
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            guard.check(self.root, TODAY)

    def test_changed_version_checksum_or_caller_fails(self):
        for mutation in ("version", "checksum", "caller"):
            packages = json.loads(json.dumps(self.packages))
            if mutation == "caller":
                packages.append({"name": "new-signer", "version": "1.0.0", "dependencies": ["crypto-bigint"]})
            else:
                packages[0][mutation] = "different"
            self.write_lock("contracts/Cargo.lock", packages)
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "inventory changed"):
                guard.check(self.root, TODAY)

    def test_missing_policy_fails(self):
        (self.root / "scripts/advisory-exception.json").unlink()
        with self.assertRaises(OSError):
            guard.check(self.root, TODAY)

    def test_wrong_id_or_missing_owner_fails(self):
        for key in ("advisory", "owner"):
            original = self.policy[key]
            self.policy[key] = ""
            self.write_policy()
            with self.subTest(key=key), self.assertRaises(ValueError):
                guard.check(self.root, TODAY)
            self.policy[key] = original

    def test_removing_exception_restores_normal_audit_without_guard(self):
        (self.root / "deny.toml").write_text('[advisories]\nignore = []\n')
        (self.root / "contracts/deny-standalone.toml").write_text('[advisories]\nignore = []\n')
        (self.root / "scripts/advisory-exception.json").unlink()
        guard.check(self.root, datetime.date(2030, 1, 1))

    def test_removing_workspace_exception_does_not_skip_standalone_expiry(self):
        (self.root / "deny.toml").write_text('[advisories]\nignore = []\n')
        with self.assertRaisesRegex(ValueError, "expired"):
            guard.check(self.root, datetime.date(2026, 11, 10))

    def test_standalone_audit_refuses_unreviewed_exception(self):
        (self.root / "contracts/deny-standalone.toml").write_text(
            '[advisories]\nignore = ["RUSTSEC-2026-0620"]\n')
        with self.assertRaisesRegex(ValueError, "unreviewed exception"):
            guard.check(self.root, TODAY)

    def test_new_standalone_lock_requires_reviewed_inventory(self):
        self.write_lock("contracts/new-policy/Cargo.lock", self.packages)
        (self.root / "contracts/new-policy/Cargo.toml").touch()
        with self.assertRaisesRegex(ValueError, "exactly the audited standalone policy inventories"):
            guard.check(self.root, TODAY)

    def test_standalone_refuses_changed_crypto_or_paste_inventory(self):
        for package in (0, 2):
            packages = json.loads(json.dumps(self.packages))
            packages[package]["checksum"] = "different"
            self.write_lock("contracts/range-transfer-policy/Cargo.lock", packages)
            with self.subTest(package=package), self.assertRaisesRegex(
                    ValueError, "range-transfer-policy/Cargo.lock: the reviewed manifest or dependency inventory changed"):
                guard.check(self.root, TODAY)

    def test_standalone_refuses_manifest_only_changes(self):
        manifest = self.root / "contracts/range-transfer-policy/Cargo.toml"
        manifest.write_text("[features]\ndefault = []\n")
        with self.assertRaisesRegex(ValueError, "the reviewed manifest or dependency inventory changed"):
            guard.check(self.root, TODAY)

    def run_gate(self, *, fail_root_advisories=False, wrong_workspace=False):
        source = Path(__file__).parent
        for name in ("check-licenses.sh", "check-advisory-exception.py"):
            shutil.copyfile(source / name, self.root / "scripts" / name)
        binaries = self.root / "bin"
        binaries.mkdir()
        cargo = binaries / "cargo"
        cargo.write_text('''#!/bin/sh
if [ "$*" = "deny --version" ]; then
    echo 'cargo-deny 0.20.2'
    exit 0
fi
if [ "$1" = "locate-project" ]; then
    if [ "$OZPB_TEST_WRONG_WORKSPACE" = 1 ]; then
        printf '%s/Cargo.toml\\n' "$(pwd -P)"
    else
        cd "$(dirname "$4")" || exit 92
        printf '%s/Cargo.toml\\n' "$(pwd -P)"
    fi
    exit 0
fi
found=0
for arg do
    if [ "$arg" = "--locked" ]; then found=1; fi
done
if [ "$found" != 1 ]; then
    echo 'missing --locked: metadata could change the reviewed graph' >&2
    exit 91
fi
printf '%s\\n' "$*" >> "$OZPB_TEST_CARGO_LOG"
case "$*" in
    'deny --locked check advisories '*) exit "$OZPB_TEST_ROOT_ADVISORY_STATUS" ;;
esac
''')
        cargo.chmod(0o755)
        (binaries / "cargo-deny").symlink_to(cargo)
        return subprocess.run(["/bin/bash", str(self.root / "scripts/check-licenses.sh")],
                              env={**os.environ, "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
                                   "OZPB_TEST_CARGO_LOG": str(self.root / "cargo.log"),
                                   "OZPB_TEST_ROOT_ADVISORY_STATUS": "42" if fail_root_advisories else "0",
                                   "OZPB_TEST_WRONG_WORKSPACE": "1" if wrong_workspace else "0"},
                              capture_output=True, text=True)

    def test_gate_refuses_expiry_before_running_cargo(self):
        self.policy["expires_utc"] = "2000-01-01"
        self.write_policy()
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exception expired", result.stderr)
        self.assertFalse((self.root / "cargo.log").exists())

    def permit_workspace_exception_for_gate_test(self):
        self.policy["expires_utc"] = str(datetime.datetime.now(datetime.timezone.utc).date()
                                         + datetime.timedelta(days=1))
        self.write_policy()

    def test_all_locked_manifests_use_their_scoped_advisory_policy(self):
        self.permit_workspace_exception_for_gate_test()
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = []
        for line in (self.root / "cargo.log").read_text().splitlines():
            args = line.split()
            self.assertIn("--locked", args)
            manifest = args[args.index("--manifest-path") + 1] if "--manifest-path" in args else "Cargo.toml"
            config = args[args.index("--config") + 1] if "--config" in args else "deny.toml"
            checks = args[args.index("check") + 1:]
            if "-A" in checks:
                checks = checks[:checks.index("-A")]
            actual.append((manifest, config, tuple(checks)))

        manifests = ["Cargo.toml", "contracts/Cargo.toml", "execution-runtime/Cargo.toml"]
        policies = [f"contracts/{name}/Cargo.toml" for name in POLICIES]
        expected = [(manifest, "deny.toml", ("licenses", "bans", "sources"))
                    for manifest in manifests + policies]
        expected.extend((manifest, "deny.toml", ("advisories",)) for manifest in manifests)
        expected.extend((manifest, "contracts/deny-standalone.toml", ("advisories",)) for manifest in policies)
        self.assertCountEqual(actual, expected)
        policy = tomllib.loads((self.root / "contracts/deny-standalone.toml").read_text())["advisories"]
        self.assertEqual({entry["id"] for entry in policy["ignore"]},
                         {"RUSTSEC-2026-0387", "RUSTSEC-2024-0436"})
        self.assertEqual(policy["yanked"], "deny")

    def test_workspace_advisory_failure_does_not_hide_standalone_audits(self):
        self.permit_workspace_exception_for_gate_test()
        result = self.run_gate(fail_root_advisories=True)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertNotIn("GATE PASSED", result.stdout)
        calls = (self.root / "cargo.log").read_text().splitlines()
        self.assertEqual(sum("deny-standalone.toml check advisories" in line for line in calls), 4)

    def test_missing_declared_standalone_lock_fails(self):
        self.permit_workspace_exception_for_gate_test()
        lock = Path("contracts") / POLICIES[0] / "Cargo.lock"
        (self.root / lock).unlink()
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(lock), result.stderr)

    def test_standalone_manifest_must_resolve_its_own_workspace(self):
        self.permit_workspace_exception_for_gate_test()
        result = self.run_gate(wrong_workspace=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cargo resolved a different workspace manifest", result.stderr)
        self.assertFalse((self.root / "cargo.log").exists())


if __name__ == "__main__":
    unittest.main()
