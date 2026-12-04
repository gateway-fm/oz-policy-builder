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
import unittest

spec = importlib.util.spec_from_file_location("guard", Path(__file__).with_name("check-advisory-exception.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
TODAY = datetime.date(2026, 10, 27)
GENERATED = "contracts/golden-transfer-policy"
ROOT_PACKAGE = {"name": "generated-sub-transfer-r0", "version": "0.1.0"}
# The three workspaces and the lockfile every generated policy embeds.
AUDITED = {"Cargo.lock", "contracts/Cargo.lock", "execution-runtime/Cargo.lock", f"{GENERATED}/Cargo.lock"}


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
        ]
        self.policy = {"advisory": guard.ADVISORY, "owner": "reviewing maintainer",
                       "expires_utc": "2026-11-10", "lock_inventories": {}}
        for name in AUDITED:
            packages = [] if name == "Cargo.lock" else self.packages
            if name.startswith(GENERATED):
                packages = [ROOT_PACKAGE, *packages]
            self.write_lock(name, packages)
            self.policy["lock_inventories"][name] = guard.fingerprint({"package": packages})
        self.write_policy()
        self.write_crate(GENERATED, ROOT_PACKAGE["name"])

    def write_crate(self, directory, name):
        (self.root / directory / "Cargo.toml").write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\n')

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

    def test_every_audited_lockfile_is_inventoried(self):
        self.assertEqual(set(guard.LOCKS), AUDITED)

    def test_omitted_lockfile_fails(self):
        for name in sorted(AUDITED):
            inventories = dict(self.policy["lock_inventories"])
            del self.policy["lock_inventories"][name]
            self.write_policy()
            with self.subTest(lock=name), self.assertRaisesRegex(ValueError, "every audited lockfile"):
                guard.check(self.root, TODAY)
            self.policy["lock_inventories"] = inventories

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
        (self.root / "scripts/advisory-exception.json").unlink()
        guard.check(self.root, datetime.date(2030, 1, 1))

    def run_gate(self):
        source = Path(__file__).parent
        for name in ("check-licenses.sh", "check-advisory-exception.py"):
            shutil.copyfile(source / name, self.root / "scripts" / name)
        binaries = self.root / "bin"
        binaries.mkdir(exist_ok=True)
        (binaries / "cargo-deny").unlink(missing_ok=True)
        cargo = binaries / "cargo"
        cargo.write_text('''#!/bin/sh
if [ "$*" = "deny --version" ]; then
    echo 'cargo-deny 0.20.2'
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
''')
        cargo.chmod(0o755)
        (binaries / "cargo-deny").symlink_to(cargo)
        return subprocess.run(["/bin/bash", str(self.root / "scripts/check-licenses.sh")],
                              env={**os.environ, "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
                                   "OZPB_TEST_CARGO_LOG": str(self.root / "cargo.log")},
                              capture_output=True, text=True)

    def test_gate_refuses_expiry_before_running_cargo(self):
        self.policy["expires_utc"] = "2000-01-01"
        self.write_policy()
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exception expired", result.stderr)
        self.assertFalse((self.root / "cargo.log").exists())

    def unexpired(self):
        self.policy["expires_utc"] = str(datetime.datetime.now(datetime.timezone.utc).date()
                                         + datetime.timedelta(days=1))
        self.write_policy()

    def test_every_lockfile_gets_each_pass_and_none_may_change(self):
        self.unexpired()
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        passes = []
        for line in (self.root / "cargo.log").read_text().splitlines():
            words = line.split()
            manifest = words[words.index("--manifest-path") + 1] if "--manifest-path" in words else "Cargo.toml"
            passes.append((manifest, words[words.index("check") + 1]))
        manifests = {str(Path(lock).with_name("Cargo.toml")) for lock in AUDITED}
        self.assertCountEqual(passes, [(manifest, check) for manifest in manifests
                                       for check in ("licenses", "advisories")])

    def test_a_single_policy_lockfile_is_the_generated_one_renamed(self):
        self.unexpired()
        generated = (self.root / GENERATED / "Cargo.lock").read_text()
        policy = "contracts/two-payment-policy"
        (self.root / policy).mkdir()
        self.write_crate(policy, "generated-two-payments-r0")
        renamed = generated.replace('name = "generated-sub-transfer-r0"', 'name = "generated-two-payments-r0"')
        for lock, verdict in ((renamed, 0), (generated, 1), (renamed.replace("0.5.5", "0.5.6"), 1)):
            (self.root / policy / "Cargo.lock").write_text(lock)
            (self.root / "cargo.log").unlink(missing_ok=True)
            result = self.run_gate()
            with self.subTest(verdict=verdict):
                self.assertEqual(result.returncode != 0, bool(verdict), result.stderr)
                if verdict:
                    self.assertIn(f"{policy}/Cargo.lock", result.stderr)
                    self.assertFalse((self.root / "cargo.log").exists())


if __name__ == "__main__":
    unittest.main()
