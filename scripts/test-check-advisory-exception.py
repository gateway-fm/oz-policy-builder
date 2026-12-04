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
CRYPTO_BIGINT = "RUSTSEC-2026-0387"
DALEK = "RUSTSEC-2026-0620"
GENERATED = "contracts/golden-transfer-policy"
ROOT_PACKAGE = {"name": "generated-sub-transfer-r0", "version": "0.1.0"}
# The three workspaces and the lockfile every generated policy embeds.
AUDITED = {"Cargo.lock", "contracts/Cargo.lock", "execution-runtime/Cargo.lock", f"{GENERATED}/Cargo.lock"}
# The root workspace locks only the fixed curve25519-dalek, which the Dalek guard checks instead.
INVENTORIED = {CRYPTO_BIGINT: AUDITED, DALEK: AUDITED - {"Cargo.lock"}}
# Registry packages carry a source; this tree's own crates, path packages, do not.
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CRYPTO = [
    {"name": "crypto-bigint", "version": "0.5.5", "source": REGISTRY, "checksum": "reviewed",
     "dependencies": []},
    {"name": "elliptic-curve", "version": "0.13.8", "source": REGISTRY, "dependencies": ["crypto-bigint"]},
]
AFFECTED_DALEK = [
    {"name": "curve25519-dalek", "version": "4.1.3", "source": REGISTRY, "checksum": "reviewed"},
    {"name": "ed25519-dalek", "version": "2.2.0", "source": REGISTRY,
     "dependencies": ["curve25519-dalek 4.1.3"]},
]
FIXED_DALEK = [
    {"name": "curve25519-dalek", "version": "5.1.0", "source": REGISTRY},
    {"name": "ed25519-dalek", "version": "3.0.0", "source": REGISTRY,
     "dependencies": ["curve25519-dalek 5.1.0"]},
]
# A tree that builds only with stable compilers: a dated nightly for fmt alone, the backend cfg
# the advisory recommends, a toolchain variable read from rust-toolchain.toml.
STABLE_TREE = {
    "rust-toolchain.toml": '[toolchain]\nchannel = "1.91.1"\n',
    f"{GENERATED}/rust-toolchain.toml": '[toolchain]\nchannel = "1.91.1"\ntargets = ["wasm32v1-none"]\n',
    ".github/workflows/ci.yml": (
        "jobs:\n  fmt:\n    env:\n      NIGHTLY: nightly-2026-08-23\n    steps:\n"
        '      # `cargo +nightly fmt` is what upstream runs.\n'
        '      - run: cargo "+$NIGHTLY" fmt --all --check\n'
        "      - run: RUSTFLAGS='--cfg curve25519_dalek_backend=\"serial\"' cargo test --locked\n"),
    "scripts/pinned.sh": (
        'TOOLCHAIN="$(sed -n \'s/^channel = "\\(.*\\)"/\\1/p\' rust-toolchain.toml)"\n'
        'RUSTUP_TOOLCHAIN="$TOOLCHAIN" rustc -vV\nRUSTUP_TOOLCHAIN=1.91.1 cargo build --locked\n'
        'echo "${RUSTUP_TOOLCHAIN:-unset}"\n'),
    "deployment/Dockerfile": (
        "FROM caddy:2.11.9-alpine AS proxy\n"
        f"FROM --platform=$BUILDPLATFORM rust:1.91.1-slim-trixie@sha256:{'f' * 64} AS build\n"
        "COPY .github/workflows/nightly-live.yml ./.github/workflows/nightly-live.yml\n"
        "RUN rustup target add wasm32v1-none\n"
        "ENV RUSTUP_TOOLCHAIN=1.91.1 RUSTUP_AUTO_INSTALL=0\n"
        "FROM build AS runtime\n"),
    # Installed as $CARGO_HOME/config.toml in the image; sources and network settings are fine.
    "deployment/cargo-config.toml": (
        '[net]\noffline = true\n\n[source.crates-io]\nreplace-with = "vendored-sources"\n\n'
        '[source.vendored-sources]\ndirectory = "/opt/ozpb/vendor"\n'),
}


class ExceptionTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        (self.root / "scripts").mkdir()
        self.write_deny(CRYPTO_BIGINT, DALEK)
        self.locks = {name: [*CRYPTO, *AFFECTED_DALEK] for name in AUDITED}
        self.locks["Cargo.lock"] = list(FIXED_DALEK)
        self.locks[f"{GENERATED}/Cargo.lock"].insert(0, ROOT_PACKAGE)
        for name, packages in self.locks.items():
            self.write_lock(name, packages)
        self.policy = {"exceptions": [
            {"advisory": advisory, "owner": "reviewing maintainer", "expires_utc": "2026-11-10",
             "lock_inventories": {name: guard.fingerprint({"package": self.locks[name]},
                                                          guard.ADVISORIES[advisory].sensitive)
                                  for name in INVENTORIED[advisory]}}
            for advisory in (CRYPTO_BIGINT, DALEK)]}
        self.write_policy()
        self.write_crate(GENERATED, ROOT_PACKAGE["name"])
        for name, text in STABLE_TREE.items():
            self.write(name, text)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def write_deny(self, *advisories):
        self.write("deny.toml", "[advisories]\nignore = [" + ", ".join(
            f'{{id = "{advisory}"}}' for advisory in advisories) + "]\n")

    def write_crate(self, directory, name):
        self.write(f"{directory}/Cargo.toml", f'[package]\nname = "{name}"\nversion = "0.1.0"\n')

    def write_lock(self, name, packages):
        self.write(name, 'version = 4\n' + ('package = []\n' if not packages else '') + ''.join(
            '\n[[package]]\n' + ''.join(f'{key} = {json.dumps(value)}\n' for key, value in package.items())
            for package in packages))

    def write_policy(self):
        self.write("scripts/advisory-exception.json", json.dumps(self.policy))

    def record(self, advisory):
        [record] = [record for record in self.policy["exceptions"] if record["advisory"] == advisory]
        return record

    def refuses(self, pattern, today=TODAY):
        with self.assertRaisesRegex(ValueError, pattern):
            guard.check(self.root, today)

    def test_reviewed_inventories_before_expiry_pass(self):
        guard.check(self.root, TODAY)

    def test_expiry_day_and_later_fail(self):
        for day in (datetime.date(2026, 11, 10), datetime.date(2026, 11, 11)):
            with self.subTest(day=day):
                self.refuses("expired", day)

    def test_each_exception_expires_on_its_own_date(self):
        self.record(DALEK)["expires_utc"] = "2026-10-27"
        self.write_policy()
        self.refuses(f"{DALEK} exception expired")

    def test_every_audited_lockfile_is_inventoried(self):
        self.assertEqual(set(guard.AUDITED), AUDITED)
        for advisory, locks in INVENTORIED.items():
            with self.subTest(advisory=advisory):
                self.assertEqual(set(guard.ADVISORIES[advisory].inventoried), locks)

    def test_omitted_lockfile_fails(self):
        for advisory, locks in INVENTORIED.items():
            for name in sorted(locks):
                inventories = dict(self.record(advisory)["lock_inventories"])
                del self.record(advisory)["lock_inventories"][name]
                self.write_policy()
                with self.subTest(advisory=advisory, lock=name):
                    self.refuses(f"{advisory}: .*every audited lockfile")
                self.record(advisory)["lock_inventories"] = inventories
                self.write_policy()

    def test_new_root_dependency_fails(self):
        self.write_lock("Cargo.lock", [*CRYPTO, *FIXED_DALEK])
        self.refuses(f"{CRYPTO_BIGINT}: Cargo.lock: .*inventory changed")

    def test_changed_version_checksum_or_caller_fails(self):
        for advisory, affected in ((CRYPTO_BIGINT, "crypto-bigint"), (DALEK, "curve25519-dalek")):
            for mutation in ("version", "checksum", "caller"):
                packages = json.loads(json.dumps(self.locks["execution-runtime/Cargo.lock"]))
                if mutation == "caller":
                    packages.append({"name": "new-signer", "version": "1.0.0", "dependencies": [affected]})
                else:
                    next(p for p in packages if p["name"] == affected)[mutation] = "different"
                self.write_lock("execution-runtime/Cargo.lock", packages)
                with self.subTest(advisory=advisory, mutation=mutation):
                    self.refuses(f"{advisory}: execution-runtime/Cargo.lock: .*inventory changed")
        self.write_lock("execution-runtime/Cargo.lock", self.locks["execution-runtime/Cargo.lock"])
        guard.check(self.root, TODAY)

    def test_this_trees_own_crates_count_by_name_and_affected_dependencies(self):
        # Every release bumps the version of this tree's crates (docs/VERSIONING.md step 2), so a
        # bump must not read as a change to the reviewed inventory; a new affected dependency must.
        name = "execution-runtime/Cargo.lock"
        reviewed = list(self.locks[name])

        def runtime(version, *dependencies):
            return [*reviewed, {"name": "ozpb-execution-runtime", "version": version,
                                "dependencies": ["ed25519-dalek", "elliptic-curve", *dependencies]}]

        self.write_lock(name, runtime("0.1.0"))
        for advisory in (CRYPTO_BIGINT, DALEK):
            self.record(advisory)["lock_inventories"][name] = guard.fingerprint(
                {"package": runtime("0.1.0")}, guard.ADVISORIES[advisory].sensitive)
        self.write_policy()
        guard.check(self.root, TODAY)
        self.write_lock(name, runtime("0.2.0", "serde"))
        guard.check(self.root, TODAY)
        for affected, advisory in (("crypto-bigint", CRYPTO_BIGINT), ("curve25519-dalek 4.1.3", DALEK)):
            self.write_lock(name, runtime("0.2.0", affected))
            with self.subTest(affected=affected):
                self.refuses(f"{advisory}: {name}: .*inventory changed")

    def test_missing_policy_fails(self):
        (self.root / "scripts/advisory-exception.json").unlink()
        with self.assertRaises(OSError):
            guard.check(self.root, TODAY)

    def test_an_ignore_without_its_own_record_fails(self):
        self.policy["exceptions"] = [self.record(CRYPTO_BIGINT)]
        self.write_policy()
        self.refuses(f"{DALEK} is ignored in deny.toml with no exception recorded")

    def test_wrong_id_duplicate_or_missing_owner_fails(self):
        original = json.loads(json.dumps(self.policy))
        for change, pattern in ((lambda r: r.update(advisory="RUSTSEC-2099-0001"), "no reviewed guard"),
                                (lambda r: r.update(advisory=""), "no reviewed guard"),
                                (lambda r: r.update(owner=" "), "owner"),
                                (lambda r: self.policy["exceptions"].append(dict(r)), "recorded twice")):
            change(self.record(DALEK))
            self.write_policy()
            with self.subTest(pattern=pattern):
                self.refuses(pattern)
            self.policy = json.loads(json.dumps(original))
            self.write_policy()

    def test_removing_exceptions_restores_normal_audit_without_guard(self):
        self.write_deny()
        (self.root / "scripts/advisory-exception.json").unlink()
        guard.check(self.root, datetime.date(2030, 1, 1))

    def test_the_dalek_acceptance_holds_only_for_stable_builds(self):
        cases = {
            "a nightly toolchain file": (f"{GENERATED}/rust-toolchain.toml",
                                         '[toolchain]\nchannel = "nightly-2026-08-23"\n'),
            "a floating stable channel": ("rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n'),
            "a toolchain file with no channel": ("rust-toolchain.toml", '[toolchain]\npath = "/opt/rust"\n'),
            "a legacy toolchain file": ("execution-runtime/rust-toolchain", "nightly\n"),
            "a nightly build in a workflow": (".github/workflows/build.yml",
                                              "jobs:\n  b:\n    steps:\n      - run: cargo +nightly build\n"),
            "a nightly variable for a build": ("scripts/build.sh", 'cargo "+$NIGHTLY" test --locked\n'),
            "nightly through rustup run": ("scripts/build.sh", "rustup run nightly cargo test\n"),
            "nightly through a rustup override": ("scripts/build.sh", "rustup override set nightly-2026-08-23\n"),
            "nightly through the override's other name": ("scripts/build.sh", "rustup override add nightly\n"),
            "nightly as rustup's default in a Dockerfile": (
                "deployment/Dockerfile", "FROM rust:1.91.1-slim AS build\nRUN rustup default nightly\n"),
            "a nightly build in a Dockerfile": (
                "deployment/Dockerfile", "FROM rust:1.91.1-slim AS build\nRUN cargo +nightly build --locked\n"),
            "a nightly toolchain in a Dockerfile environment": (
                "deployment/Dockerfile", "FROM rust:1.91.1-slim AS build\nENV RUSTUP_TOOLCHAIN=nightly\n"),
            "the same in the ENV instruction's older form": (
                "deployment/Dockerfile", "FROM rust:1.91.1-slim AS build\nENV RUSTUP_TOOLCHAIN nightly\n"),
            "a rustup override for a path": ("scripts/build.sh",
                                             "rustup override set --path contracts nightly\n"),
            "nightly as rustup's default": (".github/workflows/build.yml",
                                            "jobs:\n  b:\n    steps:\n      - run: rustup default nightly\n"),
            "a compiler in the installed cargo configuration": (
                "deployment/cargo-config.toml", '[build]\nrustc = "/opt/nightly/bin/rustc"\n'),
            "a compiler wrapper in the installed cargo configuration": (
                "deployment/cargo-config.toml", '[build]\nrustc-workspace-wrapper = "/usr/bin/env"\n'),
            "flags in the installed cargo configuration": (
                "deployment/cargo-config.toml", 'build.rustflags = ["--cfg", "nightly"]\n'),
            "target flags in the installed cargo configuration": (
                "deployment/cargo-config.toml",
                '[target.x86_64-unknown-linux-gnu]\nrustflags = ["--cfg", "nightly"]\n'),
            "an environment in the installed cargo configuration": (
                "deployment/cargo-config.toml", '[env]\nRUSTC_BOOTSTRAP = "1"\n'),
            "an installed cargo configuration that does not parse": (
                "deployment/cargo-config.toml", "[build\n"),
            "an ambient toolchain": ("scripts/build.sh", "RUSTUP_TOOLCHAIN=nightly cargo build\n"),
            "a toolchain from elsewhere": ("scripts/build.sh", 'RUSTUP_TOOLCHAIN="$CHANNEL" cargo build\n'),
            "a toolchain in a workflow environment": (".github/workflows/build.yml",
                                                      "env:\n  RUSTUP_TOOLCHAIN: beta\n"),
            "a cargo configuration": ("contracts/.cargo/config.toml", "[build]\nrustflags = []\n"),
            "a legacy cargo configuration": (".cargo/config", "[build]\n"),
            "a nightly Rust image": ("deployment/Dockerfile", "FROM rustlang/rust:nightly-slim AS build\n"),
            "an unversioned Rust image": ("deployment/Dockerfile", "FROM docker.io/library/rust:latest\n"),
            "an untagged Rust image": ("deployment/Dockerfile", f"FROM rust@sha256:{'0' * 64}\n"),
            "an image from a build argument": ("deployment/Dockerfile", "ARG BASE\nFROM $BASE AS build\n"),
        }
        for case, (name, text) in cases.items():
            path = self.root / name
            original = path.read_text() if path.exists() else None
            self.write(name, text)
            with self.subTest(case=case):
                self.refuses(f"{DALEK}: {name}")
            if original is None:
                path.unlink()
            else:
                path.write_text(original)
        guard.check(self.root, TODAY)

    def test_an_ignore_reaches_the_root_lock_so_it_must_hold_only_fixed_versions(self):
        for version in ("4.1.3", "5.0.0", "5.1.0-rc.1"):
            self.write_lock("Cargo.lock", [{"name": "curve25519-dalek", "version": version}])
            self.record(CRYPTO_BIGINT)["lock_inventories"]["Cargo.lock"] = guard.fingerprint(
                {"package": [{"name": "curve25519-dalek", "version": version}]},
                guard.ADVISORIES[CRYPTO_BIGINT].sensitive)
            self.write_policy()
            with self.subTest(version=version):
                self.refuses(f"{DALEK}: Cargo.lock: curve25519-dalek {version}")

    def test_applicability_is_checked_only_while_the_advisory_is_ignored(self):
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "nightly"\n')
        self.refuses(DALEK)
        self.write_deny(CRYPTO_BIGINT)
        guard.check(self.root, TODAY)

    def test_the_tree_is_what_git_lists(self):
        self.write(".gitignore", "target/\n")
        self.write("target/.cargo/config.toml", "[build]\n")
        guard.check(self.root, TODAY)
        shutil.rmtree(self.root / ".git")
        self.refuses("git")

    def unexpired(self):
        tomorrow = datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=1)
        for record in self.policy["exceptions"]:
            record["expires_utc"] = str(tomorrow)
        self.write_policy()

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
        self.record(CRYPTO_BIGINT)["expires_utc"] = "2000-01-01"
        self.write_policy()
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exception expired", result.stderr)
        self.assertFalse((self.root / "cargo.log").exists())

    def test_gate_refuses_a_nightly_build_before_running_cargo(self):
        self.unexpired()
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "nightly"\n')
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"{DALEK}: rust-toolchain.toml", result.stderr)
        self.assertFalse((self.root / "cargo.log").exists())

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
