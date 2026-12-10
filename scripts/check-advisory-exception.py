#!/usr/bin/env python3
"""Bound each temporarily accepted advisory by date, dependency inventory and applicability.

An ignore in deny.toml applies to every cargo-deny run. scripts/check-licenses.sh runs this first,
and it refuses an ignore of an advisory listed below unless scripts/advisory-exception.json holds
one unexpired record for it with an owner and the reviewed lock inventories, and, where the
acceptance rests on a premise the tree can show, that premise still holds.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Callable, NamedTuple, Optional

# The three workspaces, and the lockfile every generated policy embeds (codegen copies it with
# only the root package renamed; scripts/check-licenses.sh holds the committed copies to it).
AUDITED = ("Cargo.lock", "contracts/Cargo.lock", "execution-runtime/Cargo.lock",
           "contracts/golden-transfer-policy/Cargo.lock")
STABLE = re.compile(r"\d+\.\d+(?:\.\d+)?")


def fingerprint(lock, sensitive):
    """The affected packages and every direct caller.

    A registry package counts whole: version, source, checksum and dependencies. A package with no
    source is this tree's own crate, whose version every release bumps (docs/VERSIONING.md), so it
    counts only by its name and the affected packages it depends on.
    """
    inventory = []
    for package in lock["package"]:
        dependencies = package.get("dependencies", [])
        affected = [dependency for dependency in dependencies if dependency.split()[0] in sensitive]
        if package["name"] not in sensitive and not affected:
            continue
        if "source" in package:
            entry = dict(package)
            if "dependencies" in entry:
                entry["dependencies"] = sorted(dependencies)
        else:
            entry = {"name": package["name"], "dependencies": sorted(affected)}
        inventory.append(entry)
    inventory.sort(key=lambda entry: (entry["name"], entry.get("version", ""), entry.get("source", "")))
    encoded = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def tree(root):
    """The tree's files as git lists them: tracked, and untracked unless ignored."""
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others",
                             "--exclude-standard"], capture_output=True)
    if listed.returncode != 0:
        raise ValueError("cannot list the tree's files with git: "
                         + listed.stderr.decode(errors="replace").strip())
    return sorted({os.fsdecode(name) for name in listed.stdout.split(b"\0") if name})


def lines(root, name):
    """(number, text) of a file's lines that are not whole-line comments."""
    try:
        text = (root / name).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    return [(number, line) for number, line in enumerate(text.splitlines(), 1)
            if not line.lstrip().startswith("#")]


def toolchain_channel(text):
    try:
        return str(tomllib.loads(text)["toolchain"]["channel"])
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return text.strip()  # the legacy one-line form


def below(version, fixed):
    core, _, prerelease = version.partition("+")[0].partition("-")
    numbers = tuple(int(part) for part in core.split("."))
    return numbers < fixed or (numbers == fixed and bool(prerelease))


# A toolchain override naming a nightly: `+nightly…`, `"+$NIGHTLY"`, `rustup run nightly…`, and
# the settings that outlast the command, `rustup override set [--path DIR] nightly…` (`add` is
# the same command under another name) and `rustup default nightly…`.
NIGHTLY = re.compile(r"(?:\+\s*|rustup\s+(?:run|override\s+(?:set|add)(?:\s+--path(?:\s+|=)\S+)?|default)"
                     r"\s+)[\"']?\$?\{?[\w-]*nightly[\w-]*\}?[\"']?", re.IGNORECASE)
FORMAT_ONLY = re.compile(r"\s+(?:cargo\s+)?(?:fmt|rustfmt)\b")
SETS_TOOLCHAIN = re.compile(r"(?<![\w{$])RUSTUP_TOOLCHAIN\s*[=:]\s*(\S*)")
# A Dockerfile's `ENV NAME value`, the instruction's older form, sets one variable with no `=`.
ENV_WITHOUT_EQUALS = re.compile(r"^\s*ENV\s+RUSTUP_TOOLCHAIN\s+(\S+)", re.IGNORECASE)
FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.IGNORECASE)
# deployment/entrypoint.sh installs deployment/cargo-config.toml as the image's
# $CARGO_HOME/config.toml, so it applies to every build there.
INSTALLED_CARGO_CONFIG = re.compile(r"(?:^|/)cargo[-_]config\.toml$")


def compiler_settings(config, path=()):
    """The keys of a cargo configuration that choose the compiler, its flags or its environment:
    `build.rustc` and its wrappers, any `rustflags`, and `[env]`, which reaches rustc too."""
    for key, value in config.items():
        here = (*path, key)
        if here in (("env",), ("build", "rustc"), ("build", "rustc-wrapper"),
                    ("build", "rustc-workspace-wrapper")) or key == "rustflags":
            yield ".".join(here)
        elif isinstance(value, dict):
            yield from compiler_settings(value, here)


def stable_builds_only(root):
    """curve25519-dalek 4.x compiles its affected AVX-512 backend only with a nightly compiler."""
    for name in tree(root):
        base = name.rsplit("/", 1)[-1]
        dockerfile = base in ("Containerfile", "Dockerfile") or base.startswith("Dockerfile.") or \
            base.endswith(".Dockerfile")
        if base in ("rust-toolchain", "rust-toolchain.toml"):
            channel = toolchain_channel((root / name).read_text(encoding="utf-8", errors="replace"))
            if not STABLE.fullmatch(channel):
                raise ValueError(f"{name}: pins {channel!r}, not a numbered stable release")
        if re.search(r"(?:^|/)\.cargo/config(?:\.toml)?$", name):
            raise ValueError(f"{name}: a cargo configuration can change the compiler or its flags "
                             "for every build")
        if INSTALLED_CARGO_CONFIG.search(name):
            try:
                config = tomllib.loads((root / name).read_text(encoding="utf-8"))
            except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
                raise ValueError(f"{name}: does not parse as TOML, so what it sets cannot be "
                                 f"checked: {error}") from None
            found = sorted(compiler_settings(config))
            if found:
                raise ValueError(f"{name}: sets {', '.join(found)}, which change the compiler, its "
                                 "flags or its environment for every build that reads it")
        # A Dockerfile's RUN and ENV lines select a toolchain the way a script's lines do.
        if name.startswith(".github/workflows/") or name.endswith((".sh", ".bash")) or dockerfile:
            text = (root / name).read_text(encoding="utf-8", errors="replace")
            for number, line in lines(root, name):
                for match in NIGHTLY.finditer(line):
                    if not FORMAT_ONLY.match(line, match.end()):
                        raise ValueError(f"{name}:{number}: a nightly toolchain for something "
                                         "other than fmt")
                settings = [*SETS_TOOLCHAIN.finditer(line),
                            *(ENV_WITHOUT_EQUALS.finditer(line) if dockerfile else ())]
                for match in settings:
                    value = match.group(1).strip("\"'")
                    variable = re.fullmatch(r"\$\{?(\w+)\}?", value)
                    if STABLE.fullmatch(value) or variable and re.search(
                            rf"(?m)^\s*(?:export\s+|local\s+|readonly\s+)?{variable.group(1)}=.*"
                            r"rust-toolchain\.toml", text):
                        continue
                    raise ValueError(f"{name}:{number}: RUSTUP_TOOLCHAIN is set to {value!r}, "
                                     "neither a numbered release nor read from rust-toolchain.toml")
        if dockerfile:
            for number, line in lines(root, name):
                image = FROM.match(line)
                if not image:
                    continue
                reference = image.group(1).split("@", 1)[0]
                if "$" in reference:
                    raise ValueError(f"{name}:{number}: a base image chosen by a build argument "
                                     "cannot be checked")
                repository, _, tag = reference.rpartition(":") if ":" in reference.rsplit("/", 1)[-1] \
                    else (reference, "", "")
                if repository.rsplit("/", 1)[-1] == "rust" and (
                        not re.match(r"\d+\.\d+(?:\.\d+)?(?:-|$)", tag) or "nightly" in tag.lower()):
                    raise ValueError(f"{name}:{number}: the Rust base image {reference!r} does not "
                                     "name a numbered stable release")
    # deny.toml's ignore reaches the root workspace's run too, which this acceptance does not cover.
    for package in tomllib.loads((root / "Cargo.lock").read_text())["package"]:
        if package["name"] == "curve25519-dalek" and below(package["version"], (5, 1, 0)):
            raise ValueError(f"Cargo.lock: curve25519-dalek {package['version']} is below the fixed "
                             "5.1.0, and the root workspace is outside this acceptance")


class Accepted(NamedTuple):
    sensitive: frozenset  # affected packages; the inventory also takes their direct callers
    inventoried: tuple  # the audited lockfiles whose inventory the acceptance fixes
    applies: Optional[Callable] = None  # raises ValueError when the acceptance's premise fails


ADVISORIES = {
    # crypto-bigint: native signature verification and key recovery in the Soroban host.
    "RUSTSEC-2026-0387": Accepted(
        frozenset({"crypto-bigint", "elliptic-curve", "ecdsa", "k256", "p256", "primeorder",
                   "soroban-env-host"}),
        AUDITED),
    # curve25519-dalek's AVX-512 backend in the Soroban graphs' 4.1.3. The root workspace locks
    # only the fixed 5.1.0, which the applicability guard requires instead of an inventory.
    "RUSTSEC-2026-0620": Accepted(
        frozenset({"curve25519-dalek", "ed25519-dalek"}), AUDITED[1:], stable_builds_only),
}


def check(root, today):
    config = tomllib.loads((root / "deny.toml").read_text())
    ignored = {entry if isinstance(entry, str) else entry.get("id")
               for entry in config.get("advisories", {}).get("ignore", [])}
    accepted = sorted(ignored & set(ADVISORIES))
    if not accepted:
        return
    records = {}
    for record in json.loads((root / "scripts/advisory-exception.json").read_text())["exceptions"]:
        advisory = record.get("advisory")
        if advisory not in ADVISORIES:
            raise ValueError(f"{advisory!r}: no reviewed guard for this advisory in "
                             "scripts/check-advisory-exception.py")
        if advisory in records:
            raise ValueError(f"{advisory}: recorded twice")
        records[advisory] = record
    for advisory in accepted:
        if advisory not in records:
            raise ValueError(f"{advisory} is ignored in deny.toml with no exception recorded")
        record, accepted_as = records[advisory], ADVISORIES[advisory]
        if not str(record.get("owner", "")).strip():
            raise ValueError(f"{advisory}: the exception needs its responsible owner")
        expires = datetime.date.fromisoformat(record["expires_utc"])
        if today >= expires:
            raise ValueError(f"{advisory} exception expired at {expires} 00:00 UTC; reassess or remove it")
        if set(record["lock_inventories"]) != set(accepted_as.inventoried):
            raise ValueError(f"{advisory}: the exception must cover every audited lockfile it reaches: "
                             + ", ".join(accepted_as.inventoried))
        for name in accepted_as.inventoried:
            lock = tomllib.loads((root / name).read_text())
            if fingerprint(lock, accepted_as.sensitive) != record["lock_inventories"][name]:
                raise ValueError(f"{advisory}: {name}: the reviewed dependency inventory changed; "
                                 "reassess the exception")
        if accepted_as.applies:
            try:
                accepted_as.applies(root)
            except ValueError as error:
                raise ValueError(f"{advisory}: {error}") from None


if __name__ == "__main__":
    try:
        check(Path(__file__).resolve().parent.parent,
              datetime.datetime.now(datetime.timezone.utc).date())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"advisory exception refused: {error}", file=sys.stderr)
        raise SystemExit(1)
    print("advisory exceptions: expiry, dependency inventories and applicability OK")
