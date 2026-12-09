#!/usr/bin/env python3
"""Validate the date and dependency inventories for the advisory exceptions."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tomllib

ADVISORY = "RUSTSEC-2026-0387"
STANDALONE_ADVISORIES = {ADVISORY, "RUSTSEC-2024-0436"}
LOCKS = {"Cargo.lock", "contracts/Cargo.lock", "execution-runtime/Cargo.lock"}
SENSITIVE = {
    "crypto-bigint", "elliptic-curve", "ecdsa", "k256", "p256", "primeorder",
    "soroban-env-host",
}


def fingerprint(lock, sensitive=SENSITIVE):
    """Include affected packages and every direct caller, with versions and checksums."""
    inventory = []
    for package in lock["package"]:
        dependencies = package.get("dependencies", [])
        if package["name"] in sensitive or any(
            dependency.split()[0] in sensitive for dependency in dependencies
        ):
            entry = dict(package)
            if "dependencies" in entry:
                entry["dependencies"] = sorted(dependencies)
            inventory.append(entry)
    inventory.sort(key=lambda entry: (entry["name"], entry["version"], entry.get("source", "")))
    encoded = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def standalone_fingerprint(lock_path):
    lock = tomllib.loads(lock_path.read_text())
    inventory = fingerprint(lock, SENSITIVE | {"paste"}).encode()
    manifest = lock_path.with_name("Cargo.toml").read_bytes()
    return hashlib.sha256(inventory + b"\n" + manifest).hexdigest()


def advisory_ignores(path):
    config = tomllib.loads(path.read_text())
    ignores = config.get("advisories", {}).get("ignore", [])
    return {entry if isinstance(entry, str) else entry.get("id") for entry in ignores}


def standalone_locks(root):
    contracts = root / "contracts"
    workspace = tomllib.loads((contracts / "Cargo.toml").read_text())["workspace"]
    declared = {contracts / name / "Cargo.lock" for name in workspace["exclude"]}
    locks = sorted(declared.union(contracts.glob("*/Cargo.lock")))
    for lock in locks:
        if not lock.is_file() or not lock.with_name("Cargo.toml").is_file():
            raise ValueError(f"{lock.relative_to(root)}: missing standalone policy lockfile or manifest")
    return [lock.relative_to(root).as_posix() for lock in locks]


def check_inventories(root, reviewed, names, sensitive):
    for name in sorted(names):
        lock = tomllib.loads((root / name).read_text())
        if fingerprint(lock, sensitive) != reviewed[name]:
            raise ValueError(f"{name}: the reviewed dependency inventory changed; reassess the exception")


def check(root, today):
    locks = standalone_locks(root)
    workspace_exception = ADVISORY in advisory_ignores(root / "deny.toml")
    standalone_ignores = advisory_ignores(root / "contracts/deny-standalone.toml")
    if not standalone_ignores <= STANDALONE_ADVISORIES:
        raise ValueError("standalone advisory config contains an unreviewed exception")
    if not workspace_exception and not standalone_ignores:
        return locks
    policy = json.loads((root / "scripts/advisory-exception.json").read_text())
    if policy["advisory"] != ADVISORY or not policy["owner"].strip():
        raise ValueError("the advisory exception needs its reviewed ID and responsible owner")
    expires = datetime.date.fromisoformat(policy["expires_utc"])
    if today >= expires:
        raise ValueError(f"{ADVISORY} exception expired at {expires} 00:00 UTC; reassess or remove it")
    if workspace_exception:
        reviewed = policy["lock_inventories"]
        if set(reviewed) != LOCKS:
            raise ValueError("the advisory exception must cover all three workspace inventories")
        check_inventories(root, reviewed, LOCKS, SENSITIVE)
    if standalone_ignores:
        reviewed = policy["standalone_lock_inventories"]
        if set(reviewed) != set(locks):
            raise ValueError("the advisory exception must cover exactly the audited standalone policy inventories")
        for name in locks:
            if standalone_fingerprint(root / name) != reviewed[name]:
                raise ValueError(f"{name}: the reviewed manifest or dependency inventory changed; reassess the exception")
    return locks


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-standalone-locks", action="store_true")
    args = parser.parse_args()
    try:
        locks = check(Path(__file__).resolve().parent.parent,
                      datetime.datetime.now(datetime.timezone.utc).date())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"advisory exception refused: {error}", file=sys.stderr)
        raise SystemExit(1)
    summary = "advisory exception expiry and dependency inventories OK"
    if args.list_standalone_locks:
        print(summary, file=sys.stderr)
        print("\n".join(locks))
    else:
        print(summary)
