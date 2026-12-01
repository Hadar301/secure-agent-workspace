#!/usr/bin/env -S uv run --script
"""Prepare pinned OpenShell source. Never build, publish or activate a runtime."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]


class PreparationError(ValueError):
    """Fixed errors must not include local source or command contents."""


def git(source, *args):
    result = subprocess.run(["git", "-C", str(source), *args],
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise PreparationError("NativeSupervisorSourceCommandRejected")
    return result.stdout.strip()


def prepare(source, *, apply=False):
    source = Path(source).resolve(strict=True)
    lock = yaml.safe_load((ROOT / "deploy/confidential/source-lock.yaml").read_text())
    expected = lock["base"]["openshell"]
    if not re.fullmatch(r"[a-f0-9]{40}", expected) or git(source, "rev-parse", "HEAD") != expected:
        raise PreparationError("NativeSupervisorSourceRevisionChanged")
    if Path(git(source, "rev-parse", "--show-toplevel")).resolve() != source:
        raise PreparationError("NativeSupervisorSourceRootRejected")
    if git(source, "status", "--porcelain", "--untracked-files=normal"):
        raise PreparationError("NativeSupervisorSourceHasLocalChanges")
    records = lock["nativeCredentials"]["files"]
    frozen = {row["path"]: row["sha256"] for row in records}
    inputs = ["deploy/confidential/openshell-confidential.patch",
              "deploy/confidential/native-supervisor.patch",
              "deploy/confidential/native-credentials.rs"]
    for name in inputs:
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != frozen.get(name):
            raise PreparationError("NativeSupervisorInputChanged")
    patches = [str(ROOT / name) for name in inputs[:2]]
    target = source / "crates/openshell-supervisor/src/confidential_credentials.rs"
    if target.exists() or target.is_symlink():
        raise PreparationError("NativeSupervisorModuleAlreadyExists")
    git(source, "apply", "--check", *patches)
    if apply:
        git(source, "apply", *patches)
        with target.open("xb") as stream:
            stream.write((ROOT / inputs[2]).read_bytes())
    return {"schemaVersion": 1, "sourceRevision": expected,
            "status": "prepared" if apply else "checked", "inputs": {k:frozen[k] for k in inputs},
            "imageBuilt": False, "clusterChanged": False, "qualified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--apply", action="store_true",
                        help="Apply to the verified clean source; default checks only")
    args = parser.parse_args()
    try:
        result = prepare(args.source, apply=args.apply)
    except PreparationError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, yaml.YAMLError):
        print("NativeSupervisorPreparationFailed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
