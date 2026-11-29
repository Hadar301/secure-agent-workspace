#!/usr/bin/env python3
"""Generate the pinned stock SDK in scratch and test its real wire contracts.

No network, cluster, package installation, source modification or image build.
Install the pinned grpcio-tools dependency separately in an isolated environment.
"""

import argparse
import hashlib
import json
import importlib.metadata
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


from sdk_profiles import PROFILES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openshell-source", required=True, type=Path)
    parser.add_argument("--profile", choices=PROFILES, default="stock")
    parser.add_argument("--scratch-parent", type=Path)
    args = parser.parse_args()
    source = args.openshell_source.resolve()
    revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    pin, lock_name = PROFILES[args.profile]
    if revision != pin:
        parser.error(f"OpenShell source must be pinned at {pin}")
    lock = json.loads((Path(__file__).parent / lock_name).read_text())
    for name, expected in lock.items():
        if hashlib.sha256((source / name).read_bytes()).hexdigest() != expected:
            parser.error("SDK source checksum mismatch")
    subprocess.run(["git", "-C", str(source), "diff", "--exit-code", "HEAD", "--",
                    "proto", "python/openshell", "tasks/scripts/generate_python_proto.py"],
                   check=True, stdout=subprocess.DEVNULL)
    if importlib.util.find_spec("grpc_tools") is None:
        parser.error("grpcio-tools==1.80.0 is required in the isolated test environment")
    if importlib.metadata.version("grpcio-tools") != "1.80.0":
        parser.error("use grpcio-tools==1.80.0 for repeatable generated-SDK tests")
    repo = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="saw-stock-protobuf-", dir=args.scratch_parent) as temporary:
        scratch = Path(temporary)
        shutil.copytree(source / "proto", scratch / "proto")
        shutil.copytree(source / "python/openshell", scratch / "python/openshell",
                        ignore=shutil.ignore_patterns("__pycache__", "*_test.py"))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        generation = [sys.executable, str(source / "tasks/scripts/generate_python_proto.py")]
        if args.profile == "confidential":
            generation.append("--no-pyi")
        subprocess.run(generation, cwd=scratch, env=env, check=True)
        env["PYTHONPATH"] = os.pathsep.join([str(scratch / "python"), str(repo / "kubernetes-runtime"),
                                            env.get("PYTHONPATH", "")])
        env["SAW_STOCK_SDK_TESTS"] = "1"
        command = [sys.executable, "-c", "import pytest,sys; sys.exit(pytest.main(sys.argv[1:]))",
                   "-q", "-p", "no:cacheprovider", f"--basetemp={scratch / 'pytest'}",
                   str(repo / "tests/kubernetes_runtime")]
        return subprocess.call(command, cwd=repo, env=env)


if __name__ == "__main__":
    raise SystemExit(main())
