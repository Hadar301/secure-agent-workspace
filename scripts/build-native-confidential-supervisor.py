#!/usr/bin/env -S uv run --script
"""Build a local image from the pinned CDH-enabled OpenShell supervisor source."""
import argparse
import json
import platform
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]


class BuildError(ValueError):
    """Fixed errors that do not expose local paths or command output."""


def run(command, *, cwd=None, capture=False):
    result = subprocess.run(
        command,
        cwd=cwd,
        check=False,
        capture_output=capture,
        text=True,
    )
    if result.returncode:
        raise BuildError("NativeSupervisorBuildCommandFailed")
    return result.stdout.strip() if capture else ""


def load_lock():
    lock = yaml.safe_load((ROOT / "deploy/confidential/source-lock.yaml").read_text())
    revision = lock["base"]["openshell"]
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise BuildError("NativeSupervisorRevisionPinRejected")
    return revision


def verify_container_recipe(source: Path) -> str:
    dockerfile = source / "deploy/docker/Dockerfile.supervisor"
    text = dockerfile.read_text()
    base = re.search(r"^ARG SUPERVISOR_BASE_IMAGE=(\S+)$", text, re.MULTILINE)
    required_copy = (
        "COPY --chmod=0555 deploy/docker/.build/prebuilt-binaries/"
        "${TARGETARCH}/openshell-supervisor /openshell-supervisor"
    )
    if (base is None
            or not re.fullmatch(r"[^\s@]+@sha256:[a-f0-9]{64}", base.group(1))
            or required_copy not in text
            or 'ENTRYPOINT ["/openshell-supervisor"]' not in text):
        raise BuildError("NativeSupervisorContainerRecipeRejected")
    return base.group(1)


def build(source: Path, tag: str, engine: str) -> dict[str, object]:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise BuildError("NativeSupervisorBuildRequiresLinuxAmd64")
    if not tag or any(character.isspace() for character in tag):
        raise BuildError("NativeSupervisorImageTagRejected")
    if engine not in {"podman", "docker"} or shutil.which(engine) is None:
        raise BuildError("NativeSupervisorContainerEngineUnavailable")
    for tool in ("git", "cargo", "uv"):
        if shutil.which(tool) is None:
            raise BuildError("NativeSupervisorBuildToolUnavailable")

    source = source.resolve(strict=True)
    revision = load_lock()
    root = Path(run(["git", "-C", str(source), "rev-parse", "--show-toplevel"], capture=True)).resolve()
    if root != source:
        raise BuildError("NativeSupervisorSourceRootRejected")
    if run(["git", "-C", str(source), "rev-parse", "HEAD"], capture=True) != revision:
        raise BuildError("NativeSupervisorSourceRevisionChanged")
    if run(["git", "-C", str(source), "status", "--porcelain", "--untracked-files=normal"], capture=True):
        raise BuildError("NativeSupervisorSourceHasLocalChanges")

    with tempfile.TemporaryDirectory(prefix="saw-native-supervisor-") as temporary:
        temp = Path(temporary)
        checkout = temp / "source"
        run(["git", "clone", "--local", "--no-hardlinks", "--no-checkout",
             str(source), str(checkout)])
        run(["git", "-C", str(checkout), "checkout", "--detach", revision])
        image = verify_container_recipe(checkout)
        run(["uv", "run", "--locked", "python", str(ROOT / "scripts/prepare-native-supervisor.py"),
             "--source", str(checkout), "--apply"], cwd=ROOT)
        run(["cargo", "build", "--locked", "--release", "-p", "openshell-supervisor",
             "--bin", "openshell-supervisor", "--target", "x86_64-unknown-linux-gnu",
             "--no-default-features",
             "--features", "defaults-without-telemetry", "--manifest-path", str(checkout / "Cargo.toml")],
            cwd=checkout)
        binary = checkout / "target/x86_64-unknown-linux-gnu/release/openshell-supervisor"
        if not binary.is_file():
            raise BuildError("NativeSupervisorBinaryMissing")
        staged = checkout / "deploy/docker/.build/prebuilt-binaries/amd64/openshell-supervisor"
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(binary, staged)
        image_build = [engine, "build"]
        image_build.append("--pull=missing" if engine == "podman" else "--pull")
        image_build.extend([
            "--platform", "linux/amd64",
            "--file", str(checkout / "deploy/docker/Dockerfile.supervisor"),
            "--target", "supervisor", "--tag", tag, str(checkout),
        ])
        run(image_build, cwd=checkout)

    return {
        "schemaVersion": 1,
        "sourceRevision": revision,
        "runtimeBaseImage": image,
        "imageTag": tag,
        "platform": "linux/amd64",
        "imageBuiltLocally": True,
        "published": False,
        "clusterChanged": False,
        "qualified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True,
                        help="clean local OpenShell checkout at the pinned revision")
    parser.add_argument("--tag", required=True, help="local output image tag")
    parser.add_argument("--engine", choices=("podman", "docker"), default="podman")
    args = parser.parse_args()
    try:
        result = build(args.source, args.tag, args.engine)
    except (BuildError, OSError, ValueError, KeyError, TypeError, yaml.YAMLError,
            subprocess.SubprocessError):
        print("NativeSupervisorImageBuildFailed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
