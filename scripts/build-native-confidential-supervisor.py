#!/usr/bin/env -S uv run --script
"""Build a local image from the pinned CDH-enabled OpenShell supervisor source."""
import argparse
import json
import os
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


def run(command, *, cwd=None, capture=False, env=None):
    result = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        check=False,
        capture_output=capture,
        text=True,
    )
    if result.returncode:
        raise BuildError("NativeSupervisorBuildCommandFailed")
    return result.stdout.strip() if capture else ""


def build_mode(system: str, machine: str, engine: str) -> str:
    architecture = machine.lower()
    if system == "Linux" and architecture in {"x86_64", "amd64"}:
        return "container-linux-amd64"
    if system == "Darwin" and architecture in {"arm64", "aarch64"} and engine == "podman":
        return "podman-linux-amd64"
    raise BuildError("NativeSupervisorBuildPlatformUnsupported")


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


def stage_built_binary(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def add_runtime_library_copy(dockerfile: Path) -> None:
    text = dockerfile.read_text()
    entrypoint = 'ENTRYPOINT ["/openshell-supervisor"]'
    library_copy = (
        "COPY --chmod=0444 deploy/docker/.build/prebuilt-binaries/"
        "${TARGETARCH}/libgcc_s.so.1 /lib/x86_64-linux-gnu/libgcc_s.so.1"
    )
    if text.count(entrypoint) != 1 or library_copy in text:
        raise BuildError("NativeSupervisorRuntimeLibraryStageRejected")
    dockerfile.write_text(text.replace(entrypoint, f"{library_copy}\n\n{entrypoint}"))


def build(source: Path, tag: str, engine: str) -> dict[str, object]:
    mode = build_mode(platform.system(), platform.machine(), engine)
    if not tag or any(character.isspace() for character in tag):
        raise BuildError("NativeSupervisorImageTagRejected")
    if engine not in {"podman", "docker"} or shutil.which(engine) is None:
        raise BuildError("NativeSupervisorContainerEngineUnavailable")
    required_tools = ["git", "uv"]
    for tool in required_tools:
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

    lock = yaml.safe_load((ROOT / "deploy/confidential/source-lock.yaml").read_text())
    image_build = lock["nativeCredentials"]["imageBuild"]
    builder_image = image_build["amd64BuilderImage"]
    builder_platform = image_build["builderPlatform"]
    cmake_package = image_build["cmakePackage"]
    runtime_library_path = image_build["amd64RuntimeLibraryPath"]
    if (builder_platform != "linux/amd64"
            or not re.fullmatch(r"docker.io/library/rust:[^\s@]+@sha256:[a-f0-9]{64}", builder_image)
            or not re.fullmatch(r"cmake=[0-9][A-Za-z0-9.+:~-]*", cmake_package)
            or runtime_library_path != "/lib/x86_64-linux-gnu/libgcc_s.so.1"):
        raise BuildError("NativeSupervisorBuilderInputRejected")

    with tempfile.TemporaryDirectory(prefix="saw-native-supervisor-") as temporary:
        temp = Path(temporary)
        registry_auth = temp / "empty-registry-auth.json"
        registry_auth.write_text('{"auths":{}}')
        docker_config = temp / "empty-docker-config"
        docker_config.mkdir()
        (docker_config / "config.json").write_text('{"auths":{}}')
        env = os.environ.copy()
        env["REGISTRY_AUTH_FILE"] = str(registry_auth)
        env["DOCKER_CONFIG"] = str(docker_config)
        checkout = temp / "source"
        run(["git", "clone", "--local", "--no-hardlinks", "--no-checkout",
             str(source), str(checkout)])
        run(["git", "-C", str(checkout), "checkout", "--detach", revision])
        image = verify_container_recipe(checkout)
        dockerfile = checkout / "deploy/docker/Dockerfile.supervisor"
        run(["uv", "run", "--locked", "python", str(ROOT / "scripts/prepare-native-supervisor.py"),
             "--source", str(checkout), "--apply"], cwd=ROOT)
        add_runtime_library_copy(dockerfile)
        binary = checkout / "target/x86_64-unknown-linux-gnu/release/openshell-supervisor"
        output = temp / "binary"
        output.mkdir()
        network = "slirp4netns" if engine == "podman" else "bridge"
        command = [engine, "run", "--pull=missing", "--platform", builder_platform,
                   f"--network={network}", "--rm", "--user=0",
                   "--volume", f"{checkout}:/src:ro",
                   "--volume", f"{output}:/out"]
        for cache in ("registry", "git"):
            cache_path = Path.home() / ".cargo" / cache
            if cache_path.is_dir():
                command.extend(["--volume", f"{cache_path}:/cargo-cache/{cache}:ro"])
        command.extend(["--env", "CARGO_TARGET_DIR=/tmp/cargo-target", builder_image,
                        "sh", "-ec", (
                            "apt-get update && "
                            f"apt-get install -y --no-install-recommends {cmake_package} && "
                            "rm -rf /var/lib/apt/lists/* && "
                            "for cache in registry git; do "
                            "if [ -d /cargo-cache/$cache ]; then "
                            "cp -a /cargo-cache/$cache /usr/local/cargo/; fi; done && "
                            "cargo build --locked --release -p openshell-supervisor "
                            "--bin openshell-supervisor --target x86_64-unknown-linux-gnu "
                            "--no-default-features --features defaults-without-telemetry "
                            "--manifest-path /src/Cargo.toml && "
                            "install -m 0555 "
                            "/tmp/cargo-target/x86_64-unknown-linux-gnu/release/openshell-supervisor "
                            "/out/openshell-supervisor && "
                            f"install -m 0444 {runtime_library_path} /out/libgcc_s.so.1"
                        )])
        run(command, env=env)
        if not (output / "openshell-supervisor").is_file():
            raise BuildError("NativeSupervisorBinaryMissing")
        if not (output / "libgcc_s.so.1").is_file():
            raise BuildError("NativeSupervisorRuntimeLibraryMissing")
        stage_built_binary(output / "openshell-supervisor", binary)
        staged = checkout / "deploy/docker/.build/prebuilt-binaries/amd64/openshell-supervisor"
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(binary, staged)
        runtime_library = checkout / "deploy/docker/.build/prebuilt-binaries/amd64/libgcc_s.so.1"
        stage_built_binary(output / "libgcc_s.so.1", runtime_library)
        image_build = [engine, "build"]
        image_build.append("--pull=missing" if engine == "podman" else "--pull")
        if engine == "podman":
            image_build.extend(["--authfile", str(registry_auth)])
        image_build.extend([
            "--platform", builder_platform,
            "--file", str(checkout / "deploy/docker/Dockerfile.supervisor"),
            "--target", "supervisor", "--tag", tag, str(checkout),
        ])
        run(image_build, cwd=checkout, env=env)

    return {
        "schemaVersion": 1,
        "sourceRevision": revision,
        "runtimeBaseImage": image,
        "imageTag": tag,
        "platform": builder_platform,
        "buildMode": mode,
        "builderImage": builder_image,
        "runtimeLibraryPath": runtime_library_path,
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
    except BuildError as error:
        print(str(error), file=sys.stderr)
        return 1
    except OSError as error:
        print(f"NativeSupervisorBuildOSError:{error.strerror or 'Unknown'}", file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError, yaml.YAMLError,
            subprocess.SubprocessError) as error:
        print(f"NativeSupervisorBuildError:{type(error).__name__}", file=sys.stderr)
        print("NativeSupervisorImageBuildFailed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
