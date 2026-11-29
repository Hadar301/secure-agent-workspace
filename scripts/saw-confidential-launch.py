#!/usr/bin/env -S uv run --script
"""Capture or release one experimental confidential launch reservation."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kubernetes-runtime"))
from saw_kubernetes import launch_approval as launch


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["reserve", "capture", "stage", "release"])
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--pod", required=True)
    parser.add_argument("--boundary-sha256", required=True)
    parser.add_argument("--storage-approval")
    parser.add_argument("--manifest")
    parser.add_argument("--approval")
    parser.add_argument("--approved-sha256")
    parser.add_argument("--initdata-annotation")
    parser.add_argument("--pod-uid")
    parser.add_argument("--pod-sha256")
    args = parser.parse_args(argv)
    try:
        for name in (args.namespace, args.pod):
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", name) or ".." in name:
                raise launch.LaunchError("ConfidentialLaunchNameRejected")
        storage = (json.loads(Path(args.storage_approval).read_text(), object_pairs_hook=unique)
                   if args.storage_approval else None)
        base = ["oc", "--context=" + args.context, "--request-timeout=20s"]
        def command(arguments, value=None):
            proc = subprocess.run(base + arguments, input=value, capture_output=True,
                                  text=True, timeout=30)
            if proc.returncode:
                raise launch.LaunchError("ConfidentialLaunchApiRejected")
            return json.loads(proc.stdout, object_pairs_hook=unique)
        def read(path):
            return command(["get", "--raw", path])
        path = "/api/v1/namespaces/" + args.namespace + "/pods/" + args.pod
        def observed():
            pod = read(path)
            namespace = read("/api/v1/namespaces/" + args.namespace)
            name = pod["spec"]["runtimeClassName"]
            if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", name) or ".." in name:
                raise launch.LaunchError("ConfidentialLaunchRuntimeRejected")
            runtime = read("/apis/node.k8s.io/v1/runtimeclasses/" + name)
            return pod, namespace, runtime
        if args.operation == "reserve":
            if not args.manifest:
                raise launch.LaunchError("ConfidentialLaunchManifestRequired")
            manifest = yaml.safe_load(Path(args.manifest).read_text())
            if manifest["metadata"]["namespace"] != args.namespace or manifest["metadata"]["name"] != args.pod:
                raise launch.LaunchError("ConfidentialLaunchNameRejected")
            runtime_name = manifest["spec"]["runtimeClassName"]
            if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", runtime_name) or ".." in runtime_name:
                raise launch.LaunchError("ConfidentialLaunchRuntimeRejected")
            namespace = read("/api/v1/namespaces/" + args.namespace)
            runtime = read("/apis/node.k8s.io/v1/runtimeclasses/" + runtime_name)
            manifest = launch.reservation_manifest(manifest, namespace, runtime, args.boundary_sha256, storage=storage, read=read)
            create = ["create", "-f", "-", "-o", "json"]
            preview = command(create + ["--dry-run=server"], json.dumps(manifest))
            # Admission must retain the gate and bounded deadline.
            for field in ("schedulingGates", "activeDeadlineSeconds", "runtimeClassName"):
                if preview["spec"].get(field) != manifest["spec"].get(field):
                    raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
            created = command(create, json.dumps(manifest))
            if (created["spec"].get("nodeName") or
                    created["spec"].get("schedulingGates") != manifest["spec"]["schedulingGates"]):
                raise launch.LaunchError("ConfidentialLaunchReservationUnconfirmed")
            print(json.dumps({"reason": "ConfidentialLaunchReserved",
                              "podUID": created["metadata"]["uid"],
                              "podSHA256": launch.pod_digest(created)}, sort_keys=True))
            return 0
        pod, namespace, runtime = observed()
        arguments = ["patch", "pod", args.pod, "-n", args.namespace,
                     "--type=json", "--patch-file=/dev/stdin", "-o", "json"]
        if args.operation == "stage":
            if not args.initdata_annotation or not args.pod_uid or not args.pod_sha256:
                raise launch.LaunchError("ConfidentialLaunchReservationRequired")
            encoded = Path(args.initdata_annotation).read_text().strip()
            patch, expected = launch.stage_patch(
                pod, namespace, runtime, args.boundary_sha256, encoded,
                args.pod_uid, args.pod_sha256, storage=storage, read=read)
            preview = command(arguments + ["--dry-run=server"], json.dumps(patch))
            if launch.capture(preview, namespace, runtime, args.boundary_sha256, storage=storage, read=read) != expected:
                raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
            changed = command(arguments, json.dumps(patch))
            result = launch.capture(changed, namespace, runtime, args.boundary_sha256, storage=storage, read=read)
            if result != expected:
                raise launch.LaunchError("ConfidentialLaunchStageUnconfirmed")
        elif args.operation == "capture":
            result = launch.capture(pod, namespace, runtime, args.boundary_sha256, storage=storage, read=read)
        else:
            if not args.approval or not args.approved_sha256:
                raise launch.LaunchError("ConfidentialLaunchApprovalRequired")
            approval = json.loads(Path(args.approval).read_text(), object_pairs_hook=unique)
            def checked_patch():
                current = observed()
                return launch.release_patch(*current, args.boundary_sha256, approval,
                                            args.approved_sha256, read, storage=storage)
            patch = checked_patch()
            preview = command(arguments + ["--dry-run=server"], json.dumps(patch))
            expected = [g for g in pod["spec"]["schedulingGates"] if g["name"] != launch.GATE]
            if preview["spec"].get("schedulingGates", []) != expected:
                raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
            preview["spec"]["schedulingGates"] = pod["spec"]["schedulingGates"]
            if launch.pod_digest(preview) != approval["request"]["pod"]["sha256"]:
                raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
            # Re-read every approval and identity after dry-run. JSON Patch
            # preconditions close the final Pod replacement/update race.
            patch = checked_patch()
            changed = command(arguments, json.dumps(patch))
            if (changed["metadata"]["uid"] != approval["request"]["pod"]["uid"]
                    or any(g["name"] == launch.GATE for g in changed["spec"].get("schedulingGates", []))):
                raise launch.LaunchError("ConfidentialLaunchReleaseUnconfirmed")
            result = {"reason": "ConfidentialLaunchGateReleased",
                      "podUID": changed["metadata"]["uid"]}
        print(json.dumps(result, sort_keys=True))
        return 0
    except launch.LaunchError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired, yaml.YAMLError):
        print("ConfidentialLaunchInputOrApiRejected", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
