#!/usr/bin/env -S uv run --script
"""Review and release experimental confidential launches. Never read provider keys."""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kubernetes-runtime"))
from saw_kubernetes import attestation, launch_approval as launch, launch_authority as authority, storage_contract, bootstrap_binding, storage_policy, storage_lifecycle


OPERATIONS = ["reserve", "capture", "stage", "release", "initialize-authority",
              "plan-instance", "approve-instance", "revoke-instance", "bind-storage", "policy-input", "compile-storage-policy", "compile-storage-initdata", "bind-bootstrap-policy", "capture-initialization", "approve-initialization", "transition-approval"]


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


class OcClient:
    """Use the existing authenticated context. Never expose command errors."""
    def __init__(self, context):
        self.base = ["oc", "--context=" + context, "--request-timeout=20s"]

    def command(self, arguments, value=None):
        proc = subprocess.run(self.base + arguments, input=value, capture_output=True,
                              text=True, timeout=30)
        if proc.returncode:
            raise launch.LaunchError("ConfidentialLaunchApiRejected")
        return json.loads(proc.stdout, object_pairs_hook=unique)

    def read(self, path):
        if "/secrets/" in path:
            match = re.fullmatch(r"/api/v1/namespaces/([a-z0-9-]{1,63})/secrets/(os-sandbox-[a-f0-9-]{49})", path)
            if match is None:
                raise launch.LaunchError("ConfidentialBootstrapReferenceRejected")
            return self.command(["get", "secret", match[2], "-n", match[1], "-o", "go-template",
                                 "--template="+bootstrap_binding.SECRET_IDENTITY_TEMPLATE])
        return self.command(["get", "--raw", path])

    def username(self):
        result = self.command(["create", "--raw", "/apis/authentication.k8s.io/v1/selfsubjectreviews", "-f", "-"],
            json.dumps({"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}))
        return result["status"]["userInfo"]["username"]


def load(path):
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def execute(args, client):
    if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", args.namespace)
            or not re.fullmatch(r"[a-f0-9]{64}", args.boundary_sha256)):
        raise launch.LaunchError("ConfidentialLaunchNameRejected")
    no_pod = args.operation in {"initialize-authority", "revoke-instance", "approve-initialization", "transition-approval"}
    if not no_pod and (not args.pod or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", args.pod) or ".." in args.pod):
        raise launch.LaunchError("ConfidentialLaunchNameRejected")
    storage = load(args.storage_approval) if args.storage_approval else None
    config = authority.configuration(load(args.authority)) if args.authority else None
    if isinstance(storage, dict) and storage.get("schemaVersion") == 3:
        storage = storage_contract.validate(storage)
        if attestation.digest(storage) != args.boundary_sha256:
            raise launch.LaunchError("ConfidentialStorageBoundaryChanged")
        if config is not None and config != storage["authority"]:
            raise launch.LaunchError("ConfidentialLaunchAuthorityChanged")
        config = storage["authority"]
    if args.operation in {"initialize-authority", "plan-instance", "approve-instance", "revoke-instance", "bind-storage", "transition-approval"} and config is None:
        raise launch.LaunchError("ConfidentialLaunchAuthorityRequired")
    if config is not None and config["namespace"]["name"] != args.namespace:
        raise launch.LaunchError("ConfidentialLaunchAuthorityChanged")
    read, command = client.read, client.command
    namespace_path = "/api/v1/namespaces/" + args.namespace

    def namespace_checked():
        obj = read(namespace_path)
        if config is not None and (obj.get("kind") != "Namespace" or obj["metadata"].get("deletionTimestamp")
                or {k: obj["metadata"][k] for k in ("name", "uid")} != config["namespace"]):
            raise launch.LaunchError("ConfidentialLaunchNamespaceChanged")
        return obj

    def actor_checked():
        if config is not None and client.username() not in config["approvalUsers"]:
            raise launch.LaunchError("ConfidentialLaunchReviewerRejected")

    def observed():
        pod = read(namespace_path + "/pods/" + args.pod)
        namespace = namespace_checked()
        name = pod["spec"]["runtimeClassName"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", name) or ".." in name:
            raise launch.LaunchError("ConfidentialLaunchRuntimeRejected")
        return pod, namespace, read("/apis/node.k8s.io/v1/runtimeclasses/" + name)

    def captured(state):
        return launch.capture(*state, args.boundary_sha256, storage=storage, read=read, authority=config)

    def planned(state):
        if not args.initdata_annotation or not args.pod_uid or not args.pod_sha256:
            raise launch.LaunchError("ConfidentialLaunchReservationRequired")
        encoded = Path(args.initdata_annotation).read_text().strip()
        patch, request = launch.stage_patch(*state, args.boundary_sha256, encoded,
            args.pod_uid, args.pod_sha256, storage=storage, read=read, authority=config)
        candidate = copy.deepcopy(state[0])
        candidate["metadata"]["annotations"] = patch[-1]["value"]
        return patch, request, encoded, (candidate, state[1], state[2])

    def authority_path():
        return namespace_path + "/configmaps/" + config["configMap"]["name"]

    def verify_active(obj, request, encoded, review_sha):
        return authority.verify_entry(obj, config, args.boundary_sha256, request,
                                      encoded, request["instance"]["role"], review_sha)

    def mutate_authority(make_patch):
        # Repeat all checks after server preview. Each patch also tests UID/RV.
        for preview in (True, False):
            actor_checked()
            namespace_checked()
            current = read(authority_path())
            patch = make_patch(current)
            if not patch:
                return current
            arguments = ["patch", "configmap", config["configMap"]["name"], "-n", args.namespace,
                         "--type=json", "--patch-file=/dev/stdin", "-o", "json"]
            if preview:
                arguments.append("--dry-run=server")
            namespace_checked()
            result = command(arguments, json.dumps(patch))
            if (result["metadata"]["uid"] != config["configMap"]["uid"]
                    or result.get("data") != patch[-1]["value"]):
                raise launch.LaunchError("ConfidentialInstanceApprovalWriteUnconfirmed")
        return result

    if args.operation == "transition-approval":
        if (storage is None or config is None or not args.previous_storage_approval
                or not args.previous_boundary_sha256 or not args.approval or not args.approved_sha256):
            raise launch.LaunchError("ConfidentialApprovalTransitionReviewRequired")
        previous=storage_contract.validate(load(args.previous_storage_approval))
        if attestation.digest(previous)!=args.previous_boundary_sha256:
            raise launch.LaunchError("ConfidentialStorageBoundaryChanged")
        evidence=load(args.approval)
        obj=mutate_authority(lambda current:storage_lifecycle.transition_patch(
            current,previous,storage,evidence,args.approved_sha256,read))
        return {"reason":"ConfidentialApprovalTransitioned","dataSHA256":attestation.digest(obj["data"]),
                "boundarySHA256":args.boundary_sha256}
    if args.operation == "initialize-authority":
        obj = mutate_authority(lambda current: authority.initialize_patch(current, config, args.boundary_sha256))
        return {"reason": "ConfidentialLaunchAuthorityInitialized", "uid": obj["metadata"]["uid"],
                "dataSHA256": attestation.digest(obj["data"])}
    if args.operation == "revoke-instance":
        if not args.pod_uid or not args.entry_sha256:
            raise launch.LaunchError("ConfidentialInstanceRevocationRequired")
        def revocation(current):
            if isinstance(storage,dict) and storage.get("schemaVersion")==3:
                if not args.approval or not args.approved_sha256:
                    raise launch.LaunchError("ConfidentialInstanceRevocationReviewRequired")
                storage_lifecycle.verify_revocation(storage,args.pod_uid,args.entry_sha256,
                    load(args.approval),args.approved_sha256,read)
            return authority.revoke_patch(current,config,args.boundary_sha256,args.pod_uid,args.entry_sha256)
        obj = mutate_authority(revocation)
        return {"reason": "ConfidentialPublicApprovalRevoked", "podUID": args.pod_uid,
                "dataSHA256": attestation.digest(obj.get("data", {}))}
    if args.operation == "approve-initialization":
        if storage is None or config is None or not args.approval or not args.approved_sha256:
            raise launch.LaunchError("ConfidentialInitializationApprovalRequired")
        evidence = load(args.approval)
        obj = mutate_authority(lambda current: storage_lifecycle.approve_patch(
            current,storage,evidence,args.approved_sha256,read))
        return {"reason":"ConfidentialInitializationApproved","dataSHA256":attestation.digest(obj["data"])}
    if args.operation == "reserve":
        if not args.manifest:
            raise launch.LaunchError("ConfidentialLaunchManifestRequired")
        actor_checked()
        manifest = yaml.safe_load(Path(args.manifest).read_text())
        if manifest["metadata"]["namespace"] != args.namespace or manifest["metadata"]["name"] != args.pod:
            raise launch.LaunchError("ConfidentialLaunchNameRejected")
        runtime_name = manifest["spec"]["runtimeClassName"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", runtime_name) or ".." in runtime_name:
            raise launch.LaunchError("ConfidentialLaunchRuntimeRejected")
        namespace = namespace_checked()
        runtime = read("/apis/node.k8s.io/v1/runtimeclasses/" + runtime_name)
        manifest = launch.reservation_manifest(manifest, namespace, runtime, args.boundary_sha256,
                                               storage=storage, read=read, authority=config)
        create = ["create", "-f", "-", "-o", "json"]
        preview = command(create + ["--dry-run=server"], json.dumps(manifest))
        for field in ("schedulingGates", "activeDeadlineSeconds", "runtimeClassName"):
            if preview["spec"].get(field) != manifest["spec"].get(field):
                raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
        namespace_checked()
        actor_checked()
        created = command(create, json.dumps(manifest))
        if (created["spec"].get("nodeName") or
                created["spec"].get("schedulingGates") != manifest["spec"]["schedulingGates"]):
            raise launch.LaunchError("ConfidentialLaunchReservationUnconfirmed")
        return {"reason": "ConfidentialLaunchReserved", "podUID": created["metadata"]["uid"],
                "podSHA256": launch.pod_digest(created)}
    state = observed()
    pod, namespace, runtime = state
    if args.operation == "capture-initialization":
        if storage is None or not args.output:
            raise launch.LaunchError("ConfidentialInitializationApprovalRequired")
        result = storage_lifecycle.capture(pod,storage,read)
        fd = os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as stream:stream.write(attestation.canonical(result)+"\n")
        return {"reason":"ConfidentialInitializerCompletionCaptured","completionSHA256":attestation.digest(result)}
    if args.operation == "bind-bootstrap-policy":
        if (not isinstance(storage, dict) or "bootstrapBinding" not in storage
                or not args.initdata_annotation or not args.output
                or args.pod_uid != pod["metadata"]["uid"] or args.pod_sha256 != launch.pod_digest(pod)):
            raise launch.LaunchError("ConfidentialLaunchReservationRequired")
        request = launch.reservation_request(*state, args.boundary_sha256,
            storage=storage, read=read, authority=config)
        if "bootstrapReference" not in request:
            raise launch.LaunchError("ConfidentialBootstrapReferenceRejected")
        encoded = Path(args.initdata_annotation).read_text().strip()
        result = bootstrap_binding.bind_initdata(encoded, request["bootstrapReference"])
        namespace_checked()
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(result["annotation"]+"\n")
        return {"reason":"ConfidentialBootstrapPolicyBound", "initdataSHA256":result["sha256"],
                "bootstrapSHA256":result["bootstrapSHA256"], "request":request}
    if args.operation in {"compile-storage-policy", "compile-storage-initdata"}:
        if (not isinstance(storage, dict) or storage.get("schemaVersion") != 3
                or not args.output or not args.runtime_profile
                or args.pod_uid != pod["metadata"]["uid"] or args.pod_sha256 != launch.pod_digest(pod)):
            raise launch.LaunchError("ConfidentialLaunchReservationRequired")
        compile_policy = (storage_policy.prepare_initdata if args.operation == "compile-storage-initdata"
                          else storage_policy.prepare)
        prepared = compile_policy(pod, storage, read, load(args.runtime_profile))
        namespace_checked()
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(attestation.canonical(prepared)+"\n")
        return {"reason":("ConfidentialStorageInitdataPreparedUnqualified" if args.operation == "compile-storage-initdata"
                          else "ConfidentialStoragePolicyPreparedUnqualified"),
                "policySHA256":prepared["policySHA256"],"request":prepared["request"],
                **({"initdataSHA256":prepared["initdata"]["sha256"]} if "initdata" in prepared else {})}
    if args.operation == "policy-input":
        if (not isinstance(storage, dict) or storage.get("schemaVersion") != 3
                or not args.output or args.pod_uid != pod["metadata"]["uid"]
                or args.pod_sha256 != launch.pod_digest(pod)):
            raise launch.LaunchError("ConfidentialLaunchReservationRequired")
        generated, request = storage_contract.generator_input(pod, storage, read)
        namespace_checked()
        # No manifest on stdout, overwrite, symlink following or cluster writes.
        encoded = yaml.safe_dump(generated, sort_keys=False)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(encoded)
        return {"reason":"ConfidentialStorageGeneratorInputPrepared", "request":request}
    if args.operation == "plan-instance":
        return planned(state)[1]
    if args.operation == "approve-instance":
        if not args.approval or not args.approved_sha256:
            raise launch.LaunchError("ConfidentialLaunchApprovalRequired")
        review = load(args.approval)
        def publication(current):
            _, request, encoded, candidate = planned(observed())
            launch.verify_review(*candidate, args.boundary_sha256, review, args.approved_sha256,
                read, storage=storage, authority=config, measurement_only=True)
            return authority.publish_patch(current, config, args.boundary_sha256, request,
                encoded, request["instance"]["role"], args.approved_sha256)
        obj = mutate_authority(publication)
        _, request, encoded, _ = planned(observed())
        verify_active(obj, request, encoded, args.approved_sha256)
        return {"reason": "ConfidentialInstanceApproved", "podUID": request["pod"]["uid"],
                "dataSHA256": attestation.digest(obj["data"])}
    if args.operation == "capture":
        request = captured(state)
        if config is None:
            return request
        obj = read(authority_path())
        review_sha = obj["data"]["pod." + pod["metadata"]["uid"] + ".reviewSHA256"]
        verify_active(obj, request, pod["metadata"]["annotations"][attestation.ANNOTATION], review_sha)
        return {"request": request, "instanceApproval": {"path": authority_path(),
                "uid": config["configMap"]["uid"], "sha256": attestation.digest(obj["data"]), "reviewSHA256": review_sha}}
    arguments = ["patch", "pod", args.pod, "-n", args.namespace,
                 "--type=json", "--patch-file=/dev/stdin", "-o", "json"]
    if args.operation == "bind-storage":
        expected = None
        for preview in (True, False):
            actor_checked()
            current = observed()
            patch, request = launch.storage_binding_patch(*current, args.boundary_sha256,
                args.pod_uid, args.pod_sha256, storage=storage, read=read, authority=config)
            if expected is not None and request != expected:
                raise launch.LaunchError("ConfidentialLaunchInputsChanged")
            expected = request
            namespace_checked()
            result = command(arguments + (["--dry-run=server"] if preview else []), json.dumps(patch))
            if launch.reservation_request(result, current[1], current[2], args.boundary_sha256,
                    storage=storage, read=read, authority=config) != request:
                raise launch.LaunchError("ConfidentialStorageBindingUnconfirmed")
        return {"reason": "ConfidentialStorageTargetsBound", "request": expected}
    if args.operation == "stage":
        if config is not None and not args.measurement_review_sha256:
            raise launch.LaunchError("ConfidentialInstanceReviewRequired")
        expected = None
        for preview in (True, False):
            actor_checked()
            current = observed()
            patch, request, encoded, _ = planned(current)
            if expected is not None and request != expected:
                raise launch.LaunchError("ConfidentialLaunchInputsChanged")
            expected = request
            if config is not None:
                verify_active(read(authority_path()), request, encoded, args.measurement_review_sha256)
            namespace_checked()
            opts = arguments + (["--dry-run=server"] if preview else [])
            result = command(opts, json.dumps(patch))
            if captured((result, current[1], current[2])) != request:
                raise launch.LaunchError("ConfidentialLaunchStageUnconfirmed")
        return expected
    if not args.approval or not args.approved_sha256:
        raise launch.LaunchError("ConfidentialLaunchApprovalRequired")
    approval = load(args.approval)
    def checked_patch():
        actor_checked()
        return launch.release_patch(*observed(), args.boundary_sha256, approval,
                                    args.approved_sha256, read, storage=storage, authority=config)
    patch = checked_patch()
    preview = command(arguments + ["--dry-run=server"], json.dumps(patch))
    expected = [g for g in pod["spec"]["schedulingGates"] if g["name"] != launch.GATE]
    if preview["spec"].get("schedulingGates", []) != expected:
        raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
    preview["spec"]["schedulingGates"] = pod["spec"]["schedulingGates"]
    if launch.pod_digest(preview) != approval["request"]["pod"]["sha256"]:
        raise launch.LaunchError("ConfidentialLaunchDryRunRejected")
    changed = command(arguments, json.dumps(checked_patch()))
    if (changed["metadata"]["uid"] != approval["request"]["pod"]["uid"] or
            any(g["name"] == launch.GATE for g in changed["spec"].get("schedulingGates", []))):
        raise launch.LaunchError("ConfidentialLaunchReleaseUnconfirmed")
    return {"reason": "ConfidentialLaunchGateReleased", "podUID": changed["metadata"]["uid"]}


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("operation", choices=OPERATIONS)
    for field in ("context", "namespace", "boundary-sha256"):
        result.add_argument("--" + field, required=True)
    for field in ("pod", "storage-approval", "manifest", "approval", "approved-sha256", "authority",
                  "initdata-annotation", "pod-uid", "pod-sha256", "measurement-review-sha256", "entry-sha256", "output", "runtime-profile", "previous-storage-approval", "previous-boundary-sha256"):
        result.add_argument("--" + field)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = execute(args, OcClient(args.context))
        print(json.dumps(result, sort_keys=True))
        return 0
    except (launch.LaunchError, authority.AuthorityError, storage_contract.StorageContractError, bootstrap_binding.BootstrapError, storage_policy.PolicyError, storage_lifecycle.LifecycleError) as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired, yaml.YAMLError):
        print("ConfidentialLaunchInputOrApiRejected", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
