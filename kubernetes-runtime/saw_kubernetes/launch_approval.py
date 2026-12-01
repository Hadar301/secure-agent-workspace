"""Experimental, administrator-approved release of one reserved confidential Pod.

The administrator verifies guest reference values and loaded Trustee policy
before approving the captured request. This module never grants KBS access.
"""
import base64
import copy
import gzip
import hashlib
import io
import re
import uuid
from datetime import datetime, timezone

from . import attestation, storage_approval

GATE = attestation.MANUAL_LAUNCH_GATE
AZURE_BUDGET_CHECK = "azureUserDataBudgetReviewed"
CHECKS = {"referenceValuesVerified", "trusteeLoadedHashesMatch", "previousInstanceRevoked",
          "storageBindingsVerified", "admittedPodValidated", AZURE_BUDGET_CHECK}


class LaunchError(ValueError):
    """A fixed status reason, safe for portal display."""


def _uid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError()
    return value


def _sha(value):
    if not isinstance(value, str) or not attestation.SHA.fullmatch(value):
        raise ValueError()
    return value


def pod_digest(pod):
    """Bind admitted authority, including init-data, gates and all annotations.

    Ignore only API bookkeeping that can change while a Pod stays gated.
    """
    stable = copy.deepcopy(pod)
    stable.pop("status", None)
    for key in ("resourceVersion", "managedFields", "creationTimestamp", "generation"):
        stable["metadata"].pop(key, None)
    return attestation.digest(stable)


def initdata_sha256(encoded):
    """Hash bounded decompressed init-data without exposing its content."""
    if not isinstance(encoded, str) or len(encoded) > 200000:
        raise ValueError()
    compressed = base64.b64decode(encoded, validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        raw = stream.read(1024 * 1024 + 1)
    if not raw or len(raw) > 1024 * 1024:
        raise ValueError()
    return hashlib.sha256(raw).hexdigest()


def azure_userdata_budget(encoded):
    """Calculate the current Azure budget for every confidential Kata Pod."""
    from . import storage_policy
    try:
        return storage_policy.azure_userdata_budget(
            encoded,
            forwarder_bytes=storage_policy.AZURE_USERDATA_FORWARDER_MAX_BYTES,
            forwarder_lines=storage_policy.AZURE_USERDATA_FORWARDER_MAX_LINES)
    except storage_policy.PolicyError as error:
        raise LaunchError(str(error)) from None


def capture(pod, namespace, runtime_class, boundary_sha256, *, storage=None, read=None, authority=None, _pending_initdata=False):
    """Capture an admitted, unscheduled Pod after its exact policy is attached."""
    try:
        meta, spec = pod["metadata"], pod["spec"]
        gates = spec["schedulingGates"]
        names = [g["name"] for g in gates]
        if (pod.get("apiVersion") != "v1" or pod.get("kind") != "Pod"
                or meta.get("deletionTimestamp") or spec.get("nodeName")
                or pod.get("status", {}).get("phase") not in (None, "Pending")
                or GATE not in names or len(names) != len(set(names))
                or any(set(g) != {"name"} for g in gates)
                or set(names) - {GATE, "openshell.ai/bootstrap"}
                or ("activeDeadlineSeconds" in spec and (
                    type(spec["activeDeadlineSeconds"]) is not int
                    or not 1 <= spec["activeDeadlineSeconds"] <= 300))
                or not isinstance(meta["resourceVersion"], str) or not meta["resourceVersion"]):
            raise ValueError()
        ns, rc = namespace["metadata"], runtime_class["metadata"]
        if (namespace.get("kind") != "Namespace" or ns.get("deletionTimestamp")
                or ns["name"] != meta["namespace"]
                or runtime_class.get("kind") != "RuntimeClass" or rc.get("deletionTimestamp")
                or rc["name"] != spec["runtimeClassName"] or runtime_class["handler"] != "kata-remote"):
            raise ValueError()
        encoded = meta["annotations"][attestation.ANNOTATION]
        initdata_sha = initdata_sha256(encoded)
        placement = {k: runtime_class.get(k) for k in ("handler", "scheduling", "overhead")}
        if isinstance(storage, dict) and storage.get("schemaVersion") == 3:
            if attestation.digest(storage) != boundary_sha256:
                raise LaunchError("ConfidentialStorageBoundaryChanged")
            if authority is None or authority != storage.get("authority"):
                raise LaunchError("ConfidentialLaunchAuthorityChanged")
        storage_fields = _storage_check(pod, storage, read)
        if "bootstrapReference" in storage_fields and not _pending_initdata:
            from . import bootstrap_binding
            try:
                bootstrap_binding.verify_initdata(encoded, storage_fields["bootstrapReference"])
            except bootstrap_binding.BootstrapError as error:
                raise LaunchError(str(error)) from None
        result = {**storage_fields, "schemaVersion": 1, "boundarySHA256": _sha(boundary_sha256),
                "namespace": {"name": ns["name"], "uid": _uid(ns["uid"])},
                "pod": {"name": meta["name"], "uid": _uid(meta["uid"]), "sha256": pod_digest(pod)},
                "runtimeClass": {"name": rc["name"], "uid": _uid(rc["uid"]),
                                 "sha256": attestation.digest(placement)},
                "initdataSHA256": initdata_sha}
        if authority is not None:
            from . import launch_authority
            try:
                config = launch_authority.configuration(authority)
                if (storage is not None and "workspaceBinding" in storage
                        and storage["workspaceBinding"]["registration"] != config["registration"]):
                    raise LaunchError("ConfidentialStorageBindingRejected")
                result["instance"] = launch_authority.review_identity(pod, result["namespace"], config)
            except launch_authority.AuthorityError as error:
                raise LaunchError(str(error)) from None
        return result
    except LaunchError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, OSError, EOFError):
        raise LaunchError("ConfidentialLaunchReservationRejected") from None


def _references(read, references, *, instance=False):
    """Read only the public policy and RVPS objects reviewed by the administrator."""
    expected = {"trustee", "resourcePolicy", "referenceValues"} | ({"instanceApproval"} if instance else set())
    observed = {}
    if not isinstance(references, dict) or set(references) != expected:
        raise ValueError()
    for name, ref in references.items():
        fields = {"path", "uid", "sha256"} | ({"reviewSHA256"} if name == "instanceApproval" else set())
        if not isinstance(ref, dict) or set(ref) != fields:
            raise ValueError()
        if name == "instanceApproval":
            _sha(ref["reviewSHA256"])
        pattern = (r"/apis/apps/v1/namespaces/[a-z0-9-]+/deployments/[a-z0-9-]+" if name == "trustee"
                   else r"/api/v1/namespaces/[a-z0-9-]+/configmaps/[a-z0-9-]+")
        if not isinstance(ref["path"], str) or not re.fullmatch(pattern, ref["path"]):
            raise ValueError()
        try:
            obj = read(ref["path"])
        except Exception:
            raise LaunchError("ConfidentialLaunchDependencyUnavailable") from None
        meta = obj["metadata"]
        if meta.get("deletionTimestamp") or meta["uid"] != _uid(ref["uid"]):
            raise ValueError()
        field = "spec" if name == "trustee" else "data"
        if attestation.digest(obj[field]) != _sha(ref["sha256"]):
            raise ValueError()
        observed[name] = obj
        if name == "trustee":
            status = obj.get("status", {})
            replicas = obj["spec"].get("replicas", 1)
            if (type(replicas) is not int or replicas < 1
                    or status.get("observedGeneration") != meta.get("generation")
                    or any(status.get(k) != replicas for k in ("readyReplicas", "updatedReplicas", "availableReplicas"))):
                raise ValueError()
    return observed


def verify_review(pod, namespace, runtime_class, boundary_sha256, approval,
                  approved_sha256, read, *, now=None, storage=None, authority=None, measurement_only=False):
    """Verify the exact admin receipt and live inputs without changing a gate.

    A receipt asserts completed reference verification and Trustee reload.
    Only the administrator supplies its digest through the release command.
    """
    supplied_now = now
    now = now or datetime.now(timezone.utc)
    try:
        expected_fields = {"schemaVersion", "request", "checkedAt", "expiresAt", "checks", "references",
                           "azureUserDataBudget"}
        if (not isinstance(approval, dict)
                or set(approval) != expected_fields
                or type(approval["schemaVersion"]) is not int or approval["schemaVersion"] != 1
                or attestation.digest(approval) != _sha(approved_sha256)
                or not isinstance(approval["checks"], dict)
                or set(approval["checks"]) != CHECKS
                or any(v is not True for v in approval["checks"].values())):
            raise ValueError()
        checked, expires = [datetime.strptime(approval[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                            for k in ("checkedAt", "expiresAt")]
        if not checked <= now < expires or (expires - checked).total_seconds() > 600:
            raise LaunchError("ConfidentialLaunchApprovalExpired")
        annotations = pod.get("metadata", {}).get("annotations", {})
        encoded = annotations.get(attestation.ANNOTATION) if isinstance(annotations, dict) else None
        budget = azure_userdata_budget(encoded) if encoded is not None else None
        request = capture(pod, namespace, runtime_class, boundary_sha256, storage=storage, read=read, authority=authority)
        if request != approval["request"]:
            raise LaunchError("ConfidentialLaunchInputsChanged")
        if approval["azureUserDataBudget"] != budget:
            raise LaunchError("ConfidentialAzureUserDataBudgetChanged")
        if type(measurement_only) is not bool or (measurement_only and authority is None):
            raise ValueError()
        observed = _references(read, approval["references"], instance=authority is not None and not measurement_only)
        if isinstance(storage, dict) and storage.get("schemaVersion") == 3:
            from . import storage_contract
            try:
                storage_contract.verify_release_references(storage, approval["references"], observed)
            except storage_contract.StorageContractError as error:
                raise LaunchError(str(error)) from None
        if authority is not None and not measurement_only:
            from . import launch_authority
            config = launch_authority.configuration(authority)
            ref = approval["references"]["instanceApproval"]
            path = "/api/v1/namespaces/" + config["namespace"]["name"] + "/configmaps/" + config["configMap"]["name"]
            if ref["path"] != path or ref["uid"] != config["configMap"]["uid"]:
                raise ValueError()
            launch_authority.verify_entry(observed["instanceApproval"], config, boundary_sha256, request,
                pod["metadata"]["annotations"][attestation.ANNOTATION], request["instance"]["role"], ref["reviewSHA256"])
        if authority is not None:
            from . import launch_authority
            config = launch_authority.configuration(authority)
            try:
                current_namespace = read("/api/v1/namespaces/" + config["namespace"]["name"])
            except Exception:
                raise LaunchError("ConfidentialLaunchDependencyUnavailable") from None
            if (current_namespace.get("kind") != "Namespace" or current_namespace["metadata"].get("deletionTimestamp")
                    or {k: current_namespace["metadata"][k] for k in ("name", "uid")} != config["namespace"]):
                raise LaunchError("ConfidentialLaunchNamespaceChanged")
        # Public API reads can take time. Recheck expiry after them.
        current_time = supplied_now if supplied_now is not None else datetime.now(timezone.utc)
        if current_time >= expires:
            raise LaunchError("ConfidentialLaunchApprovalExpired")
        return request
    except LaunchError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
        raise LaunchError("ConfidentialLaunchApprovalRejected") from None


def release_patch(pod, namespace, runtime_class, boundary_sha256, approval,
                  approved_sha256, read, *, now=None, storage=None, authority=None):
    """Validate the review, then remove only this Pod's manual launch gate."""
    request = verify_review(pod, namespace, runtime_class, boundary_sha256, approval,
                            approved_sha256, read, now=now, storage=storage, authority=authority)
    gates = pod["spec"]["schedulingGates"]
    index = next(i for i, gate in enumerate(gates) if gate["name"] == GATE)
    return [{"op": "test", "path": "/metadata/uid", "value": request["pod"]["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": pod["metadata"]["resourceVersion"]},
            {"op": "test", "path": "/spec/schedulingGates", "value": gates},
            {"op": "remove", "path": "/spec/schedulingGates/" + str(index)}]


def stage_patch(pod, namespace, runtime_class, boundary_sha256, encoded,
                expected_pod_uid, expected_pod_sha256, *, storage=None, read=None, authority=None):
    """Attach generated init-data to the exact reservation while retaining gates."""
    try:
        if (pod["metadata"]["uid"] != _uid(expected_pod_uid)
                or pod_digest(pod) != _sha(expected_pod_sha256)):
            raise LaunchError("ConfidentialLaunchInputsChanged")
        candidate = copy.deepcopy(pod)
        candidate["metadata"].setdefault("annotations", {})[attestation.ANNOTATION] = encoded
        request = capture(candidate, namespace, runtime_class, boundary_sha256, storage=storage, read=read, authority=authority)
        annotations = pod["metadata"].get("annotations", {})
        updated = dict(annotations, **{attestation.ANNOTATION: encoded})
        patch = [{"op": "test", "path": "/metadata/uid", "value": expected_pod_uid},
                 {"op": "test", "path": "/metadata/resourceVersion", "value": pod["metadata"]["resourceVersion"]},
                 {"op": "test", "path": "/spec/schedulingGates", "value": pod["spec"]["schedulingGates"]},
                 {"op": "add", "path": "/metadata/annotations", "value": updated}]
        return patch, request
    except LaunchError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise LaunchError("ConfidentialLaunchStageRejected") from None




def reservation_request(pod, namespace, runtime_class, boundary_sha256, *, storage=None, read=None, authority=None):
    """Validate a gated reservation, never a release or measurement request."""
    try:
        if attestation.ANNOTATION in pod["metadata"].get("annotations", {}):
            raise LaunchError("ConfidentialReservationHasInitdata")
        probe = copy.deepcopy(pod)
        probe["metadata"].setdefault("annotations", {})[attestation.ANNOTATION] = base64.b64encode(
            gzip.compress(b"unscheduled-reservation", mtime=0)).decode()
        result = capture(probe, namespace, runtime_class, boundary_sha256,
                         storage=storage, read=read, authority=authority, _pending_initdata=True)
        del result["initdataSHA256"]
        result["pod"]["sha256"] = pod_digest(pod)
        result["initdataPending"] = True
        return result
    except LaunchError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise LaunchError("ConfidentialLaunchReservationRejected") from None


def storage_binding_patch(pod, namespace, runtime_class, boundary_sha256,
                          expected_pod_uid, expected_pod_sha256, *, storage, read, authority):
    """Bind actual Pod UID targets while keeping every scheduling gate."""
    try:
        binding = storage_snapshot(pod, storage)
        if (authority is None or not isinstance(binding, dict) or "workspaceBinding" not in binding
                or pod["metadata"]["uid"] != _uid(expected_pod_uid)
                or pod_digest(pod) != _sha(expected_pod_sha256)):
            raise LaunchError("ConfidentialStorageBindingRejected")
        target = storage_approval.target_paths(pod, binding)
        annotations = pod["metadata"].get("annotations", {})
        key = storage_approval.TARGET_PATH_ANNOTATION
        if key in annotations and annotations[key] != target:
            raise LaunchError("ConfidentialStorageTargetRejected")
        candidate = copy.deepcopy(pod)
        updated = candidate["metadata"].setdefault("annotations", {})
        updated[key] = target
        request = reservation_request(candidate, namespace, runtime_class, boundary_sha256,
                          storage=storage, read=read, authority=authority)
        patch = [{"op": "test", "path": "/metadata/uid", "value": expected_pod_uid},
                 {"op": "test", "path": "/metadata/resourceVersion", "value": pod["metadata"]["resourceVersion"]},
                 {"op": "test", "path": "/spec/schedulingGates", "value": pod["spec"]["schedulingGates"]},
                 {"op": "add", "path": "/metadata/annotations", "value": updated}]
        return patch, request
    except LaunchError:
        raise
    except storage_approval.StorageError as error:
        raise LaunchError(str(error)) from None
    except (ValueError, KeyError, TypeError, AttributeError):
        raise LaunchError("ConfidentialStorageBindingRejected") from None


def reservation_manifest(pod, namespace, runtime_class, boundary_sha256, *, storage=None, read=None, authority=None):
    """Validate an administrator-rendered create manifest before reservation."""
    try:
        result = copy.deepcopy(pod)
        meta = result["metadata"]
        if (set(meta) - {"name", "namespace", "annotations", "labels", "ownerReferences"}
                or "status" in result):
            raise ValueError()
        if authority is not None and attestation.ANNOTATION in meta.get("annotations", {}):
            raise LaunchError("ConfidentialReservationHasInitdata")
        # Validate through the same gate checks. These temporary values exist
        # only in this validation copy. The API assigns the real UID later.
        probe = copy.deepcopy(result)
        probe["metadata"].update(uid="00000000-0000-4000-8000-000000000000", resourceVersion="preview")
        probe["metadata"].setdefault("annotations", {})[attestation.ANNOTATION] = base64.b64encode(
            gzip.compress(b"unscheduled-reservation", mtime=0)).decode()
        binding = storage_snapshot(probe, storage)
        if binding is not None and "workspaceBinding" in binding:
            key = storage_approval.TARGET_PATH_ANNOTATION
            if key in meta.get("annotations", {}):
                raise LaunchError("ConfidentialStorageReservationTargetRejected")
            # The API has not assigned a UID. Only this validation copy uses a
            # synthetic target. The real reservation has none and stays gated.
            probe["metadata"]["annotations"][key] = storage_approval.target_paths(probe, binding)
        capture(probe, namespace, runtime_class, boundary_sha256, storage=storage, read=read, authority=authority, _pending_initdata=True)
        return result
    except LaunchError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise LaunchError("ConfidentialLaunchReservationRejected") from None


def storage_snapshot(pod, storage):
    if isinstance(storage, dict) and storage.get("schemaVersion") == 3:
        from . import storage_contract
        try:
            if pod["metadata"]["labels"]["openshell.ai/boundary-role"] == "supervisor":
                storage_contract.validate(storage)
                return None
            return storage_contract.snapshot(storage, pod["metadata"]["labels"]["openshell.ai/boundary-role"])
        except (ValueError, KeyError, TypeError):
            raise LaunchError("ConfidentialStorageBoundaryRejected") from None
    return storage


def _storage_check(pod, storage, read):
    containers = pod["spec"].get("containers", []) + pod["spec"].get("initContainers", [])
    required = any(c.get("name") in {"azure-disk-helper", "volume-wrapper"}
                   or c.get("securityContext", {}).get("privileged") is True
                   for c in containers)
    if storage is None:
        if required:
            raise LaunchError("ConfidentialStorageApprovalRequired")
        return {}
    if not callable(read):
        raise LaunchError("ConfidentialStorageDependencyUnavailable")
    if isinstance(storage, dict) and storage.get("schemaVersion") == 3:
        from . import storage_contract
        try:
            return storage_contract.verify(pod, storage, read)
        except (storage_contract.StorageContractError, storage_approval.StorageError) as error:
            raise LaunchError(str(error)) from None
    if required:
        raise LaunchError("ConfidentialStorageBoundaryRequired")
    try:
        return {"storageSHA256": storage_approval.verify(pod, storage, read)}
    except storage_approval.StorageError as error:
        raise LaunchError(str(error)) from None
