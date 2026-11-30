"""Public per-Pod admission approvals. This module performs no API writes.

Callers must verify the administrator's measurement review before publication.
The final release receipt binds the resulting ConfigMap separately. Do not put
that final receipt's digest inside the same object: that would be a hash cycle.
"""
import copy
import re
import uuid

from . import attestation, launch_approval

ROLES = {"initializer", "supervisor", "workload"}
FIELDS = {"role", "podName", "slot", "registration", "boundarySHA256", "podSHA256",
          "initdata", "initdataSHA256", "requestSHA256", "reviewSHA256"}
BOOTSTRAP_FIELDS = {"bootstrapSecretName", "bootstrapSecretUID", "bootstrapSHA256"}
MAX_BYTES = 768 * 1024


class AuthorityError(ValueError):
    """Only fixed public status reasons leave this component."""


def _uid(value):
    if (not isinstance(value, str) or str(uuid.UUID(value)) != value
            or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", value)):
        raise ValueError()
    return value


def _sha(value):
    if not isinstance(value, str) or not attestation.SHA.fullmatch(value):
        raise ValueError()
    return value


def _name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
        raise ValueError()
    return value


def configuration(value):
    """Validate the immutable authority inputs enrolled by the new boundary."""
    try:
        if (not isinstance(value, dict)
                or set(value) != {"schemaVersion", "namespace", "configMap", "registration", "slot", "approvalUsers"}
                or type(value["schemaVersion"]) is not int or value["schemaVersion"] != 1
                or not isinstance(value["approvalUsers"], list) or not 1 <= len(value["approvalUsers"]) <= 16
                or len(set(value["approvalUsers"])) != len(value["approvalUsers"])
                or not re.fullmatch(r"[a-f0-9]{16}", value["registration"])):
            raise ValueError()
        for key in ("namespace", "configMap"):
            if not isinstance(value[key], dict) or set(value[key]) != {"name", "uid"}:
                raise ValueError()
            _name(value[key]["name"])
            _uid(value[key]["uid"])
        if value["namespace"]["uid"] == value["configMap"]["uid"]:
            raise ValueError()
        _name(value["slot"])
        for user in value["approvalUsers"]:
            if (not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@._:+/-]{0,252}", user)
                    or (user.startswith("system:") and user != "system:admin")):
                raise ValueError()
        return copy.deepcopy(value)
    except Exception:
        raise AuthorityError("ConfidentialLaunchAuthorityRejected") from None


def review_identity(pod, namespace, config):
    """Seal role and authority inputs into the administrator's captured request.

    These API metadata fields are not attestation claims. The complete Pod
    digest seals them for review; Trustee still uses measured evidence.
    """
    try:
        config = configuration(config)
        meta = pod["metadata"]
        role = meta["labels"]["openshell.ai/boundary-role"]
        owner, = meta["ownerReferences"]
        _uid(owner["uid"])
        if namespace != config["namespace"] or meta["namespace"] != namespace["name"] or role not in ROLES:
            raise ValueError()
        if role == "initializer":
            if (owner["kind"] != "Job" or owner.get("apiVersion") != "batch/v1"
                    or meta["labels"].get("saw.redhat.com/slot") != config["slot"]):
                raise ValueError()
        elif (owner["kind"] != "Sandbox" or owner.get("apiVersion") not in {"agents.x-k8s.io/v1alpha1", "agents.x-k8s.io/v1beta1"}
              or owner["name"] != config["slot"]):
            raise ValueError()
        return {"authoritySHA256": attestation.digest(config), "role": role,
                "slot": config["slot"], "registration": config["registration"]}
    except AuthorityError:
        raise
    except Exception:
        raise AuthorityError("ConfidentialInstanceIdentityRejected") from None


def _headers(config, boundary_sha256):
    return {"schemaVersion": "1", "registration": config["registration"], "slot": config["slot"],
            "namespaceUID": config["namespace"]["uid"], "boundarySHA256": _sha(boundary_sha256)}


def _metadata(obj, config):
    meta = obj["metadata"]
    if (obj.get("apiVersion") != "v1" or obj.get("kind") != "ConfigMap" or obj.get("binaryData")
            or obj.get("immutable", False) is not False or meta.get("deletionTimestamp") or meta.get("ownerReferences")
            or meta["namespace"] != config["namespace"]["name"] or meta["name"] != config["configMap"]["name"]
            or meta["uid"] != config["configMap"]["uid"] or not isinstance(meta["resourceVersion"], str)
            or not meta["resourceVersion"]):
        raise AuthorityError("ConfidentialLaunchAuthorityChanged")
    return meta


def _entries(obj, config, boundary_sha256):
    _metadata(obj, config)
    data = obj.get("data", {})
    if (not isinstance(data, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in data.items())
            or len(attestation.canonical(data).encode()) > MAX_BYTES):
        raise ValueError()
    if not data:
        return {}
    headers = _headers(config, boundary_sha256)
    if any(data.get(k) != v for k, v in headers.items()):
        raise ValueError()
    from . import storage_lifecycle
    storage_lifecycle.receipt(data,config,boundary_sha256)
    entries = {}
    for key, value in data.items():
        if key in headers or key.startswith(storage_lifecycle.PREFIX):
            continue
        prefix, uid, field = key.split(".")
        if prefix != "pod" or field not in FIELDS | BOOTSTRAP_FIELDS:
            raise ValueError()
        _uid(uid)
        entries.setdefault(uid, {})[field] = value
    if len(entries) > 3:
        raise ValueError()
    roles = set()
    for value in entries.values():
        if (set(value) not in (FIELDS, FIELDS | BOOTSTRAP_FIELDS) or value["role"] not in ROLES or value["role"] in roles
                or value["slot"] != config["slot"] or value["registration"] != config["registration"]
                or value["boundarySHA256"] != boundary_sha256):
            raise ValueError()
        if set(value) & BOOTSTRAP_FIELDS:
            if value["role"] != "workload" or not re.fullmatch(
                    r"os-sandbox-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}-[a-f0-9]{12}", value["bootstrapSecretName"]):
                raise ValueError()
            _uid(value["bootstrapSecretUID"]); _sha(value["bootstrapSHA256"])
        roles.add(value["role"])
        _name(value["podName"])
        for key in ("podSHA256", "initdataSHA256", "requestSHA256", "reviewSHA256"):
            _sha(value[key])
        if launch_approval.initdata_sha256(value["initdata"]) != value["initdataSHA256"]:
            raise ValueError()
    return entries


def entry_from_request(config, boundary_sha256, request, encoded, role, review_sha256):
    """Build one public entry after the caller verifies the measurement receipt.

    The review digest refers to the pre-publication measurement review. A final
    gate-release receipt can then bind the resulting approval object hash.
    """
    try:
        config = configuration(config)
        required = {"schemaVersion", "boundarySHA256", "namespace", "pod", "runtimeClass", "initdataSHA256", "instance"}
        if (not isinstance(request, dict) or set(request) not in (
                    required, required | {"storageBoundarySHA256"}, required | {"storageSHA256"}, required | {"storageSHA256", "storageBoundarySHA256"},
                    required | {"storageSHA256", "storageBoundarySHA256", "bootstrapReference"},
                    required | {"storageSHA256", "storageBoundarySHA256", "initializationSHA256"},
                    required | {"storageSHA256", "storageBoundarySHA256", "bootstrapReference", "initializationSHA256"})
                or type(request["schemaVersion"]) is not int or request["schemaVersion"] != 1
                or not isinstance(request["pod"], dict) or set(request["pod"]) != {"name", "uid", "sha256"}
                or not isinstance(request["runtimeClass"], dict) or set(request["runtimeClass"]) != {"name", "uid", "sha256"}):
            raise ValueError()
        _name(request["runtimeClass"]["name"])
        _uid(request["runtimeClass"]["uid"])
        _sha(request["runtimeClass"]["sha256"])
        if "storageBoundarySHA256" in request and "storageSHA256" not in request and role != "supervisor":
            raise ValueError()
        if "storageSHA256" in request:
            _sha(request["storageSHA256"])
        if "initializationSHA256" in request:
            _sha(request["initializationSHA256"])
            if role != "workload": raise ValueError()
        if "storageBoundarySHA256" in request and request["storageBoundarySHA256"] != _sha(boundary_sha256):
            raise ValueError()
        expected_identity = {"authoritySHA256": attestation.digest(config), "role": role,
                             "slot": config["slot"], "registration": config["registration"]}
        if (request["instance"] != expected_identity or role not in ROLES or request["namespace"] != config["namespace"]
                or request["boundarySHA256"] != _sha(boundary_sha256)
                or request["initdataSHA256"] != launch_approval.initdata_sha256(encoded)):
            raise ValueError()
        _uid(request["pod"]["uid"])
        extra = {}
        if "bootstrapReference" in request:
            from . import bootstrap_binding
            ref = bootstrap_binding.reference(request["bootstrapReference"])
            if (role != "workload" or ref["podUID"] != request["pod"]["uid"]
                    or ref["podName"] != request["pod"]["name"] or ref["sandboxName"] != config["slot"]
                    or {"name":ref["namespace"],"uid":ref["namespaceUID"]} != config["namespace"]):
                raise ValueError()
            extra = {"bootstrapSecretName":ref["secretName"], "bootstrapSecretUID":ref["secretUID"],
                     "bootstrapSHA256":attestation.digest(ref)}
        return {**extra, "role": role, "podName": _name(request["pod"]["name"]), "slot": config["slot"],
                "registration": config["registration"], "boundarySHA256": boundary_sha256,
                "podSHA256": _sha(request["pod"]["sha256"]), "initdata": encoded,
                "initdataSHA256": _sha(request["initdataSHA256"]),
                "requestSHA256": attestation.digest(request), "reviewSHA256": _sha(review_sha256)}
    except AuthorityError:
        raise
    except Exception:
        raise AuthorityError("ConfidentialInstanceReviewRejected") from None


def _patch(obj, data):
    return [{"op": "test", "path": "/metadata/uid", "value": obj["metadata"]["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": obj["metadata"]["resourceVersion"]},
            {"op": "add", "path": "/data", "value": data}]


def initialize_patch(obj, config, boundary_sha256):
    """Initialize only the public header of an existing enrolled object."""
    try:
        config = configuration(config)
        _entries(obj, config, boundary_sha256)
        if obj.get("data"):
            return []
        return _patch(obj, _headers(config, boundary_sha256))
    except AuthorityError:
        raise
    except Exception:
        raise AuthorityError("ConfidentialInstanceApprovalRejected") from None


def publish_patch(obj, config, boundary_sha256, request, encoded, role, review_sha256):
    """Return a conflict-protected patch. Never replace another role/instance."""
    try:
        config = configuration(config)
        entries = _entries(obj, config, boundary_sha256)
        value = entry_from_request(config, boundary_sha256, request, encoded, role, review_sha256)
        uid = _uid(request["pod"]["uid"])
        if uid in entries:
            if entries[uid] == value:
                return []
            raise AuthorityError("ConfidentialInstanceApprovalConflict")
        if any(e["role"] == role for e in entries.values()):
            raise AuthorityError("ConfidentialPreviousInstanceApprovalPresent")
        data = {**obj.get("data", {}), **_headers(config, boundary_sha256)}
        data.update({f"pod.{uid}.{key}": v for key, v in value.items()})
        candidate = {**obj, "data": data}
        _entries(candidate, config, boundary_sha256)
        return _patch(obj, data)
    except AuthorityError:
        raise
    except Exception:
        raise AuthorityError("ConfidentialInstanceApprovalRejected") from None


def verify_entry(obj, config, boundary_sha256, request, encoded, role, review_sha256):
    """Verify the exact active entry before staging or gate release."""
    try:
        config = configuration(config)
        entries = _entries(obj, config, boundary_sha256)
        uid = _uid(request["pod"]["uid"])
        if uid not in entries:
            raise AuthorityError("ConfidentialInstanceApprovalMissing")
        expected = entry_from_request(config, boundary_sha256, request, encoded, role, review_sha256)
        if entries[uid] != expected:
            raise AuthorityError("ConfidentialInstanceApprovalChanged")
        return attestation.digest(obj["data"])
    except AuthorityError:
        raise
    except Exception:
        raise AuthorityError("ConfidentialInstanceApprovalRejected") from None


def revoke_patch(obj, config, boundary_sha256, pod_uid, expected_entry_sha256):
    """Remove only the exact public entry. This does not revoke Trustee access."""
    try:
        config = configuration(config)
        entries = _entries(obj, config, boundary_sha256)
        uid = _uid(pod_uid)
        expected = _sha(expected_entry_sha256)
        if uid not in entries:
            return []
        if attestation.digest(entries[uid]) != expected:
            raise AuthorityError("ConfidentialInstanceApprovalChanged")
        data = {k: v for k, v in obj["data"].items() if not k.startswith("pod." + uid + ".")}
        return _patch(obj, data)
    except AuthorityError:
        raise
    except Exception:
        raise AuthorityError("ConfidentialInstanceApprovalRejected") from None
