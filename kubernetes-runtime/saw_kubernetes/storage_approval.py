"""Read-only storage identity checks for an administrator-reviewed launch."""
import hashlib
import re
from urllib.parse import urlsplit
import uuid

from . import attestation
from .core import shared


TARGET_PATH_ANNOTATION = "io.confidentialcontainers.org.peerpodvolumes.target_path"


# The pinned wrapper clears these fields during ControllerUnpublishVolume.
# Older wrapper builds can clear them after a failed backend detach. Empty
# metadata is necessary, not proof of cloud detach; verify provider cleanup
# separately until the corrected wrapper and live lifecycle pass qualification.
ACTIVE_RECORD_FIELDS = frozenset({
    "podName", "podNamespace", "podUid", "nodeID", "nodeName", "vmID", "vmName",
    "devicePath", "stagingTargetPath", "targetPath", "wrapperControllerPublishVolumeReq",
    "wrapperControllerPublishVolumeRes", "wrapperNodeStageVolumeReq", "wrapperNodePublishVolumeReq",
    "wrapperNodeUnpublishVolumeReq", "wrapperNodeUnstageVolumeReq",
})


class StorageError(ValueError):
    """A safe reason. Never include a CSI request or API response."""


def _name(value):
    if (not isinstance(value, str) or len(value) > 253
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value)
            or ".." in value):
        raise ValueError()
    return value


def _identity(read, path, uid):
    if not isinstance(uid, str) or str(uuid.UUID(uid)) != uid or uuid.UUID(uid).int == 0:
        raise ValueError()
    try:
        obj = read(path)
    except Exception:
        raise StorageError("ConfidentialStorageDependencyUnavailable") from None
    meta = obj["metadata"]
    if meta.get("deletionTimestamp") or meta["uid"] != uid:
        raise StorageError("ConfidentialStorageIdentityChanged")
    return obj



def target_paths(pod, approval):
    """Return exact kubelet targets for the actual Pod and three approved PVs."""
    try:
        identity = pod["metadata"]["uid"]
        if (not isinstance(identity, str) or str(uuid.UUID(identity)) != identity
                or uuid.UUID(identity).int == 0):
            raise ValueError()
        volumes = approval["volumes"]
        if (not isinstance(volumes, list) or len(volumes) != 3
                or [v["role"] for v in volumes] != ["work", "gate", "audit"]):
            raise ValueError()
        names = [_name(v["pvName"]) for v in volumes]
        if len(set(names)) != 3:
            raise ValueError()
        return ",".join("/var/lib/kubelet/pods/" + identity
            + "/volumes/kubernetes.io~csi/" + name + "/mount" for name in names)
    except Exception:
        raise StorageError("ConfidentialStorageTargetRejected") from None


def verify(pod, approval, read):
    """Verify three retained disk identities and their whole-volume app mounts.

    This does not grant a namespace or service account access to the transport.
    It checks the public objects immediately before manual launch approval.
    """
    try:
        if (not isinstance(approval, dict)
                or set(approval) not in ({"schemaVersion", "role", "namespace", "transport", "volumes"},
                                        {"schemaVersion", "role", "namespace", "transport", "volumes", "workspaceBinding"})
                or type(approval["schemaVersion"]) is not int or approval["schemaVersion"] != 1
                or approval["role"] not in {"initializer", "workload"}):
            raise ValueError()
        ns, transport = approval["namespace"], approval["transport"]
        if (not isinstance(ns, dict) or set(ns) != {"name", "uid"}
                or not isinstance(transport, dict)
                or set(transport) != {"namespace", "namespaceUID", "driver", "storageClass", "storageClassUID"}):
            raise ValueError()
        name = _name(ns["name"])
        control = _name(transport["namespace"])
        if name == control or pod["metadata"]["namespace"] != name:
            raise ValueError()
        _identity(read, "/api/v1/namespaces/" + name, ns["uid"])
        _identity(read, "/api/v1/namespaces/" + control, transport["namespaceUID"])
        driver = _name(transport["driver"])
        if driver != control + ".disk.csi.saw.redhat.com":
            raise ValueError()
        storage = _name(transport["storageClass"])
        sc = _identity(read, "/apis/storage.k8s.io/v1/storageclasses/" + storage, transport["storageClassUID"])
        if sc["provisioner"] != driver or sc.get("reclaimPolicy") != "Retain":
            raise ValueError()
        # The pinned Azure Disk backend defaults an omitted fsType to ext4.
        # The guest helper still verifies the actual mounted filesystem.
        parameters = sc.get("parameters", {})
        if any(parameters.get(key, "ext4") != "ext4"
               for key in ("csi.storage.k8s.io/fstype", "fstype", "fsType")):
            raise ValueError()
        values = approval["volumes"]
        if not isinstance(values, list) or len(values) != 3:
            raise ValueError()
        uids, claims, pvs, records, disks = set(), set(), set(), set(), set()
        by_role = {}
        disk_prefix = None
        fields = {"role", "claimName", "claimUID", "pvName", "pvUID", "recordName", "recordUID", "volumeID"}
        for role, value in zip(["work", "gate", "audit"], values):
            if not isinstance(value, dict) or set(value) != fields or value["role"] != role:
                raise ValueError()
            for key, seen in (("claimName", claims), ("pvName", pvs), ("recordName", records)):
                if _name(value[key]) in seen:
                    raise ValueError()
                seen.add(value[key])
            for key in ("claimUID", "pvUID", "recordUID"):
                if value[key] in uids:
                    raise ValueError()
                uids.add(value[key])
            disk = value["volumeID"]
            if (not isinstance(disk, str) or disk in disks
                    or not re.fullmatch(r"/subscriptions/[a-f0-9-]{36}/resourceGroups/[A-Za-z0-9_.()-]{1,90}/providers/Microsoft\.Compute/disks/" + re.escape(value["pvName"]), disk)):
                raise ValueError()
            prefix = disk.rsplit("/disks/", 1)[0]
            if disk_prefix is not None and disk_prefix != prefix:
                raise ValueError()
            disk_prefix = prefix
            disks.add(disk)
            pvc = _identity(read, f"/api/v1/namespaces/{name}/persistentvolumeclaims/" + value["claimName"], value["claimUID"])
            spec = pvc["spec"]
            if (pvc.get("status", {}).get("phase") != "Bound" or spec.get("volumeName") != value["pvName"]
                    or spec.get("storageClassName") != storage or spec.get("volumeMode", "Filesystem") != "Filesystem"
                    or spec.get("accessModes") != ["ReadWriteOnce"]):
                raise ValueError()
            pv = _identity(read, "/api/v1/persistentvolumes/" + value["pvName"], value["pvUID"])
            spec = pv["spec"]
            claim = spec.get("claimRef", {})
            csi = spec.get("csi", {})
            if (pv.get("status", {}).get("phase") != "Bound" or spec.get("persistentVolumeReclaimPolicy") != "Retain"
                    or spec.get("storageClassName") != storage or spec.get("volumeMode", "Filesystem") != "Filesystem"
                    or any(claim.get(k) != v for k, v in {"namespace": name, "name": value["claimName"], "uid": value["claimUID"]}.items())
                    or csi.get("driver") != driver or csi.get("volumeHandle") != disk or csi.get("fsType") not in (None, "", "ext4")
                    or any("secret" in key.lower() for key in csi)):
                raise ValueError()
            record = _identity(read, f"/apis/confidentialcontainers.org/v1alpha1/namespaces/{control}/peerpodvolumes/" + value["recordName"], value["recordUID"])
            record_spec = record["spec"]
            if (record_spec.get("volumeName") != value["pvName"]
                    or record_spec.get("volumeID") != value["pvName"]
                    or set(record_spec) - ({"volumeName", "volumeID"} | ACTIVE_RECORD_FIELDS)):
                raise ValueError()
            if (any(record_spec.get(field, "") != "" for field in ACTIVE_RECORD_FIELDS)
                    or record.get("status", {}).get("state", "") != ""
                    or record.get("status", {}).get("reason", "") != ""):
                raise StorageError("ConfidentialStorageStillInUse")
            by_role[role] = value
        attachments = read("/apis/storage.k8s.io/v1/volumeattachments")
        if (attachments.get("metadata", {}).get("continue") or not isinstance(attachments.get("items"), list)
                or any(item["spec"].get("source", {}).get("persistentVolumeName") in pvs
                       for item in attachments["items"])):
            raise ValueError()
        declared = [v for v in pod["spec"].get("volumes", []) if "persistentVolumeClaim" in v]
        if len(declared) != 3 or {v["persistentVolumeClaim"]["claimName"] for v in declared} != claims:
            raise ValueError()
        app_name = "initializer" if approval["role"] == "initializer" else "agent"
        app, = [c for c in pod["spec"]["containers"] if c["name"] == app_name]
        security = app.get("securityContext", {})
        if (security.get("runAsUser") != 65534 or security.get("runAsGroup") != 65534
                or security.get("runAsNonRoot") is not True or security.get("privileged", False) is not False):
            raise ValueError()
        _workspace_binding(pod, approval, read)
        annotations = pod["metadata"].get("annotations", {})
        if "workspaceBinding" in approval or TARGET_PATH_ANNOTATION in annotations:
            if annotations.get(TARGET_PATH_ANNOTATION) != target_paths(pod, approval):
                raise StorageError("ConfidentialStorageTargetRejected")
        paths = shared.tool_gate_paths(whole_volume=True)
        destinations = ({"work": "/work", "gate": "/gate", "audit": "/audit"} if app_name == "initializer"
                        else {"work": "/sandbox/workspace", "gate": paths["trustedMount"], "audit": paths["auditMount"]})
        for role, value in by_role.items():
            volume, = [v for v in declared if v["persistentVolumeClaim"]["claimName"] == value["claimName"]]
            mount, = [v for v in app.get("volumeMounts", []) if v["name"] == volume["name"]]
            readonly = role == "gate" and app_name == "agent"
            if (mount.get("mountPath") != destinations[role]
                    or type(mount.get("readOnly", False)) is not bool
                    or mount.get("readOnly", False) != readonly
                    or type(volume["persistentVolumeClaim"].get("readOnly", False)) is not bool
                    or volume["persistentVolumeClaim"].get("readOnly", False) not in (False, readonly)
                    or "subPath" in mount or "subPathExpr" in mount):
                raise ValueError()
        return attestation.digest(approval)
    except StorageError:
        raise
    except Exception:
        raise StorageError("ConfidentialStorageApprovalRejected") from None


def _workspace_binding(pod, approval, read):
    """Bind the optional native wrapper input to this administrator snapshot.

    This identity check does not approve a privileged helper's full shape.
    The new storage enrollment boundary must still perform that check.
    """
    containers = pod["spec"].get("containers", []) + pod["spec"].get("initContainers", [])
    required = any(c.get("name") in {"azure-disk-helper", "volume-wrapper"}
                   or c.get("securityContext", {}).get("privileged") is True for c in containers)
    binding = approval.get("workspaceBinding")
    if binding is None:
        if required:
            raise StorageError("ConfidentialStorageBindingRequired")
        return
    fields = {"schemaVersion", "registration", "namespace", "namespaceUID", "serviceAccount",
              "serviceAccountUID", "transportNamespace", "transportNamespaceUID", "apiServer", "apiCASHA256", "claims"}
    try:
        if (not isinstance(binding, dict) or set(binding) != fields
                or type(binding["schemaVersion"]) is not int or binding["schemaVersion"] != 1
                or not re.fullmatch(r"[a-f0-9]{16}", binding["registration"])
                or not re.fullmatch(r"[a-f0-9]{64}", binding["apiCASHA256"])
                or not re.fullmatch(r"saw-ppvc-[a-f0-9]{16}", binding["transportNamespace"])
                or binding["namespace"].startswith("saw-ppvc-probe-")):
            raise ValueError()
        if len(attestation.canonical(binding).encode()) > 16384:
            raise ValueError()
        for key in ("namespaceUID", "transportNamespaceUID", "serviceAccountUID"):
            if not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", binding[key]):
                raise ValueError()
        for claim in binding["claims"]:
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", claim):
                raise ValueError()
        for key in ("namespace", "serviceAccount"):
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", binding[key]):
                raise ValueError()
        ns, transport = approval["namespace"], approval["transport"]
        if (binding["namespace"] != ns["name"] or binding["namespaceUID"] != ns["uid"]
                or binding["transportNamespace"] != transport["namespace"]
                or binding["transportNamespaceUID"] != transport["namespaceUID"]
                or transport["storageClass"] != transport["namespace"]
                or binding["claims"] != [v["claimName"] for v in approval["volumes"]]
                or len({binding[k] for k in ("namespaceUID", "transportNamespaceUID", "serviceAccountUID")}) != 3
                or pod["spec"].get("serviceAccountName") != binding["serviceAccount"]
                or pod["spec"].get("automountServiceAccountToken") is not False):
            raise ValueError()
        _identity(read, f"/api/v1/namespaces/{ns['name']}/serviceaccounts/" + binding["serviceAccount"], binding["serviceAccountUID"])
        try:
            ca = read(f"/api/v1/namespaces/{ns['name']}/configmaps/kube-root-ca.crt")["data"]["ca.crt"]
        except Exception:
            raise StorageError("ConfidentialStorageDependencyUnavailable") from None
        if not isinstance(ca, str) or hashlib.sha256(ca.encode()).hexdigest() != binding["apiCASHA256"]:
            raise ValueError()
        url = urlsplit(binding["apiServer"])
        if (url.geturl() != binding["apiServer"] or url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
                or url.path or url.query or url.fragment or any(c.isspace() for c in binding["apiServer"])):
            raise ValueError()
        wrapper, = [c for c in containers if c["name"] == "volume-wrapper"]
        volume, = [v for v in pod["spec"]["volumes"] if v["name"] == "api-identity"]
        projection = volume["projected"]
        if set(volume) != {"name", "projected"} or set(projection) != {"defaultMode", "sources"} or type(projection["defaultMode"]) is not int or projection["defaultMode"] != 0o400:
            raise ValueError()
        token_source, ca_source, namespace_source = projection["sources"]
        token = token_source["serviceAccountToken"]
        if (set(token_source) != {"serviceAccountToken"} or set(token) != {"audience", "expirationSeconds", "path"}
                or token["expirationSeconds"] != 600 or type(token["expirationSeconds"]) is not int
                or token["path"] != "token" or not isinstance(token["audience"], str)
                or not re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]+)?", token["audience"])
                or ca_source != {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}}
                or namespace_source not in (
                    {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"fieldPath": "metadata.namespace"}}]}},
                    {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"fieldPath": "metadata.namespace", "apiVersion": "v1"}}]}})):
            raise ValueError()
        mounts = [(c["name"], m) for c in containers for m in c.get("volumeMounts", []) if m["name"] == "api-identity"]
        if mounts != [("volume-wrapper", {"name": "api-identity", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True})]:
            raise ValueError()
        plan = []
        for v in approval["volumes"]:
            if v["recordName"] != v["pvName"]:
                raise ValueError()
            plan.append({k: v[k] for k in ("role", "pvName", "pvUID", "claimName", "claimUID", "recordUID", "volumeID")}
                        | {"readOnly": v["role"] == "gate" and approval["role"] == "workload"})
        expected = ["--endpoint=/csi/guest.sock", "--target-endpoint=/csi/backend.sock",
                    "--ownership-socket=/csi/ownership.sock", "--namespace=" + transport["namespace"], "--v=0",
                    "--volume-plan-json=" + attestation.canonical(plan),
                    "--workspace-binding-json=" + attestation.canonical(binding)]
        if wrapper.get("command") != ["/usr/local/bin/csi-podvm-wrapper"] or wrapper.get("args") != expected or wrapper.get("envFrom"):
            raise ValueError()
        env = wrapper.get("env", [])
        by_name = {e["name"]: e for e in env}
        if len(by_name) != len(env) or set(by_name) != {"POD_NAME", "POD_NAME_SPACE", "POD_UID", "POD_NODE_NAME", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"}:
            raise ValueError()
        for name, path in (("POD_NAME", "metadata.name"), ("POD_NAME_SPACE", "metadata.namespace"),
                           ("POD_UID", "metadata.uid"), ("POD_NODE_NAME", "spec.nodeName")):
            if by_name[name] not in ({"name": name, "valueFrom": {"fieldRef": {"fieldPath": path}}},
                                   {"name": name, "valueFrom": {"fieldRef": {"fieldPath": path, "apiVersion": "v1"}}}):
                raise ValueError()
        for name, value in (("KUBERNETES_SERVICE_HOST", url.hostname), ("KUBERNETES_SERVICE_PORT", str(url.port or 443))):
            if by_name[name] != {"name": name, "value": value}:
                raise ValueError()
    except StorageError:
        raise
    except Exception:
        raise StorageError("ConfidentialStorageBindingRejected") from None
