"""Read-only storage identity checks for an administrator-reviewed launch."""
import re
import uuid

from . import attestation
from .core import shared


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


def verify(pod, approval, read):
    """Verify three retained disk identities and their whole-volume app mounts.

    This does not grant a namespace or service account access to the transport.
    It checks the public objects immediately before manual launch approval.
    """
    try:
        if (not isinstance(approval, dict)
                or set(approval) != {"schemaVersion", "role", "namespace", "transport", "volumes"}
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
            if (record["spec"].get("volumeName") != value["pvName"]
                    or record["spec"].get("volumeID") != value["pvName"]):
                raise ValueError()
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
