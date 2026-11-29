"""The lab component must not share managed driver identities or credentials."""
import hashlib
import json
import subprocess
from pathlib import Path
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts/saw-peerpod-csi-lab"
REG = "0123456789abcdef"
NS = "saw-ppvc-" + REG


def values():
    result = yaml.safe_load((CHART / "values.yaml").read_text())
    result.update(enabled=True, registration=REG, nodeName="lab-worker", region="labregion", resourceGroup="lab-resource-group", apiServerCIDRs=["192.0.2.10/32"])
    result["images"] = {key: "registry.example.test/lab/" + key + "@sha256:" + str(i + 1) * 64 for i, key in enumerate(result["images"])}
    return result


def render(tmp_path, config=None, namespace=NS):
    path = tmp_path / "values.json"
    path.write_text(json.dumps(config if config is not None else values()))
    return subprocess.run(["helm", "template", namespace, str(CHART), "--namespace", namespace, "-f", str(path)], text=True, capture_output=True)


def docs(result):
    assert result.returncode == 0, result.stderr
    return [item for item in yaml.safe_load_all(result.stdout) if item]


def test_default_starts_nothing(tmp_path):
    config = yaml.safe_load((CHART / "values.yaml").read_text())
    assert docs(render(tmp_path, config)) == []


def test_inactive_resources_are_separate_and_credential_free(tmp_path):
    resources = docs(render(tmp_path))
    driver = next(x for x in resources if x["kind"] == "CSIDriver")
    assert driver["metadata"]["name"] == NS + ".disk.csi.saw.redhat.com"
    assert len(driver["metadata"]["name"]) <= 63
    storage = next(x for x in resources if x["kind"] == "StorageClass")
    assert storage["provisioner"] == driver["metadata"]["name"]
    assert storage["reclaimPolicy"] == "Retain"
    assert not storage["metadata"].get("annotations")
    assert not any(x["kind"] in {"Secret", "PersistentVolumeClaim", "Pod", "VirtualMachine"} for x in resources)
    for role in [x for x in resources if x["kind"] in {"Role", "ClusterRole"}]:
        assert all("secrets" not in rule["resources"] and "*" not in rule["resources"] for rule in role["rules"])
    controller = next(x for x in resources if x["kind"] == "Deployment")
    assert controller["spec"]["replicas"] == 0
    node = next(x for x in resources if x["kind"] == "DaemonSet")
    spec = node["spec"]["template"]["spec"]
    assert spec["nodeSelector"] == {"kubernetes.io/hostname": "lab-worker", "saw.redhat.com/storage-lab-disabled": REG}
    socket = next(x for x in spec["volumes"] if x["name"] == "socket")
    assert socket["hostPath"]["path"] == "/var/lib/kubelet/plugins/" + driver["metadata"]["name"]
    assert not any("/plugins/disk.csi.azure.com" in json.dumps(x) for x in resources)
    for item in resources:
        if item["kind"] not in {"Deployment", "DaemonSet"}:
            continue
        for container in item["spec"]["template"]["spec"]["containers"]:
            assert "@sha256:" in container["image"]


@pytest.mark.parametrize("field,bad,reason", [
    ("registration", "bad-registration", "LabRegistrationRejected"),
    ("nodeName", "*", "LabNodeRejected"),
    ("wrapperPatchSHA256", "0" * 64, "LabWrapperPatchRejected"),
    ("cloudConfigSecret", "*", "LabCloudConfigReferenceRejected"),
])
def test_rejects_unsafe_inputs(tmp_path, field, bad, reason):
    config = values()
    config[field] = bad
    result = render(tmp_path, config)
    assert result.returncode != 0
    assert reason in result.stderr


def test_requires_pin_without_exposing_input(tmp_path):
    config = values()
    config["images"]["wrapper"] = "registry.example.test/do-not-expose:latest"
    result = render(tmp_path, config)
    assert result.returncode != 0
    assert "LabImagePinRequired" in result.stderr
    assert "do-not-expose" not in result.stderr


def test_rejects_foreign_namespace_and_embedded_keys(tmp_path):
    result = render(tmp_path, namespace="foreign-namespace")
    assert result.returncode != 0 and "LabNamespaceRejected" in result.stderr
    config = values()
    config["api_key"] = "do-not-expose"
    result = render(tmp_path, config)
    assert result.returncode != 0 and "do-not-expose" not in result.stderr


def test_activation_requires_host_review(tmp_path):
    config = values()
    config["activate"] = True
    config["acknowledgeGuestKubeletMarker"] = True
    config["enforceGuards"] = True
    result = render(tmp_path, config)
    assert result.returncode != 0 and "LabHostAccessReviewRequired" in result.stderr
    config["acknowledgePrivilegedNodeAccess"] = True
    resources = docs(render(tmp_path, config))
    controller = next(x for x in resources if x["kind"] == "Deployment")
    assert controller["spec"]["replicas"] == 1
    node = next(x for x in resources if x["kind"] == "DaemonSet")
    assert node["spec"]["template"]["spec"]["nodeSelector"] == {"kubernetes.io/hostname": "lab-worker"}


def test_guards_bind_only_the_lab_accounts_and_alias(tmp_path):
    resources = docs(render(tmp_path))
    policies = {x["metadata"]["name"]: x for x in resources if x["kind"] == "ValidatingAdmissionPolicy"}
    assert len(policies) == 4
    assert all(x["spec"]["failurePolicy"] == "Fail" for x in policies.values())
    guest = policies[NS + "-guest-records"]
    assert "authentication.kubernetes.io/pod-uid" in guest["spec"]["validations"][0]["expression"]
    protected = " ".join(x["expression"] for x in guest["spec"]["validations"])
    for field in ["volumeID", "vmID", "targetPath", "wrapperControllerPublishVolumeReq", "wrapperNodeStageVolumeReq"]:
        assert "oldObject.spec." + field in protected
    bindings = [x for x in resources if x["kind"] == "RoleBinding" and x["metadata"]["name"] == "guest-volume-records"]
    assert bindings[0]["metadata"]["namespace"] == NS
    assert bindings[0]["subjects"][0]["namespace"] == "saw-ppvc-probe-" + REG


def test_lock_and_cleanup_schema_match_source():
    base = ROOT / "deploy/confidential/lab-storage"
    lock = yaml.safe_load((base / "source-lock.yaml").read_text())
    assert lock["status"] == "experimental-unqualified"
    assert lock["qualified"]["realCredentialUseAllowed"] is False
    for field, name in [("patchSHA256", "csi-wrapper-isolation.patch"), ("testsSHA256", "lab_isolation_test.go"), ("monitorTestsSHA256", "monitor_scope_test.go"), ("crdSHA256", "peerpodvolumes.yaml"), ("containerfileSHA256", "Containerfile")]:
        assert lock["wrapper"][field] == hashlib.sha256((base / name).read_bytes()).hexdigest()
    defaults = yaml.safe_load((CHART / "values.yaml").read_text())
    assert defaults["wrapperPatchSHA256"] == lock["wrapper"]["patchSHA256"]
    crd = yaml.safe_load((base / "peerpodvolumes.yaml").read_text())
    fields = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
    assert fields["wrapperNodeUnpublishVolumeReq"]["type"] == "string"
    assert fields["wrapperNodeUnstageVolumeReq"]["type"] == "string"
    reason = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["reason"]
    assert reason == {"type": "string", "maxLength": 64}
    status_fields = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]
    assert status_fields["deviceProbeAvailable"] == {"type": "boolean"}
    for field in ["scsiDeviceCount", "lowScsiHostCount", "azureDiskCount"]:
        assert status_fields[field] == {"type": "integer", "minimum": 0, "maximum": 64}


def test_guard_bindings_are_a_separate_inactive_stage(tmp_path):
    config = values()
    assert not any(x["kind"] == "ValidatingAdmissionPolicyBinding" for x in docs(render(tmp_path, config)))
    config["enforceGuards"] = True
    resources = docs(render(tmp_path, config))
    assert len([x for x in resources if x["kind"] == "ValidatingAdmissionPolicyBinding"]) == 4
    assert next(x for x in resources if x["kind"] == "Deployment")["spec"]["replicas"] == 0
    config["activate"] = True
    config["acknowledgeGuestKubeletMarker"] = True
    config["enforceGuards"] = False
    result = render(tmp_path, config)
    assert result.returncode != 0 and "LabAdmissionGuardsRequired" in result.stderr


def test_api_targets_required_and_network_is_confined(tmp_path):
    config = values()
    config["apiServerCIDRs"] = []
    result = render(tmp_path, config)
    assert result.returncode != 0 and "LabApiTargetsRequired" in result.stderr
    resources = docs(render(tmp_path))
    firewall = next(x for x in resources if x["kind"] == "EgressFirewall")
    assert firewall["metadata"]["namespace"] == NS
    assert {x["to"]["dnsName"] for x in firewall["spec"]["egress"] if "dnsName" in x["to"]} == {"management.azure.com", "login.microsoftonline.com"}
    assert firewall["spec"]["egress"][-1]["type"] == "Deny"
    guest_deny = next(x for x in resources if x["kind"] == "NetworkPolicy" and x["metadata"]["namespace"] == "saw-ppvc-probe-" + REG)
    assert guest_deny["spec"]["egress"] == []


def test_marker_requires_review_and_namespace_survives_uninstall(tmp_path):
    config = values()
    config.update(activate=True, enforceGuards=True, acknowledgePrivilegedNodeAccess=True)
    result = render(tmp_path, config)
    assert result.returncode != 0 and "LabHelperMarkerReviewRequired" in result.stderr
    config["acknowledgeGuestKubeletMarker"] = True
    resources = docs(render(tmp_path, config))
    for item in resources:
        if item["kind"] == "Namespace":
            assert item["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    node = next(x for x in resources if x["kind"] == "DaemonSet")
    marker = node["spec"]["template"]["spec"]["initContainers"][0]
    assert marker["command"] == ["/saw-lab-marker"]
    assert marker["volumeMounts"] == [{"name": "direct-volumes", "mountPath": "/host/direct-volumes"}]
    base = ROOT / "deploy/confidential/lab-storage"
    lock = yaml.safe_load((base / "source-lock.yaml").read_text())
    for field, name in [("sourceSHA256", "main.go"), ("testsSHA256", "main_test.go")]:
        assert lock["helperMarker"][field] == hashlib.sha256((base / "marker" / name).read_bytes()).hexdigest()
    assert lock["helperMarker"]["perWorkerOwnerLimit"] == 1


def test_internal_image_pull_grant_is_explicit_and_limited(tmp_path):
    config = values()
    assert not any(x["kind"] == "RoleBinding" and x["metadata"]["name"].endswith("-image-pull") for x in docs(render(tmp_path, config)))
    config["wrapperBuildNamespace"] = "saw-lab-build"
    resources = docs(render(tmp_path, config))
    binding = next(x for x in resources if x["kind"] == "RoleBinding" and x["metadata"]["name"].endswith("-image-pull"))
    assert binding["metadata"]["namespace"] == "saw-lab-build"
    assert binding["roleRef"]["name"] == "system:image-puller"
    assert binding["subjects"] == [{"kind": "ServiceAccount", "name": name, "namespace": NS} for name in ["controller", "node"]]
    controller = next(x for x in resources if x["kind"] == "Deployment")
    assert controller["spec"]["template"]["spec"]["securityContext"]["fsGroup"] == 65532
    config["wrapperBuildNamespace"] = "foreign-build"
    result = render(tmp_path, config)
    assert result.returncode != 0 and "LabBuildNamespaceRejected" in result.stderr


def test_node_socket_clients_can_connect_without_credential_mount(tmp_path):
    node = next(x for x in docs(render(tmp_path)) if x["kind"] == "DaemonSet")
    containers = {x["name"]: x for x in node["spec"]["template"]["spec"]["containers"]}
    owner_uid = containers["wrapper"]["securityContext"]["runAsUser"]
    # The node event handler ignores volumes from any other worker.
    assert containers["wrapper"]["env"] == [{"name": "POD_NODE_NAME",
        "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "spec.nodeName"}}}]
    for name in ["registrar", "liveness"]:
        assert containers[name]["securityContext"]["runAsUser"] == owner_uid
    probe = containers["liveness"]
    assert probe["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert probe["securityContext"]["allowPrivilegeEscalation"] is False
    assert {x["name"] for x in probe["volumeMounts"]} == {"socket"}


def test_guest_disk_link_source_and_measured_command_are_pinned():
    base = ROOT / "deploy/confidential/lab-storage"
    lock = yaml.safe_load((base / "source-lock.yaml").read_text())
    for field, name in [("sourceSHA256", "main.go"), ("testsSHA256", "main_test.go")]:
        assert lock["guestDiskLinks"][field] == hashlib.sha256((base / "azure-disk-links" / name).read_bytes()).hexdigest()
    assert lock["guestDiskLinks"]["status"] == "experimental-unqualified"
    assert lock["guestDiskLinks"]["discoveryTimeoutSeconds"] == 90
    assert "/usr/local/bin/saw-azure-disk-links && exec /usr/local/bin/saw-azure-disk-links --serve-ownership" in (ROOT / "scripts/peerpod_storage_contract.py").read_text()
    assert "COPY --from=wrapper /saw-azure-disk-links /usr/local/bin/saw-azure-disk-links" in (base / "guest.Containerfile").read_text()


def test_guest_ownership_service_is_pinned_and_lab_only():
    base = ROOT / "deploy/confidential/lab-storage"
    lock = yaml.safe_load((base / "source-lock.yaml").read_text())["guestOwnership"]
    assert lock["productionEnabled"] is False
    assert lock["targetGID"] == 65534 and lock["targetMode"] == "2770"
    assert lock["peerUID"] == 0 and lock["socketMode"] == "0600"
    for name, digest in lock["sourcesSHA256"].items():
        assert hashlib.sha256((base / "azure-disk-links" / name).read_bytes()).hexdigest() == digest


def workspace_values():
    config = values()
    config['workspaceBinding'] = {
        'schemaVersion': 1, 'registration': 'fedcba9876543210',
        'namespace': 'saw-alice', 'namespaceUID': '11111111-1111-4111-8111-111111111111',
        'serviceAccount': 'storage-guest', 'serviceAccountUID': '22222222-2222-4222-8222-222222222222',
        'transportNamespace': NS, 'transportNamespaceUID': '33333333-3333-4333-8333-333333333333',
        'apiServer': 'https://api.example.test:6443', 'apiCASHA256': 'a' * 64,
        'claims': ['work', 'gate', 'audit'],
    }
    return config


def test_workspace_scope_preserves_original_lab_inventory(tmp_path):
    config = workspace_values()
    resources = docs(render(tmp_path, config))
    baseline = docs(render(tmp_path, values()))
    assert [x for x in resources if x['kind'] == 'Namespace'] == [x for x in baseline if x['kind'] == 'Namespace']
    assert [x for x in resources if x['kind'] == 'ServiceAccount'] == [x for x in baseline if x['kind'] == 'ServiceAccount']
    assert not any(x['kind'] == 'Secret' for x in resources)
    assert next(x for x in resources if x['kind'] == 'DaemonSet') == next(x for x in baseline if x['kind'] == 'DaemonSet')
    controller = next(x for x in resources if x['kind'] == 'Deployment')
    wrapper = next(x for x in controller['spec']['template']['spec']['containers'] if x['name'] == 'wrapper')
    assert wrapper['env'] == [{'name': 'SAW_STORAGE_WORKSPACE_BINDING', 'value': json.dumps(config['workspaceBinding'], sort_keys=True, separators=(',', ':'))}]


def test_workspace_guest_gets_only_transport_metadata(tmp_path):
    resources = docs(render(tmp_path, workspace_values()))
    grant = next(x for x in resources if x['kind'] == 'RoleBinding' and x['metadata']['name'] == 'workspace-guest-volume-records')
    assert grant['metadata']['namespace'] == NS
    assert grant['subjects'] == [{'kind': 'ServiceAccount', 'name': 'storage-guest', 'namespace': 'saw-alice'}]
    role = next(x for x in resources if x['kind'] == 'Role' and x['metadata']['name'] == grant['roleRef']['name'])
    assert role['rules'] == [{'apiGroups': ['confidentialcontainers.org'], 'resources': ['peerpodvolumes', 'peerpodvolumes/status'], 'verbs': ['get', 'list', 'watch', 'update', 'patch']}]
    authority = next(x for x in resources if x['kind'] == 'ClusterRole' and x['metadata']['name'] == NS + '-workspace-identity')
    assert authority['rules'] == [{'apiGroups': [''], 'resources': ['namespaces'], 'resourceNames': ['saw-alice', NS], 'verbs': ['get']}]


def test_workspace_guards_bind_account_uid_and_three_claims(tmp_path):
    resources = docs(render(tmp_path, workspace_values()))
    policies = {x['metadata']['name']: x for x in resources if x['kind'] == 'ValidatingAdmissionPolicy'}
    claim = policies[NS + '-claims']['spec']['validations'][0]['expression']
    assert "request.namespace == 'saw-alice'" in claim
    assert 'object.metadata.name in ["work","gate","audit"]' in claim
    guest = policies[NS + '-guest-records']['spec']
    assert 'saw-ppvc-probe-' + REG in guest['matchConditions'][0]['expression']
    assert 'system:serviceaccount:saw-alice:storage-guest' in guest['matchConditions'][0]['expression']
    rule = next(x['expression'] for x in guest['validations'] if x['message'] == 'LabGuestNamespaceRejected')
    assert "request.userInfo.uid == '22222222-2222-4222-8222-222222222222'" in rule
    assert "authentication.kubernetes.io/pod-name" in rule
    assert "object.spec.podNamespace == 'saw-alice'" in rule


@pytest.mark.parametrize('field,bad', [
    ('transportNamespace', 'foreign'), ('namespace', 'saw-ppvc-probe-' + REG),
    ('namespaceUID', 'private-input'), ('serviceAccountUID', '11111111-1111-4111-8111-111111111111'),
    ('serviceAccount', '*'), ('apiServer', 'http://api.example.test'),
    ('apiCASHA256', ''), ('claims', ['work', 'gate', 'foreign/claim']),
])
def test_workspace_scope_rejects_unsafe_authority(tmp_path, field, bad):
    config = workspace_values()
    config['workspaceBinding'][field] = bad
    result = render(tmp_path, config)
    assert result.returncode != 0
    assert 'WorkspaceTransportBindingRejected' in result.stderr
    assert 'private-input' not in result.stderr


def test_workspace_extension_sources_are_pinned_in_builder():
    base = ROOT / 'deploy/confidential/lab-storage'
    lock = yaml.safe_load((base / 'source-lock.yaml').read_text())['workspaceBinding']
    assert lock['status'] == 'experimental-unqualified'
    assert lock['liveWorkspaceAccepted'] is False
    assert lock['realCredentialUseAllowed'] is False
    recipe = (base / 'Containerfile').read_text()
    for name, digest in lock['sourceSHA256'].items():
        assert hashlib.sha256((base / name).read_bytes()).hexdigest() == digest
        assert digest in recipe and name in recipe
