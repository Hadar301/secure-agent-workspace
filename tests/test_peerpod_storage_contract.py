"""Negative tests for the isolated guest's security boundary."""
import copy
import importlib.util
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("lab_contract", ROOT / "scripts/peerpod_storage_contract.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


@pytest.fixture
def site():
    return {"registration": "0123456789abcdef", "nodeName": "lab-worker", "runtimeClass": "lab-confidential", "image": "registry.example.test/lab/helper@sha256:" + "1" * 64, "claimName": "public-work", "podUID": "01234567-89ab-4cde-8fab-0123456789ab", "pvName": "pvc-public-work", "apiAudience": "https://kubernetes.default.svc", "apiHost": "192.0.2.10", "apiPort": 443, "applicationUID": 65534, "volumeID": "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/disks/pvc-public-work"}


@pytest.mark.parametrize("path,value", [
    (("spec", "containers", 0, "image"), "registry.example.test/foreign:latest"),
    (("spec", "containers", 0, "args"), ["id"]),
    (("spec", "containers", 1, "env"), [{"name": "API_KEY", "value": "test-only"}]),
    (("spec", "containers", 2, "securityContext", "runAsUser"), 0),
    (("spec", "containers", 2, "securityContext", "privileged"), True),
    (("spec", "containers", 1, "volumeMounts", 1, "readOnly"), False),
    (("spec", "volumes", 0, "hostPath", "path"), "/"),
    (("spec", "volumes", 3, "persistentVolumeClaim", "claimName"), "foreign-work"),
    (("spec", "volumes", 4, "projected", "sources", 0, "serviceAccountToken", "audience"), "foreign-audience"),
    (("spec", "serviceAccountName"), "builder"),
    (("spec", "runtimeClassName"), "default"),
    (("spec", "automountServiceAccountToken"), True),
    (("metadata", "namespace"), "foreign-namespace"),
])
def test_rejects_changes_to_identity_privilege_or_mounts(site, path, value):
    pod = M.build(site)
    target = pod
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(M.ContractError, match="^LabGuestContractRejected$"):
        M.validate(pod, site)


def test_rejects_undeclared_fields_and_secret_inputs(site):
    pod = M.build(site)
    pod["spec"]["containers"][1]["envFrom"] = [{"secretRef": {"name": "unused"}}]
    with pytest.raises(M.ContractError):
        M.validate(pod, site)
    with pytest.raises(M.ContractError):
        M.build(dict(site, api_key="test-only"))


def test_generator_keeps_authority_and_original_is_unchanged(site):
    original = M.build(site)
    snapshot = copy.deepcopy(original)
    generated = M.generator_input(original, site)
    assert original == snapshot
    expected = copy.deepcopy(original["spec"]["containers"])
    for container in expected:
        del container["securityContext"]["runAsNonRoot"]
    resolved = {"metadata.name": original["metadata"]["name"], "metadata.namespace": original["metadata"]["namespace"], "metadata.uid": site["podUID"], "spec.nodeName": site["nodeName"]}
    for container in expected:
        for env in container["env"]:
            if "valueFrom" in env:
                env["value"] = resolved[env.pop("valueFrom")["fieldRef"]["fieldPath"]]
    assert generated["spec"]["containers"] == expected
    assert [c["securityContext"]["runAsUser"] for c in generated["spec"]["containers"]] == [0, 0, 65534]
    expected_volumes = copy.deepcopy(original["spec"]["volumes"])
    del expected_volumes[-1]["projected"]["sources"]
    assert generated["spec"]["volumes"] == expected_volumes
    assert original["spec"]["volumes"][-1]["projected"]["sources"][0]["serviceAccountToken"]["audience"] == site["apiAudience"]
    assert generated["spec"]["containers"][0]["securityContext"]["privileged"] is True
    assert generated["spec"]["containers"][0]["volumeMounts"][0]["mountPropagation"] == "Bidirectional"
    assert "schedulingGates" not in generated["spec"]


def test_normal_production_contract_still_rejects_guest_helper(site):
    spec = importlib.util.spec_from_file_location("production_attestation", ROOT / "kubernetes-runtime/saw_kubernetes/attestation.py")
    production = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(production)
    with pytest.raises(production.AttestationError):
        production.launch_policy_input(M.build(site))


@pytest.fixture
def generated():
    import json
    prefix = (ROOT / "tests/fixtures/confidential/osc-1.13-rules.rego").read_text().rstrip()
    data = json.loads((ROOT / "tests/fixtures/confidential/peerpod-lab-generator-data.json").read_text())
    return prefix, data


def compiled(site, generated):
    import json
    prefix, data = generated
    return M.compile_policy(M.build(site), site, prefix + "\n\npolicy_data := " + json.dumps(data), {"name": "crio-1.35-oci-1.3.0-v1", "pauseImage": "registry.example.test/infra@sha256:" + "b" * 64})


def test_lab_template_cannot_enter_normal_enrollment(site, generated):
    import json
    template = compiled(site, generated)
    spec = importlib.util.spec_from_file_location("production", ROOT / "kubernetes-runtime/saw_kubernetes/attestation.py")
    production = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(production)
    with pytest.raises((production.AttestationError, ValueError)):
        production._crio_module().source_template(template)
    data = json.loads(template.split("\n\npolicy_data := ", 1)[1].replace(production.IDENTITY_MARKER, "null"))
    for container in data["containers"][1:]:
        name = container["OCI"]["Annotations"]["io.kubernetes.cri.container-name"]
        mounts = [m for m in container["OCI"]["Mounts"] if m["destination"] == "/var/run/secrets/kubernetes.io/serviceaccount"]
        assert bool(mounts) == (name == "volume-wrapper")


@pytest.mark.parametrize("change", ["command", "uid", "capabilities", "mount", "linux", "environment", "defaults", "foreign-role"])
def test_compiler_rejects_changed_generator_authority(site, generated, change):
    prefix, source = generated
    data = copy.deepcopy(source)
    oci = data["containers"][1]["OCI"]
    if change == "command":
        oci["Process"]["Args"] = ["/bin/sh"]
    elif change == "uid":
        oci["Process"]["User"]["UID"] = 1000
    elif change == "capabilities":
        oci["Process"]["Capabilities"]["Ambient"] = ["CAP_SYS_ADMIN"]
    elif change == "mount":
        oci["Mounts"][0]["source"] = "/etc/shadow"
    elif change == "linux":
        oci["Linux"]["Devices"] = [{"Path": "/dev/foreign"}]
    elif change == "environment":
        oci["Process"]["Env"].append("LD_PRELOAD=/tmp/foreign.so")
    elif change == "defaults":
        data["request_defaults"]["SetPolicyRequest"] = True
    else:
        oci["Annotations"]["io.kubernetes.cri.container-name"] = "foreign-role"
    import json
    with pytest.raises(M.ContractError, match="^LabGuestPolicyRejected$"):
        compiled(site, (prefix, data))


def opa_query(tmp_path, site, generated, request, query):
    import json, shutil, subprocess
    opa = shutil.which("opa")
    if not opa:
        pytest.skip("OPA is required for executable lab policy tests")
    policy = tmp_path / "lab.rego"
    policy.write_text(compiled(site, generated).replace("__SAW_IDENTITY_JSON__", json.dumps({"owner": "lab", "registration": site["registration"]})))
    input_file = tmp_path / "input.json"
    input_file.write_text(json.dumps(request))
    state_file = tmp_path / "state.json"
    state_file.write_text('{"pstate":{}}')
    result = subprocess.run([opa, "eval", "--format=json", "-d", str(policy), "-d", str(state_file), "-i", str(input_file), query], capture_output=True, text=True, check=True)
    document = json.loads(result.stdout)
    return document["result"][0]["expressions"][0]["value"] if document.get("result") else False


@pytest.mark.parametrize("name,uid,nnp,allowed", [
    ("azure-disk-helper", 0, False, True),
    ("volume-wrapper", 0, True, True),
    ("mount-check", 65534, True, True),
    ("mount-check", 0, True, False),
    ("volume-wrapper", 0, False, False),
    ("foreign-role", 0, False, False),
])
def test_runtime_authority_is_bound_to_role(tmp_path, site, generated, name, uid, nnp, allowed):
    import json
    template = compiled(site, generated)
    encoded = template.split("\n\npolicy_data := ", 1)[1]
    marker = M._attestation_module().IDENTITY_MARKER
    data = json.loads(encoded.replace(marker, "null"))
    expected_name = name if name != "foreign-role" else "mount-check"
    expected = next(c for c in data["containers"]
                    if c["OCI"]["Annotations"].get("io.kubernetes.cri.container-name") == expected_name)
    process = copy.deepcopy(expected["OCI"]["Process"])
    process["User"]["UID"] = uid
    process["NoNewPrivileges"] = nnp
    annotations = {"io.kubernetes.cri-o.ContainerType": "container", "io.katacontainers.pkg.oci.container_type": "pod_container", "io.kubernetes.container.name": name, "io.kubernetes.cri-o.ImageName": site["image"], "io.kubernetes.cri-o.Metadata": json.dumps({"name": name})}
    request = {"OCI": {"Annotations": annotations, "Process": process, "Root": copy.deepcopy(expected["OCI"]["Root"])} }
    assert opa_query(tmp_path, site, generated, request, "data.agent_policy.saw_crio_kind(input.OCI.Annotations)") is allowed


@pytest.mark.parametrize("foreign", [False, True])
def test_runtime_registration_uses_exact_pod_uid(tmp_path, site, generated, foreign):
    request = {"OCI": {"Annotations": {"io.kubernetes.pod.uid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" if foreign else site["podUID"]}}}
    assert opa_query(tmp_path, site, generated, request, "data.agent_policy.saw_storage_lab_identity") is (not foreign)


@pytest.mark.parametrize("name,propagation,allowed", [
    ("azure-disk-helper", "rshared", True),
    ("azure-disk-helper", "", False),
    ("volume-wrapper", "", True),
    ("volume-wrapper", "rshared", False),
    ("mount-check", "rslave", True),
    ("mount-check", "rshared", False),
    ("foreign-role", "rshared", False),
])
def test_propagation_is_limited_to_its_role(tmp_path, site, generated, name, propagation, allowed):
    request = {"OCI": {"Annotations": {"io.kubernetes.cri.container-type": "container", "io.kubernetes.cri.container-name": name}, "Linux": {"RootfsPropagation": propagation}}}
    assert opa_query(tmp_path, site, generated, request, "data.agent_policy.saw_storage_lab_propagation(input.OCI)") is allowed


def test_boolean_fields_reject_numeric_substitutes(site):
    pod = M.build(site)
    pod["spec"]["containers"][0]["securityContext"]["privileged"] = 1
    with pytest.raises(M.ContractError):
        M.validate(pod, site)


@pytest.mark.parametrize("change", [None, "foreign-pod", "foreign-disk", "wrong-mode", "extra-destination"])
def test_direct_mount_source_is_exact(tmp_path, site, generated, change):
    source = "/var/lib/kubelet/pods/" + site["podUID"] + "/volumes/kubernetes.io~csi/" + site["pvName"] + "/mount"
    mount = {"destination": "/work", "source": source, "type_": "bind", "options": ["rbind", "rslave", "rw", "bind"]}
    if change == "foreign-pod":
        mount["source"] = source.replace(site["podUID"], "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    elif change == "foreign-disk":
        mount["source"] = source.replace(site["pvName"], "foreign-disk")
    elif change == "wrong-mode":
        mount["options"][1] = "rshared"
    mounts = [mount, copy.deepcopy(mount)] if change == "extra-destination" else [mount]
    request = {"OCI": {"Annotations": {"io.kubernetes.cri-o.ContainerType": "container", "io.kubernetes.container.name": "mount-check"}, "Mounts": mounts}}
    assert opa_query(tmp_path, site, generated, request, "data.agent_policy.saw_storage_lab_mounts") is (change is None)


@pytest.mark.parametrize("request_name", ["ExecProcessRequest", "SetPolicyRequest", "ReadStreamRequest", "WriteStreamRequest", "GetDiagnosticDataRequest"])
def test_lab_keeps_host_control_and_diagnostics_denied(tmp_path, site, generated, request_name):
    assert opa_query(tmp_path, site, generated, {}, "data.agent_policy." + request_name) is False


def test_contract_source_lock_and_fixture_are_portable():
    import hashlib, yaml
    lock = yaml.safe_load((ROOT / "deploy/confidential/lab-storage/source-lock.yaml").read_text())["guestPolicy"]
    assert lock["contractSHA256"] == hashlib.sha256((ROOT / lock["contractSource"]).read_bytes()).hexdigest()
    assert lock["sharedStorageAdapterSHA256"] == hashlib.sha256((ROOT / lock["sharedStorageAdapter"]).read_bytes()).hexdigest()
    assert lock["canonicalRuntimeAdapterSHA256"] == hashlib.sha256((ROOT / lock["canonicalRuntimeAdapter"]).read_bytes()).hexdigest()
    assert lock["productionEnrollmentEnabled"] is False
    assert lock["liveGuestAccepted"] is False
    import json
    fixture = json.loads((ROOT / "tests/fixtures/confidential/peerpod-lab-generator-data.json").read_text())
    for container in fixture["containers"]:
        annotations = container["OCI"]["Annotations"]
        assert annotations["io.kubernetes.cri.sandbox-namespace"] == "saw-ppvc-probe-0123456789abcdef"
        if annotations["io.kubernetes.cri.container-type"] == "container":
            assert annotations["io.kubernetes.cri.image-name"].startswith("registry.example.test/")


@pytest.fixture
def admitted_case(site):
    context = {"runtimeClass": {"name": site["runtimeClass"], "uid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "handler": "kata-remote", "nodeSelector": {"example.test/confidential": "true"}, "overhead": {"cpu": "250m", "memory": "120Mi"}}, "imagePullSecrets": [{"name": "node-registry-pull"}]}
    pod = M.build(site)
    pod["metadata"].update(uid=site["podUID"], resourceVersion="1", generation=1, creationTimestamp="2026-01-01T00:00:00Z")
    pod["metadata"]["annotations"].update({"openshift.io/scc": "saw-ppvc-" + site["registration"] + "-guest", "security.openshift.io/validated-scc-subject-type": "user", "seccomp.security.alpha.kubernetes.io/pod": "runtime/default", "io.katacontainers.config.hypervisor.default_memory": "1536", "io.katacontainers.config.hypervisor.default_vcpus": "1"})
    spec = pod["spec"]
    spec.update(serviceAccount="storage-guest", dnsPolicy="ClusterFirst", schedulerName="default-scheduler", priority=0, preemptionPolicy="PreemptLowerPriority", imagePullSecrets=context["imagePullSecrets"], overhead=context["runtimeClass"]["overhead"], tolerations=[{"effect": "NoExecute", "key": "node.kubernetes.io/not-ready", "operator": "Exists", "tolerationSeconds": 300}, {"effect": "NoExecute", "key": "node.kubernetes.io/unreachable", "operator": "Exists", "tolerationSeconds": 300}, {"effect": "NoSchedule", "key": "node.kubernetes.io/memory-pressure", "operator": "Exists"}])
    spec["nodeSelector"].update(context["runtimeClass"]["nodeSelector"])
    spec["securityContext"]["seccompProfile"] = {"type": "RuntimeDefault"}
    for i, container in enumerate(spec["containers"]):
        container["resources"] = {"requests": {"kata.peerpods.io/vm": "1"}, "limits": {"kata.peerpods.io/vm": "1"}} if i == 0 else {}
        container.update(terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File")
        for env in container["env"]:
            if "valueFrom" in env:
                env["valueFrom"]["fieldRef"]["apiVersion"] = "v1"
    spec["volumes"][-1]["projected"]["sources"][-1]["downwardAPI"]["items"][0]["fieldRef"]["apiVersion"] = "v1"
    return pod, context


def test_known_admission_keeps_guest_authority(site, admitted_case):
    pod, context = admitted_case
    snapshot = copy.deepcopy(pod)
    normalized = M.admitted_input(pod, site, context)
    assert pod == snapshot
    assert normalized["metadata"]["annotations"]["io.katacontainers.config.hypervisor.default_memory"] == "1536"
    assert normalized["spec"]["containers"][0]["securityContext"] == M.build(site)["spec"]["containers"][0]["securityContext"]
    assert normalized["spec"]["containers"][2]["volumeMounts"] == M.build(site)["spec"]["containers"][2]["volumeMounts"]
    assert normalized["spec"]["containers"][1]["resources"] == {}


@pytest.mark.parametrize("change", ["uid", "gate", "security", "sizing", "quota", "pull-ref", "host-network", "token", "field-api", "selector", "overhead", "unknown"])
def test_admission_rejects_unexpected_changes(site, admitted_case, change):
    pod, context = admitted_case
    if change == "uid": pod["metadata"]["uid"] = context["runtimeClass"]["uid"]
    elif change == "gate": pod["spec"].pop("schedulingGates")
    elif change == "security": pod["spec"]["containers"][2]["securityContext"]["privileged"] = True
    elif change == "sizing": pod["metadata"]["annotations"]["io.katacontainers.config.hypervisor.default_memory"] = "8192"
    elif change == "quota": pod["spec"]["containers"][0]["resources"]["requests"]["kata.peerpods.io/vm"] = "2"
    elif change == "pull-ref": pod["spec"]["imagePullSecrets"] = [{"name": "foreign"}]
    elif change == "host-network": pod["spec"]["hostNetwork"] = True
    elif change == "token": pod["spec"]["volumes"][-1]["projected"]["sources"][0]["serviceAccountToken"]["audience"] = "foreign"
    elif change == "field-api": pod["spec"]["containers"][0]["env"][0]["valueFrom"]["fieldRef"]["apiVersion"] = "v2"
    elif change == "selector": pod["spec"]["nodeSelector"]["kubernetes.io/hostname"] = "foreign-worker"
    elif change == "overhead": pod["spec"]["overhead"] = {"cpu": "1"}
    else: pod["spec"]["unknownSecurityField"] = True
    with pytest.raises(M.ContractError, match="^LabGuestAdmissionRejected$"):
        M.admitted_input(pod, site, context)


def test_admitted_generator_preserves_role_seccomp(site, admitted_case):
    pod, context = admitted_case
    snapshot = copy.deepcopy(pod)
    result = M.generator_input(pod, site, admission_context=context)
    assert pod == snapshot
    assert "seccompProfile" not in result["spec"]["securityContext"]
    assert [c["securityContext"]["seccompProfile"] for c in result["spec"]["containers"]] == [
        {"type": "Unconfined"}, {"type": "RuntimeDefault"}, {"type": "RuntimeDefault"}]
    assert result["spec"]["containers"][0]["resources"]["limits"] == {"kata.peerpods.io/vm": "1"}
    assert result["metadata"]["annotations"]["io.katacontainers.config.hypervisor.default_memory"] == "1536"


def test_public_image_build_metadata_stays_measured(site, generated):
    import json
    prefix, source = generated
    source = copy.deepcopy(source)
    for container in source["containers"][1:]:
        env = container["OCI"]["Process"]["Env"]
        env[:] = [v.replace("OPENSHIFT_BUILD_NAME=lab-helper-1", "OPENSHIFT_BUILD_NAME=lab-helper-2") for v in env]
    policy = compiled(site, (prefix, source))
    assert "OPENSHIFT_BUILD_NAME=lab-helper-2" in policy
    assert "OPENSHIFT_BUILD_NAME=lab-helper-1" not in policy


@pytest.mark.parametrize("change", ["duplicate", "missing", "unsafe", "unknown"])
def test_image_build_metadata_cannot_add_authority(site, generated, change):
    prefix, source = generated
    source = copy.deepcopy(source)
    env = source["containers"][1]["OCI"]["Process"]["Env"]
    if change == "duplicate": env.append("OPENSHIFT_BUILD_NAME=another-build")
    elif change == "missing": env.remove("OPENSHIFT_BUILD_NAMESPACE=lab-build")
    elif change == "unsafe": env[env.index("OPENSHIFT_BUILD_NAME=lab-helper-1")] = "OPENSHIFT_BUILD_NAME=$(id)"
    else: env.append("OPENSHIFT_EXEC_OVERRIDE=/bin/sh")
    with pytest.raises(M.ContractError, match="^LabGuestPolicyRejected$"):
        compiled(site, (prefix, source))


@pytest.mark.parametrize("change", [None, "wrong-key", "duplicate-key", "missing", "hash", "encoding", "compression", "oversize"])
def test_launch_requires_canonical_measured_annotation(site, admitted_case, change):
    import base64, gzip, hashlib
    pod, context = admitted_case
    raw = b'version = "0.1.0"\nalgorithm = "sha256"\n[data]\n'
    expected = hashlib.sha256(raw).hexdigest()
    key = M._attestation_module().ANNOTATION
    annotation = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
    pod["metadata"]["annotations"][key] = annotation
    if change == "wrong-key": pod["metadata"]["annotations"]["io.katacontainers.config.runtime.cc_init_data"] = pod["metadata"]["annotations"].pop(key)
    elif change == "duplicate-key": pod["metadata"]["annotations"]["io.katacontainers.config.runtime.cc_init_data"] = annotation
    elif change == "missing": pod["metadata"]["annotations"].pop(key)
    elif change == "hash": expected = "0" * 64
    elif change == "encoding": pod["metadata"]["annotations"][key] = "not-base64"
    elif change == "compression": pod["metadata"]["annotations"][key] = base64.b64encode(b"not-gzip").decode()
    elif change == "oversize":
        oversized = b"x" * (512 * 1024 + 1)
        expected = hashlib.sha256(oversized).hexdigest()
        pod["metadata"]["annotations"][key] = base64.b64encode(gzip.compress(oversized)).decode()
    before = copy.deepcopy(pod)
    if change is None:
        result = M.launch_input(pod, site, context, expected)
        assert key not in result["metadata"]["annotations"]
        assert pod == before
    else:
        with pytest.raises(M.ContractError, match="^LabInitdataAnnotationRejected$"):
            M.launch_input(pod, site, context, expected)


@pytest.mark.parametrize("kind,value,allowed", [
    ("sandbox", "true", True), ("sandbox", "false", False), ("sandbox", None, False),
    ("container", None, True), ("container", "false", True), ("container", "true", False),
])
def test_lab_privilege_annotation_matches_container_role(tmp_path, site, generated, kind, value, allowed):
    annotations = {"io.kubernetes.cri-o.ContainerType": kind}
    if value is not None:
        annotations["io.kubernetes.cri-o.PrivilegedRuntime"] = value
    assert opa_query(tmp_path, site, generated, {"OCI": {"Annotations": annotations}},
                     "data.agent_policy.saw_storage_lab_privilege_context(input.OCI.Annotations)") is allowed


@pytest.mark.parametrize("privileged", ["true", "false"])
def test_complete_pause_request_checks_lab_privilege(tmp_path, site, generated, privileged):
    import json
    request = json.loads((ROOT / "tests/fixtures/confidential/crio-pause-request.json").read_text())
    request["OCI"]["Version"] = "1.3.0"
    annotations = request["OCI"]["Annotations"]
    annotations.update({"io.kubernetes.pod.name": "storage-mount-lab",
                        "io.kubernetes.pod.namespace": "saw-ppvc-probe-" + site["registration"],
                        "io.kubernetes.pod.uid": site["podUID"],
                        "io.kubernetes.cri-o.Namespace": "saw-ppvc-probe-" + site["registration"],
                        "io.kubernetes.cri-o.KubeName": "storage-mount-lab", "io.kubernetes.cri-o.HostName": "storage-mount-lab",
                        "io.kubernetes.cri-o.PrivilegedRuntime": privileged,
                        "io.kubernetes.cri-o.RuntimeHandler": site["runtimeClass"],
                        "io.kubernetes.cri-o.ImageName": "registry.example.test/infra@sha256:" + "b" * 64,
                        "io.kubernetes.cri-o.Image": "registry.example.test/infra@sha256:" + "b" * 64})
    annotations["io.kubernetes.cri-o.Metadata"] = json.dumps({"name": "storage-mount-lab", "namespace": annotations["io.kubernetes.pod.namespace"], "uid": site["podUID"]})
    annotations["io.kubernetes.cri-o.Labels"] = json.dumps({"io.kubernetes.pod.name": "storage-mount-lab", "io.kubernetes.pod.namespace": annotations["io.kubernetes.pod.namespace"], "io.kubernetes.pod.uid": site["podUID"], "io.kubernetes.container.name": "POD"})
    for storage in request["storages"]:
        if storage["driver"] == "image_guest_pull":
            config = json.loads(storage["driver_options"][0].split("=", 1)[1])
            config["metadata"].update(annotations)
            storage["driver_options"] = ["image_guest_pull=" + json.dumps(config)]
    result = opa_query(tmp_path, site, generated, request, "data.agent_policy.CreateContainerRequest")
    assert bool(isinstance(result, dict) and result.get("allowed")) is (privileged == "true")


@pytest.fixture
def normalized_helpers():
    import json
    return json.loads((ROOT / "tests/fixtures/confidential/peerpod-lab-normalized-requests.json").read_text())


@pytest.mark.parametrize("name", ["azure-disk-helper", "volume-wrapper", "mount-check"])
def test_complete_crio_helper_request_passes_vendor_checks(tmp_path, site, generated, normalized_helpers, name):
    # Captured OCI shapes use only portable public test identities. They pass
    # the entire pinned vendor validator, not just the added lab predicates.
    assert site["podUID"].replace("-", "_") in normalized_helpers[name]["OCI"]["Linux"]["CgroupsPath"]
    result = opa_query(tmp_path, site, generated, normalized_helpers[name],
                       "data.agent_policy.saw_containerd_CreateContainerRequest")
    assert result["allowed"] is True


@pytest.mark.parametrize("name", ["azure-disk-helper", "volume-wrapper"])
@pytest.mark.parametrize("change", ["command", "uid", "capability", "foreign-socket", "socket-driver", "storage-option", "extra-storage"])
def test_complete_helper_rejects_changed_authority(tmp_path, site, generated, normalized_helpers, name, change):
    request = normalized_helpers[name]
    if change == "command":
        request["OCI"]["Process"]["Args"] = ["/bin/sh"]
    elif change == "uid":
        request["OCI"]["Process"]["User"]["UID"] = 1000
    elif change == "capability":
        request["OCI"]["Process"]["Capabilities"]["Ambient"] = ["CAP_SYS_ADMIN"]
    elif change == "foreign-socket":
        # Changing both the mount and storage cannot select another guest.
        request["storages"][1]["mount_point"] = request["storages"][1]["mount_point"].replace("3" * 64, "4" * 64)
        mount = next(m for m in request["OCI"]["Mounts"] if m["destination"] == "/csi")
        mount["source"] = request["storages"][1]["mount_point"]
    elif change == "socket-driver":
        next(m for m in request["OCI"]["Mounts"] if m["destination"] == "/csi")["type_"] = "bind"
    elif change == "storage-option":
        request["storages"][1]["options"].append("mode=0770")
    else:
        request["storages"].append(copy.deepcopy(request["storages"][1]))
    assert opa_query(tmp_path, site, generated, request,
                     "data.agent_policy.saw_containerd_CreateContainerRequest") is False


@pytest.mark.parametrize("name,label,allowed", [
    ("azure-disk-helper", "system_u:object_r:container_file_t:s0:c1,c1023", True),
    ("azure-disk-helper", "system_u:object_r:container_file_t:s0:c1,c1024", False),
    ("azure-disk-helper", "system_u:object_r:container_file_t:s0:c2,c2", False),
    ("azure-disk-helper", "system_u:object_r:container_file_t:s0:c3,c2", False),
    ("azure-disk-helper", "system_u:object_r:foreign_t:s0:c1,c2", False),
    ("volume-wrapper", "system_u:object_r:container_file_t:s0:c1,c2", False),
    ("mount-check", "system_u:object_r:container_file_t:s0:c1,c2", False),
])
def test_mcs_mount_label_is_bounded_and_role_scoped(tmp_path, site, generated, name, label, allowed):
    request = {"OCI": {"Annotations": {"io.kubernetes.cri.container-type": "container",
                "io.kubernetes.cri.container-name": name}, "Linux": {"MountLabel": label}}}
    assert opa_query(tmp_path, site, generated, request,
                     "data.agent_policy.saw_storage_lab_mount_label(input.OCI)") is allowed


def test_compiler_rejects_changed_generated_storage(site, generated):
    prefix, data = generated
    data = copy.deepcopy(data)
    data["containers"][1]["storages"][0]["source"] = "/foreign"
    with pytest.raises(M.ContractError, match="^LabGuestPolicyRejected$"):
        compiled(site, (prefix, data))


@pytest.mark.parametrize("field,value", [("GID", 0), ("AdditionalGids", [0, 65534]), ("AdditionalGids", [65534, 1000])])
def test_complete_application_rejects_undeclared_groups(tmp_path, site, generated, normalized_helpers, field, value):
    request = normalized_helpers["mount-check"]
    request["OCI"]["Process"]["User"][field] = value
    assert opa_query(tmp_path, site, generated, request,
                     "data.agent_policy.saw_containerd_CreateContainerRequest") is False


def test_primary_groups_are_explicit_and_image_groups_are_excluded(site):
    pod = M.build(site)
    assert pod["spec"]["securityContext"]["supplementalGroupsPolicy"] == "Strict"
    assert [c["securityContext"]["runAsGroup"] for c in pod["spec"]["containers"]] == [0, 0, 65534]
    generated = M.generator_input(pod, site)
    assert "supplementalGroupsPolicy" not in generated["spec"]["securityContext"]


def test_compiler_rejects_unknown_generated_group(site, generated):
    prefix, data = generated
    app = next(c for c in data["containers"] if c["OCI"]["Annotations"].get("io.kubernetes.cri.container-name") == "mount-check")
    app["OCI"]["Process"]["User"]["AdditionalGids"].append(1000)
    with pytest.raises(M.ContractError, match="^LabGuestPolicyRejected$"):
        compiled(site, (prefix, data))


@pytest.mark.parametrize("change", ["command", "uid", "gid", "capability", "readonly"])
def test_complete_application_rejects_changed_authority(tmp_path, site, generated, normalized_helpers, change):
    request = normalized_helpers["mount-check"]
    process = request["OCI"]["Process"]
    if change == "command": process["Args"] = ["/bin/sh"]
    elif change == "uid": process["User"]["UID"] = 0
    elif change == "gid": process["User"]["GID"] = 0
    elif change == "capability": process["Capabilities"]["Ambient"] = ["CAP_SYS_ADMIN"]
    else: request["OCI"]["Root"]["Readonly"] = False
    assert opa_query(tmp_path, site, generated, request,
                     "data.agent_policy.saw_containerd_CreateContainerRequest") is False


def test_ownership_gate_is_required_without_extra_mounts(site):
    pod = M.build(site)
    root, wrapper, app = pod["spec"]["containers"]
    assert "--serve-ownership" in root["args"][0]
    assert site["volumeID"] in root["args"][0]
    assert "--ownership-socket=/csi/ownership.sock" in wrapper["args"]
    assert {x["mountPath"] for x in root["volumeMounts"]} == {"/var/lib/kubelet", "/csi", "/tmp"}
    assert {x["mountPath"] for x in app["volumeMounts"]} == {"/work"}
    wrapper["args"].remove("--ownership-socket=/csi/ownership.sock")
    with pytest.raises(M.ContractError):
        M.validate(pod, site)


@pytest.mark.parametrize("value", ["pvc-public-work", "/foreign/path", "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/disks/foreign"])
def test_ownership_disk_input_rejects_foreign_or_partial_identity(site, value):
    site["volumeID"] = value
    with pytest.raises(M.ContractError):
        M.build(site)


def test_persistence_probe_reads_before_any_write(site):
    site["testMode"] = "read-only"
    pod = M.build(site)
    command = pod["spec"]["containers"][2]["args"][0]
    assert command == M.READ_COMMAND
    assert "printf" not in command and ">" not in command
    assert "cat /work/saw-storage-check" in command
    site["testMode"] = "arbitrary-command"
    with pytest.raises(M.ContractError):
        M.build(site)

@pytest.fixture
def three_site(site):
    result = {k: v for k, v in site.items() if k not in {"claimName", "pvName", "volumeID"}}
    result.update(testMode="verify", volumes=[])
    for i, role in enumerate(["work", "gate", "audit"]):
        result["volumes"].append({"role": role, "claimName": "public-" + role, "pvName": "pvc-" + role,
            "claimUID": f"10000000-0000-4000-8000-{i:012d}", "pvUID": f"20000000-0000-4000-8000-{i:012d}",
            "recordUID": f"30000000-0000-4000-8000-{i:012d}",
            "volumeID": "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/disks/pvc-" + role})
    return result


@pytest.fixture
def three_generated(three_site, generated):
    prefix, source = generated
    data = copy.deepcopy(source)
    normalized = M.generator_input(M.build(three_site), three_site)
    declared = {c["name"]: c for c in normalized["spec"]["containers"]}
    for container in data["containers"]:
        oci = container["OCI"]
        name = oci["Annotations"].get("io.kubernetes.cri.container-name")
        if name not in declared:
            continue
        oci["Process"]["Args"] = declared[name]["command"] + declared[name]["args"]
        if name == "mount-check":
            assert oci["Mounts"][-1]["destination"] == "/work"
            oci["Mounts"][-1:] = [{"destination": "/" + v["role"], "source": "$(sfprefix)" + v["role"] + "$", "type_": "bind", "options": ["rbind", "rprivate", "rw"]} for v in M.volume_plan(three_site)]
    return prefix, data


def test_three_volume_contract_binds_roles_uids_and_modes(three_site, three_generated):
    import json
    pod = M.build(three_site)
    assert M.validate(pod, three_site) == pod
    assert [v["readOnly"] for v in M.volume_plan(three_site)] == [False, True, False]
    assert [v["mountPath"] for v in pod["spec"]["containers"][2]["volumeMounts"]] == ["/work", "/gate", "/audit"]
    assert pod["spec"]["volumes"][-1]["name"] == "api-identity"
    assert all(v["recordUID"] in pod["spec"]["containers"][0]["args"][0] for v in three_site["volumes"])
    template = compiled(three_site, three_generated)
    data = json.loads(template.split("\n\npolicy_data := ", 1)[1].replace("__SAW_IDENTITY_JSON__", "null"))
    mounts = data["saw_storage_lab"]["directMounts"]["mount-check"]
    assert [m["options"] for m in mounts] == [["rbind", "rslave", mode, "bind"] for mode in ["rw", "ro", "rw"]]
    assert [m["source"].split("/")[-2] for m in mounts] == [v["pvName"] for v in three_site["volumes"]]


@pytest.mark.parametrize("change", ["missing", "extra", "role", "duplicate-uid", "duplicate-pv", "foreign-group", "foreign-id", "unknown-field"])
def test_three_volume_inputs_reject_unknown_or_repeated_identities(three_site, change):
    value = copy.deepcopy(three_site)
    if change == "missing": value["volumes"].pop()
    elif change == "extra": value["volumes"].append(copy.deepcopy(value["volumes"][0]))
    elif change == "role": value["volumes"][1]["role"] = "work"
    elif change == "duplicate-uid": value["volumes"][1]["pvUID"] = value["volumes"][0]["pvUID"]
    elif change == "duplicate-pv": value["volumes"][1]["pvName"] = value["volumes"][0]["pvName"]
    elif change == "foreign-group": value["volumes"][1]["volumeID"] = value["volumes"][1]["volumeID"].replace("lab-rg", "foreign-rg")
    elif change == "foreign-id": value["volumes"][1]["volumeID"] = "private-input"
    else: value["volumes"][1]["api_key"] = "private-input"
    with pytest.raises(M.ContractError, match="^LabThreeVolumeContractRejected$"):
        M.build(value)


@pytest.mark.parametrize("change", ["valid", "gate-writable", "foreign-path", "missing-audit", "extra-mount"])
def test_three_volume_policy_requires_each_exact_mount(tmp_path, three_site, three_generated, change):
    import json
    template = compiled(three_site, three_generated)
    data = json.loads(template.split("\n\npolicy_data := ", 1)[1].replace("__SAW_IDENTITY_JSON__", "null"))
    mounts = copy.deepcopy(data["saw_storage_lab"]["directMounts"]["mount-check"])
    if change == "gate-writable": mounts[1]["options"][2] = "rw"
    elif change == "foreign-path": mounts[1]["source"] = "/foreign"
    elif change == "missing-audit": mounts.pop()
    elif change == "extra-mount": mounts.append(copy.deepcopy(mounts[0]))
    request = {"OCI": {"Annotations": {"io.kubernetes.cri-o.ContainerType": "container", "io.kubernetes.container.name": "mount-check"}, "Mounts": mounts}}
    assert opa_query(tmp_path, three_site, three_generated, request, "data.agent_policy.saw_storage_lab_mounts") is (change == "valid")


def test_three_volume_seed_requires_all_three_writable(three_site):
    three_site["testMode"] = "seed"
    pod = M.build(three_site)
    assert not any(v["readOnly"] for v in M.volume_plan(three_site))
    assert all(not v.get("readOnly", False) for v in pod["spec"]["containers"][2]["volumeMounts"])


def test_three_volume_parser_adapter_preserves_readonly_authority(three_site):
    pod = M.build(three_site)
    normalized = M.generator_input(pod, three_site)
    gate = next(v for v in pod["spec"]["volumes"] if v["name"] == "gate")
    parsed_gate = next(v for v in normalized["spec"]["volumes"] if v["name"] == "gate")
    assert gate["persistentVolumeClaim"]["readOnly"] is True
    assert "readOnly" not in parsed_gate["persistentVolumeClaim"]
    assert normalized["spec"]["containers"][2]["volumeMounts"][1]["readOnly"] is True
    assert '"readOnly":true' in normalized["spec"]["containers"][1]["args"][-1]
    assert M.validate(pod, three_site) == pod


def test_known_generator_rw_gate_artifact_is_tightened(three_site, three_generated):
    import json
    _, raw = three_generated
    app = next(c for c in raw["containers"] if c["OCI"]["Annotations"].get("io.kubernetes.cri.container-name") == "mount-check")
    assert next(m for m in app["OCI"]["Mounts"] if m["destination"] == "/gate")["options"] == ["rbind", "rprivate", "rw"]
    policy = compiled(three_site, three_generated)
    data = json.loads(policy.split("\n\npolicy_data := ", 1)[1].replace("__SAW_IDENTITY_JSON__", "null"))
    gate = next(m for m in data["saw_storage_lab"]["directMounts"]["mount-check"] if m["destination"] == "/gate")
    assert gate["options"] == ["rbind", "rslave", "ro", "bind"]
    assert next(m for m in app["OCI"]["Mounts"] if m["destination"] == "/gate")["options"][2] == "rw"


def test_replacement_pod_cannot_reuse_measured_three_volume_identity(
    tmp_path, three_site, three_generated
):
    replacement_uid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    request = {"OCI": {"Annotations": {"io.kubernetes.pod.uid": replacement_uid}}}
    assert opa_query(
        tmp_path, three_site, three_generated, request,
        "data.agent_policy.saw_storage_lab_identity",
    ) is False
    request["OCI"]["Annotations"]["io.kubernetes.pod.uid"] = three_site["podUID"]
    assert opa_query(
        tmp_path, three_site, three_generated, request,
        "data.agent_policy.saw_storage_lab_identity",
    ) is True


def test_replacement_pod_cannot_reuse_measured_three_volume_mounts(
    tmp_path, three_site, three_generated
):
    import json

    template = compiled(three_site, three_generated)
    data = json.loads(template.split("\n\npolicy_data := ", 1)[1].replace("__SAW_IDENTITY_JSON__", "null"))
    mounts = data["saw_storage_lab"]["directMounts"]["mount-check"]
    request = {"OCI": {"Annotations": {
        "io.kubernetes.cri-o.ContainerType": "container",
        "io.kubernetes.container.name": "mount-check",
    }, "Mounts": copy.deepcopy(mounts)}}
    assert opa_query(
        tmp_path, three_site, three_generated, request,
        "data.agent_policy.saw_storage_lab_mounts",
    ) is True
    for mount in request["OCI"]["Mounts"]:
        mount["source"] = mount["source"].replace(
            three_site["podUID"], "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        )
    assert opa_query(
        tmp_path, three_site, three_generated, request,
        "data.agent_policy.saw_storage_lab_mounts",
    ) is False


def test_replacement_requires_fresh_generator_environment(three_site, three_generated):
    replacement = dict(three_site, podUID="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    # Identical registration and disk approvals do not authorize a new Pod UID.
    assert M.volume_plan(replacement) == M.volume_plan(three_site)
    original = M.generator_input(M.build(three_site), three_site)
    renewed = M.generator_input(M.build(replacement), replacement)
    for name in ["azure-disk-helper", "volume-wrapper"]:
        old = next(c for c in original["spec"]["containers"] if c["name"] == name)
        new = next(c for c in renewed["spec"]["containers"] if c["name"] == name)
        assert next(e["value"] for e in old["env"] if e["name"] == "POD_UID") == three_site["podUID"]
        assert next(e["value"] for e in new["env"] if e["name"] == "POD_UID") == replacement["podUID"]
    with pytest.raises(M.ContractError, match="^LabGuestPolicyRejected$"):
        compiled(replacement, three_generated)


def test_fresh_pod_policy_changes_measurement_with_same_disks(three_site, three_generated):
    import hashlib
    import json

    old = compiled(three_site, three_generated)
    replacement = dict(three_site, podUID="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    prefix, data = three_generated
    # Model the generator's resolved downward-API values for the new Pod.
    fresh_data = json.loads(json.dumps(data).replace(three_site["podUID"], replacement["podUID"]))
    new = compiled(replacement, (prefix, fresh_data))
    assert hashlib.sha256(old.encode()).digest() != hashlib.sha256(new.encode()).digest()
    old_data = json.loads(old.split("\n\npolicy_data := ", 1)[1].replace("__SAW_IDENTITY_JSON__", "null"))
    new_data = json.loads(new.split("\n\npolicy_data := ", 1)[1].replace("__SAW_IDENTITY_JSON__", "null"))
    assert old_data["saw_identity"] == new_data["saw_identity"]
    assert new_data["saw_storage_lab"]["podUID"] == replacement["podUID"]
    for mount, value in zip(new_data["saw_storage_lab"]["directMounts"]["mount-check"], replacement["volumes"]):
        assert mount["source"] == (
            "/var/lib/kubelet/pods/" + replacement["podUID"]
            + "/volumes/kubernetes.io~csi/" + value["pvName"] + "/mount"
        )
