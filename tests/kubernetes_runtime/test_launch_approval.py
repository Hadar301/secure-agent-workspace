"""Administrator approval binds one admitted Pod and exact public dependencies."""
import base64
import copy
import gzip
import os
from datetime import datetime, timezone

import pytest

from saw_kubernetes import attestation as a, launch_approval as m, launch_authority as authority

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
UID = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"


@pytest.fixture
def inputs():
    ns = {"kind": "Namespace", "metadata": {"name": "saw-alice", "uid": UID}}
    runtime = {"kind": "RuntimeClass", "metadata": {"name": "kata-remote", "uid": UID}, "handler": "kata-remote"}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "namespace": "saw-alice", "name": "notebook", "uid": UID, "resourceVersion": "1",
        "annotations": {a.ANNOTATION: base64.b64encode(gzip.compress(b"reviewed-initdata")).decode()}},
        "spec": {"runtimeClassName": "kata-remote", "activeDeadlineSeconds": 300,
                 "schedulingGates": [{"name": "openshell.ai/bootstrap"}, {"name": m.GATE}],
                 "containers": [{"name": "agent", "image": "example.test/agent@sha256:" + "a" * 64}]}}
    return pod, ns, runtime


@pytest.fixture
def approved(inputs):
    objects, references = {}, {}
    for name in ["trustee", "resourcePolicy", "referenceValues"]:
        deployment = name == "trustee"
        path = ("/apis/apps/v1/namespaces/trustee/deployments/kbs" if deployment
                else "/api/v1/namespaces/trustee/configmaps/" + name.lower())
        field = "spec" if deployment else "data"
        obj = {"metadata": {"uid": UID, "generation": 1}, field: {"replicas": 1} if deployment else {"reviewed": name}}
        if deployment:
            obj["status"] = {"observedGeneration": 1, "readyReplicas": 1, "updatedReplicas": 1, "availableReplicas": 1}
        objects[path] = obj
        references[name] = {"path": path, "uid": UID, "sha256": a.digest(obj[field])}
    receipt = {"schemaVersion": 1, "request": m.capture(*inputs, "a" * 64),
               "checkedAt": "2026-01-01T00:00:00Z", "expiresAt": "2026-01-01T00:05:00Z",
               "checks": {k: True for k in m.CHECKS}, "references": references,
               "azureUserDataBudget": m.azure_userdata_budget(inputs[0]["metadata"]["annotations"][a.ANNOTATION])}
    return receipt, objects


def release(inputs, approved, **kwargs):
    receipt, objects = approved
    return m.release_patch(*inputs, "a" * 64, receipt, a.digest(receipt), objects.__getitem__, now=NOW, **kwargs)


def test_release_removes_only_the_approved_gate(inputs, approved):
    original = copy.deepcopy(inputs)
    patch = release(inputs, approved)
    assert inputs == original
    assert patch[-1] == {"op": "remove", "path": "/spec/schedulingGates/1"}
    assert patch[:2] == [{"op": "test", "path": "/metadata/uid", "value": UID},
                         {"op": "test", "path": "/metadata/resourceVersion", "value": "1"}]


def test_schema3_launch_uses_bounded_azure_userdata_budget(inputs):
    budget = m.azure_userdata_budget(inputs[0]["metadata"]["annotations"][a.ANNOTATION])
    assert budget["base64UserDataBytesMax"] <= budget["limitBytes"]
    assert budget["platformBoundsVerified"] is False
    assert budget["launchApprovalGranted"] is False
    assert m.AZURE_BUDGET_CHECK in m.CHECKS


def test_oversized_schema3_initdata_stays_gated(inputs, approved, monkeypatch):
    pod, _, _ = inputs
    oversized = base64.b64encode(gzip.compress(os.urandom(40_000), mtime=0)).decode()
    pod["metadata"]["annotations"][a.ANNOTATION] = oversized
    receipt, objects = approved
    monkeypatch.setattr(m, "capture", lambda *args, **kwargs: receipt["request"])
    receipt["checks"] = {key: True for key in m.CHECKS}
    receipt["azureUserDataBudget"] = {}
    with pytest.raises(m.LaunchError, match="^ConfidentialAzureUserDataTooLarge$"):
        m.release_patch(*inputs, "a" * 64, receipt, a.digest(receipt), objects.__getitem__, now=NOW)
    assert any(gate["name"] == m.GATE for gate in pod["spec"]["schedulingGates"])


@pytest.mark.parametrize("change", ["pod", "namespace", "class", "placement", "command", "annotation", "mount"])
def test_changed_instance_or_authority_stays_gated(inputs, approved, change):
    pod, ns, runtime = inputs
    if change == "pod": pod["metadata"]["uid"] = OTHER
    elif change == "namespace": ns["metadata"]["uid"] = OTHER
    elif change == "class": runtime["metadata"]["uid"] = OTHER
    elif change == "placement": runtime["scheduling"] = {"nodeSelector": {"foreign": "true"}}
    elif change == "command": pod["spec"]["containers"][0]["command"] = ["foreign-command"]
    elif change == "annotation": pod["metadata"]["annotations"]["unreviewed"] = "input-value-must-stay-private"
    else: pod["spec"]["volumes"] = [{"hostPath": {"path": "/"}}]
    with pytest.raises(m.LaunchError, match="^ConfidentialLaunchInputsChanged$"):
        release(inputs, approved)


@pytest.mark.parametrize("change", ["no-gate", "unknown-gate", "scheduled", "deleting", "unbounded", "plain-kata", "bad-initdata"])
def test_capture_requires_a_bounded_confidential_reservation(inputs, change):
    pod, _, runtime = inputs
    if change == "no-gate": pod["spec"]["schedulingGates"] = []
    elif change == "unknown-gate": pod["spec"]["schedulingGates"].append({"name": "foreign"})
    elif change == "scheduled": pod["spec"]["nodeName"] = "worker"
    elif change == "deleting": pod["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    elif change == "unbounded": pod["spec"]["activeDeadlineSeconds"] = 301
    elif change == "plain-kata": runtime["handler"] = "kata"
    else: pod["metadata"]["annotations"][a.ANNOTATION] = "invalid"
    with pytest.raises(m.LaunchError, match="^ConfidentialLaunchReservationRejected$"):
        m.capture(*inputs, "a" * 64)


@pytest.mark.parametrize("name", ["trustee", "resourcePolicy", "referenceValues"])
def test_changed_public_reference_denies_release(inputs, approved, name):
    receipt, objects = approved
    objects[receipt["references"][name]["path"]]["metadata"]["uid"] = OTHER
    with pytest.raises(m.LaunchError, match="^ConfidentialLaunchApprovalRejected$"):
        release(inputs, approved)


def test_trustee_must_acknowledge_the_current_generation(inputs, approved):
    receipt, objects = approved
    objects[receipt["references"]["trustee"]["path"]]["status"]["observedGeneration"] = 0
    with pytest.raises(m.LaunchError):
        release(inputs, approved)


def test_api_bookkeeping_does_not_invalidate_approval(inputs, approved):
    inputs[0]["metadata"].update(resourceVersion="2", generation=2, managedFields=[{}])
    assert release(inputs, approved)[1]["value"] == "2"


@pytest.mark.parametrize("change", ["expired", "future", "too-long", "incomplete", "secret-path", "unapproved"])
def test_approval_is_fresh_complete_and_explicit(inputs, approved, change):
    receipt, objects = approved
    approved_hash = a.digest(receipt)
    if change == "expired": receipt["expiresAt"] = "2026-01-01T00:00:00Z"
    elif change == "future": receipt["checkedAt"] = "2026-01-01T00:00:01Z"
    elif change == "too-long": receipt["expiresAt"] = "2026-01-01T00:11:00Z"
    elif change == "incomplete": receipt["checks"]["previousInstanceRevoked"] = False
    elif change == "secret-path": receipt["references"]["resourcePolicy"]["path"] = "/api/v1/namespaces/trustee/secrets/never-read"
    else: approved_hash = "b" * 64
    if change != "unapproved": approved_hash = a.digest(receipt)
    calls = []
    def read(path):
        assert "/secrets/" not in path
        calls.append(path)
        return objects[path]
    with pytest.raises(m.LaunchError) as error:
        m.release_patch(*inputs, "a" * 64, receipt, approved_hash, read, now=NOW)
    assert "never-read" not in str(error.value)


def test_staging_retains_every_gate_and_other_annotation(inputs):
    pod, namespace, runtime = inputs
    pod["metadata"]["annotations"] = {"public": "reviewed"}
    original = copy.deepcopy(pod)
    encoded = base64.b64encode(gzip.compress(b"new-reviewed-initdata")).decode()
    patch, request = m.stage_patch(
        *inputs, "a" * 64, encoded, UID, m.pod_digest(pod))
    assert inputs[0] == original
    assert patch[-1]["path"] == "/metadata/annotations"
    assert patch[-1]["value"]["public"] == "reviewed"
    assert patch[-1]["value"][a.ANNOTATION] == encoded
    assert all(op["op"] != "remove" for op in patch)
    assert request["pod"]["uid"] == UID


@pytest.mark.parametrize("change", ["uid", "spec", "invalid-initdata"])
def test_staging_rejects_replaced_or_changed_reservation(inputs, change):
    pod = inputs[0]
    digest = m.pod_digest(pod)
    encoded = pod["metadata"]["annotations"][a.ANNOTATION]
    if change == "uid": pod["metadata"]["uid"] = OTHER
    elif change == "spec": pod["spec"]["activeDeadlineSeconds"] = 299
    else: encoded = "invalid"
    with pytest.raises(m.LaunchError):
        m.stage_patch(*inputs, "a" * 64, encoded, UID, digest)


def test_reservation_keeps_the_administrator_manifest(inputs):
    manifest = copy.deepcopy(inputs[0])
    del manifest["metadata"]["uid"]
    del manifest["metadata"]["resourceVersion"]
    del manifest["metadata"]["annotations"][a.ANNOTATION]
    assert m.reservation_manifest(manifest, inputs[1], inputs[2], "a" * 64) == manifest
    assert "uid" not in manifest["metadata"]
    assert a.ANNOTATION not in manifest["metadata"]["annotations"]


def test_reservation_rejects_existing_server_identity(inputs):
    with pytest.raises(m.LaunchError):
        m.reservation_manifest(*inputs, "a" * 64)


@pytest.fixture
def cli(monkeypatch, inputs, approved):
    import importlib.util
    import json
    from pathlib import Path
    from types import SimpleNamespace

    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("launch_cli", root / "scripts/saw-confidential-launch.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    receipt, references = approved
    pod, namespace, runtime = inputs
    objects = {**references,
               "/api/v1/namespaces/saw-alice/pods/notebook": pod,
               "/api/v1/namespaces/saw-alice": namespace,
               "/apis/node.k8s.io/v1/runtimeclasses/kata-remote": runtime}
    calls = []
    hook = {"afterDryRun": lambda: None, "mutatePreview": lambda p: None}
    def run(argv, input=None, **kwargs):
        assert kwargs["capture_output"] is True and kwargs["timeout"] == 30
        command = argv[3:]
        calls.append(copy.deepcopy(command))
        if command[:2] == ["get", "--raw"]:
            assert "/secrets/" not in command[2]
            result = objects[command[2]]
        elif command[0] == "create":
            result = json.loads(input)
            result["metadata"].update(uid=UID, resourceVersion="new-reservation")
            if "--dry-run=server" in command:
                hook["mutatePreview"](result)
            else:
                pod.clear()
                pod.update(copy.deepcopy(result))
        elif command[0] == "patch":
            assert "--patch-file=/dev/stdin" in command
            result = copy.deepcopy(pod)
            for op in json.loads(input):
                keys = op["path"].strip("/").split("/")
                parent = result
                for key in keys[:-1]:
                    parent = parent[key]
                key = keys[-1]
                if op["op"] == "test":
                    assert parent[key] == op["value"]
                elif op["op"] == "remove":
                    del parent[int(key)]
                else:
                    parent[key] = op["value"]
            if "--dry-run=server" in command:
                hook["mutatePreview"](result)
                hook["afterDryRun"]()
            else:
                pod.clear()
                pod.update(copy.deepcopy(result))
        else:
            pytest.fail("Unexpected CLI mutation")
        return SimpleNamespace(returncode=0, stdout=json.dumps(result))
    original = m.release_patch
    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.launch, "release_patch", lambda *args, **kwargs: original(*args, **kwargs, now=NOW))
    return module, calls, hook


def release_args(tmp_path, approved):
    import json
    receipt, _ = approved
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(receipt))
    return ["release", "--context", "lab-context", "--namespace", "saw-alice", "--pod", "notebook",
            "--boundary-sha256", "a" * 64, "--approval", str(path), "--approved-sha256", a.digest(receipt)]


def test_cli_release_checks_again_after_dry_run(cli, tmp_path, approved, inputs, capsys):
    module, calls, _ = cli
    assert module.main(release_args(tmp_path, approved)) == 0
    assert [g["name"] for g in inputs[0]["spec"]["schedulingGates"]] == ["openshell.ai/bootstrap"]
    patches = [c for c in calls if c[0] == "patch"]
    assert len(patches) == 2 and "--dry-run=server" in patches[0] and "--dry-run=server" not in patches[1]
    assert "ConfidentialLaunchGateReleased" in capsys.readouterr().out


@pytest.mark.parametrize("change", ["replacement", "admission"])
def test_cli_rejects_changes_before_persistent_release(cli, tmp_path, approved, inputs, change, capsys):
    module, calls, hooks = cli
    if change == "replacement":
        hooks["afterDryRun"] = lambda: inputs[0]["metadata"].update(uid=OTHER)
    else:
        hooks["mutatePreview"] = lambda p: p["metadata"]["annotations"].update(unapproved="private-input")
    assert module.main(release_args(tmp_path, approved)) == 1
    assert len([c for c in calls if c[0] == "patch"]) == 1
    assert any(g["name"] == m.GATE for g in inputs[0]["spec"]["schedulingGates"])
    assert "private-input" not in capsys.readouterr().err


def test_dependency_error_is_safe_and_does_not_release(inputs, approved):
    receipt, _ = approved
    def unavailable(path):
        raise RuntimeError("private upstream response")
    with pytest.raises(m.LaunchError, match="^ConfidentialLaunchDependencyUnavailable$"):
        m.release_patch(*inputs, "a" * 64, receipt, a.digest(receipt), unavailable, now=NOW)


def test_cli_reserve_creates_only_a_gated_pod(cli, tmp_path, inputs, capsys):
    import json
    module, calls, _ = cli
    manifest = copy.deepcopy(inputs[0])
    del manifest["metadata"]["uid"]
    del manifest["metadata"]["resourceVersion"]
    del manifest["metadata"]["annotations"][a.ANNOTATION]
    path = tmp_path / "reservation.json"
    path.write_text(json.dumps(manifest))
    assert module.main(["reserve", "--context", "lab-context", "--namespace", "saw-alice", "--pod", "notebook",
                        "--boundary-sha256", "a" * 64, "--manifest", str(path)]) == 0
    creates = [c for c in calls if c[0] == "create"]
    assert len(creates) == 2 and "--dry-run=server" in creates[0]
    assert any(g["name"] == m.GATE for g in inputs[0]["spec"]["schedulingGates"])
    assert "ConfidentialLaunchReserved" in capsys.readouterr().out


def test_cli_stage_outputs_request_without_releasing_gate(cli, tmp_path, inputs, capsys):
    import json
    module, calls, _ = cli
    pod = inputs[0]
    encoded = base64.b64encode(gzip.compress(b"new-reviewed-launch-data")).decode()
    path = tmp_path / "annotation.txt"
    path.write_text(encoded)
    digest = m.pod_digest(pod)
    assert module.main(["stage", "--context", "lab-context", "--namespace", "saw-alice", "--pod", "notebook",
                        "--boundary-sha256", "a" * 64, "--pod-uid", UID, "--pod-sha256", digest,
                        "--initdata-annotation", str(path)]) == 0
    output = capsys.readouterr().out
    assert encoded not in output
    assert json.loads(output)["pod"]["sha256"] == m.pod_digest(pod)
    assert pod["metadata"]["annotations"][a.ANNOTATION] == encoded
    assert any(g["name"] == m.GATE for g in pod["spec"]["schedulingGates"])
    assert len([c for c in calls if c[0] == "patch"]) == 2


def test_workspace_reservation_has_no_implicit_lifetime_limit(inputs):
    del inputs[0]["spec"]["activeDeadlineSeconds"]
    assert m.capture(*inputs, "a" * 64)["pod"]["uid"] == UID
    assert "activeDeadlineSeconds" not in inputs[0]["spec"]


@pytest.fixture
def instance(inputs, approved):
    receipt, objects = copy.deepcopy(approved)
    pod, ns, runtime = inputs
    config = {'schemaVersion': 1, 'namespace': copy.deepcopy(ns['metadata']),
        'configMap': {'name': 'saw-confidential-launch-approvals', 'uid': '33333333-3333-4333-8333-333333333333'},
        'registration': '0123456789abcdef', 'slot': 'default--notebook', 'approvalUsers': ['admin@example.test']}
    pod['metadata']['labels'] = {'openshell.ai/boundary-role': 'workload'}
    pod['metadata']['ownerReferences'] = [{'name': config['slot'], 'kind': 'Sandbox',
        'apiVersion': 'agents.x-k8s.io/v1beta1', 'uid': '44444444-4444-4444-8444-444444444444'}]
    request = m.capture(*inputs, 'a' * 64, authority=config)
    receipt['request'] = request
    review_sha = a.digest(receipt)
    objects['/api/v1/namespaces/' + ns['metadata']['name']] = copy.deepcopy(ns)
    assert m.verify_review(*inputs, 'a' * 64, receipt, review_sha, objects.__getitem__,
                                now=NOW, authority=config, measurement_only=True) == request
    obj = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'namespace': ns['metadata']['name'],
        'name': config['configMap']['name'], 'uid': config['configMap']['uid'], 'resourceVersion': '1'}, 'data': {}}
    encoded = pod['metadata']['annotations'][a.ANNOTATION]
    patch = authority.publish_patch(obj, config, 'a' * 64, request, encoded, 'workload', review_sha)
    obj['data'] = patch[-1]['value']
    path = '/api/v1/namespaces/' + ns['metadata']['name'] + '/configmaps/' + config['configMap']['name']
    objects[path] = obj
    final = copy.deepcopy(receipt)
    final['references']['instanceApproval'] = {'path': path, 'uid': obj['metadata']['uid'],
        'sha256': a.digest(obj['data']), 'reviewSHA256': review_sha}
    return config, final, objects, path


def test_release_requires_final_receipt_with_exact_instance_record(inputs, instance):
    config, final, objects, _ = instance
    patch = m.release_patch(*inputs, 'a' * 64, final, a.digest(final), objects.__getitem__, now=NOW, authority=config)
    assert patch[-1] == {'op': 'remove', 'path': '/spec/schedulingGates/1'}
    assert a.digest(final) != final['references']['instanceApproval']['reviewSHA256']


@pytest.mark.parametrize('change', ['missing-ref', 'replaced-authority', 'revoked', 'namespace', 'role', 'review'])
def test_changed_instance_authority_blocks_final_release(inputs, instance, change):
    config, final, objects, path = instance
    if change == 'missing-ref': final['references'].pop('instanceApproval')
    elif change == 'replaced-authority': objects[path]['metadata']['uid'] = '55555555-5555-4555-8555-555555555555'
    elif change == 'revoked': objects[path]['data'] = {k:v for k,v in objects[path]['data'].items() if not k.startswith('pod.')}
    elif change == 'namespace': inputs[1]['metadata']['uid'] = '55555555-5555-4555-8555-555555555555'
    elif change == 'role': inputs[0]['metadata']['labels']['openshell.ai/boundary-role'] = 'supervisor'
    else: final['references']['instanceApproval']['reviewSHA256'] = 'c' * 64
    with pytest.raises(m.LaunchError):
        m.release_patch(*inputs, 'a' * 64, final, a.digest(final), objects.__getitem__, now=NOW, authority=config)


def test_measurement_review_cannot_release_an_instance_without_public_approval(inputs, instance):
    config, final, objects, _ = instance
    measurement = copy.deepcopy(final)
    measurement['references'].pop('instanceApproval')
    # The measurement-only validator returns a request, never a gate patch.
    assert m.verify_review(*inputs, 'a' * 64, measurement, a.digest(measurement), objects.__getitem__,
                                now=NOW, authority=config, measurement_only=True) == measurement['request']
    with pytest.raises(m.LaunchError):
        m.release_patch(*inputs, 'a' * 64, measurement, a.digest(measurement), objects.__getitem__, now=NOW, authority=config)


def test_reservation_snapshot_cannot_be_used_as_a_measurement_or_release(inputs, approved):
    pod, namespace, runtime = inputs
    del pod['metadata']['annotations'][a.ANNOTATION]
    snapshot = m.reservation_request(pod, namespace, runtime, 'a' * 64)
    assert snapshot['initdataPending'] is True
    assert 'initdataSHA256' not in snapshot
    assert snapshot['pod']['sha256'] == m.pod_digest(pod)
    with pytest.raises(m.LaunchError, match='^ConfidentialLaunchReservationRejected$'):
        m.capture(pod, namespace, runtime, 'a' * 64)
    receipt, objects = approved
    receipt['request'] = snapshot
    with pytest.raises(m.LaunchError, match='^ConfidentialLaunchReservationRejected$'):
        m.release_patch(pod, namespace, runtime, 'a' * 64, receipt, a.digest(receipt), objects.__getitem__, now=NOW)
    assert pod['spec']['schedulingGates'][-1] == {'name': m.GATE}


def test_reservation_snapshot_refuses_existing_initdata(inputs):
    with pytest.raises(m.LaunchError, match='^ConfidentialReservationHasInitdata$'):
        m.reservation_request(*inputs, 'a' * 64)
