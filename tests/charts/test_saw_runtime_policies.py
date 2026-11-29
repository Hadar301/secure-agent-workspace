"""Offline guardrails for native runtime policies; no cluster/CEL/CNI claim.

Helm rejects unsafe/missing inputs. The packet cases exercise the rendered
ordered ANP rules, including ports and peer scope, against a small reference
interpreter. Kubernetes CEL type checking and live OVN enforcement remain
required integration tests described in the chart README.
"""

import ipaddress
import shutil
from pathlib import Path

import pytest
import yaml
from helm_cache import run_helm

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts/saw-runtime-policies"
HELM = shutil.which("helm")
APIS = (
    "policy.networking.k8s.io/v1alpha1/AdminNetworkPolicy",
    "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy",
)
pytestmark = [pytest.mark.ci_external, pytest.mark.skipif(not HELM, reason="helm is not installed")]


def helm_template(*args, enabled=True, apis=APIS):
    command = [HELM, "template", "runtime-test", str(CHART)]
    if enabled:
        command += ["-f", str(CHART / "tests/container-values.yaml")]
    for api in apis:
        command += ["--api-versions", api]
    return run_helm(command + list(args), capture_output=True, text=True)


def render(*args, **kwargs):
    result = helm_template(*args, **kwargs)
    assert result.returncode == 0, result.stderr
    return {doc["kind"]: doc for doc in yaml.safe_load_all(result.stdout) if doc}


def rejected(tmp_path, values, message=None):
    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(values))
    result = helm_template("-f", str(path))
    assert result.returncode != 0, values
    if message:
        assert message in result.stderr, result.stderr


def test_disabled_chart_requires_no_apis_and_creates_nothing():
    assert render(enabled=False, apis=()) == {}


@pytest.mark.parametrize("api", APIS)
def test_missing_native_api_fails_before_render(api):
    result = helm_template(apis=tuple(candidate for candidate in APIS if candidate != api))
    assert result.returncode != 0
    assert "API is required" in result.stderr


def test_only_native_policies_with_exact_namespace_and_supervisor_scope():
    docs = render()
    assert set(docs) == {"AdminNetworkPolicy", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}
    anp, vap, binding = (docs[kind] for kind in (
        "AdminNetworkPolicy", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"))
    ns = {"matchLabels": {"kubernetes.io/metadata.name": "saw-alice"}}
    assert anp["spec"]["subject"] == {"pods": {
        "namespaceSelector": ns,
        "podSelector": {"matchLabels": {
            "openshell.ai/boundary-role": "supervisor",
            "openshell.ai/gateway-id": "saw-alice-gateway"}},
    }}
    assert "ingress" not in anp["spec"]
    assert anp["spec"]["priority"] == 70
    assert vap["spec"]["failurePolicy"] == "Fail"
    assert vap["spec"]["matchConstraints"]["namespaceSelector"] == ns
    assert vap["spec"]["matchConstraints"]["resourceRules"] == [{
        "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["pods"]}]
    assert binding["spec"]["matchResources"]["namespaceSelector"] == ns
    assert binding["spec"]["policyName"] == vap["metadata"]["name"]
    assert binding["spec"]["validationActions"] == ["Deny"]
    for kind, doc in docs.items():
        assert "namespace" not in doc["metadata"]
        assert doc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"] == "Prune=false"
        assert int(doc["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"]) < 0
        assert not any(key in doc["spec"] for key in ["mutate", "mutations", "generate"]), kind


def test_approved_traffic_passes_to_stock_network_policy_and_everything_else_denied():
    rules = render()["AdminNetworkPolicy"]["spec"]["egress"]
    assert all(rule["action"] == "Pass" and rule["ports"] for rule in rules[:-1])
    assert rules[-1] == {"name": "deny-other-egress", "action": "Deny",
                         "to": [{"networks": ["0.0.0.0/0", "::/0"]}]}
    assert all(rule["action"] != "Allow" for rule in rules)


def label_match(selector, labels):
    # Fixtures intentionally use exact matchLabels. This is a test interpreter,
    # not an implementation of the full Kubernetes LabelSelector language.
    assert set(selector) == {"matchLabels"}
    return all(labels.get(key) == value for key, value in selector["matchLabels"].items())


def peer_match(peer, ip, namespace, labels):
    if "networks" in peer:
        return any(ipaddress.ip_address(ip) in ipaddress.ip_network(cidr) for cidr in peer["networks"])
    ns = {"kubernetes.io/metadata.name": namespace}
    if "namespaces" in peer:
        return label_match(peer["namespaces"], ns)
    return (label_match(peer["pods"]["namespaceSelector"], ns)
            and label_match(peer["pods"]["podSelector"], labels))


def packet_action(anp, *, ip, namespace="outside", labels=None, port=443, protocol="TCP"):
    for rule in anp["spec"]["egress"]:
        if "ports" in rule and not any(
            entry["portNumber"] == {"port": port, "protocol": protocol} for entry in rule["ports"]
        ):
            continue
        if any(peer_match(peer, ip, namespace, labels or {}) for peer in rule["to"]):
            return rule["action"]
    return None


@pytest.mark.parametrize("packet,expected", [
    ({"ip": "192.0.2.10"}, "Pass"),
    ({"ip": "2001:db8::10"}, "Pass"),
    ({"ip": "192.0.2.10", "port": 22}, "Deny"),
    ({"ip": "192.0.2.10", "protocol": "UDP"}, "Deny"),
    ({"ip": "192.0.2.11"}, "Deny"),
    ({"ip": "2001:db8::11"}, "Deny"),
    ({"ip": "10.2.0.3", "namespace": "saw-alice", "labels": {
        "openshell.ai/boundary-role": "workload"}, "port": 5500}, "Pass"),
    ({"ip": "10.2.0.3", "namespace": "saw-bob", "labels": {
        "openshell.ai/boundary-role": "workload"}, "port": 5500}, "Deny"),
    ({"ip": "10.2.0.3", "namespace": "saw-alice", "labels": {
        "openshell.ai/boundary-role": "supervisor"}, "port": 5500}, "Deny"),
    ({"ip": "10.2.0.3", "namespace": "saw-alice", "labels": {
        "openshell.ai/boundary-role": "workload"}, "port": 22}, "Deny"),
    ({"ip": "10.2.0.4", "namespace": "openshift-dns", "labels": {
        "dns.operator.openshift.io/daemonset-dns": "default"}, "port": 5353, "protocol": "UDP"}, "Pass"),
    ({"ip": "10.2.0.4", "namespace": "openshift-dns", "labels": {},
      "port": 5353, "protocol": "UDP"}, "Deny"),
])
def test_rendered_anp_destination_and_port_boundaries(packet, expected):
    assert packet_action(render()["AdminNetworkPolicy"], **packet) == expected


def expressions(docs):
    return [" ".join(entry["expression"].split())
            for entry in docs["ValidatingAdmissionPolicy"]["spec"]["validations"]]


def test_container_mode_requires_default_runtime_for_both_roles():
    checks = expressions(render())
    for role in ["workload", "supervisor"]:
        assert (f"variables.role != '{role}' || !has(object.spec.runtimeClassName) || "
                "object.spec.runtimeClassName == ''") in checks


def test_supervisor_accepts_stock_gateway_names_only():
    validations = render()["ValidatingAdmissionPolicy"]["spec"]["validations"]
    rule, = [item["expression"] for item in validations
             if item["message"] == "Supervisor executable, TLS projection and token must match the stock contract."]
    assert "'OPENSHELL_GATEWAY_TLS_SERVER_NAME'" in rule
    assert "'OPENSHELL_GATEWAY_NAME'" in rule
    assert "object.spec.containers[0].env.all(e, e.name in [" in rule
    assert "AWS_SECRET_ACCESS_KEY" not in rule


def supervisor_rule(*args):
    validations = render(*args)["ValidatingAdmissionPolicy"]["spec"]["validations"]
    rule, = [" ".join(item["expression"].split()) for item in validations
             if item["message"] == "Supervisor executable, TLS projection and token must match the stock contract."]
    return rule


def test_supervisor_may_carry_only_the_configured_ocsf_collector():
    assert "OPENSHELL_OTLP" not in supervisor_rule()
    rule = supervisor_rule("--set", "ocsfEndpoint=http://saw-ocsf-collector.openshell-agents.svc:4317")
    assert "'OPENSHELL_OTLP_OCSF_ENDPOINT'" in rule
    assert ("e.name != 'OPENSHELL_OTLP_OCSF_ENDPOINT' || "
            "e.value == \"http://saw-ocsf-collector.openshell-agents.svc:4317\"") in rule
    assert "OPENSHELL_OTLP_ENDPOINT'" not in rule  # traces stay off
    assert "OPENSHELL_OTLP_AGENT_ENDPOINT" not in rule


def test_supervisor_may_carry_only_the_configured_agent_trace_collector():
    collector = "http://saw-ocsf-collector.openshell-agents.svc:4317"
    rule = supervisor_rule("--set", "ocsfEndpoint=" + collector, "--set", "agentTraceEndpoint=" + collector)
    assert "'OPENSHELL_OTLP_AGENT_ENDPOINT'" in rule
    assert f"e.name != 'OPENSHELL_OTLP_AGENT_ENDPOINT' || e.value == \"{collector}\"" in rule
    assert "OPENSHELL_OTLP_AGENT_PROTOCOL" not in rule   # gRPC: the gateway sets no protocol


def test_supervisor_may_carry_a_numeric_attach_timeout():
    """OpenShell 0.1.10 passes a configured attach timeout (Kata: 900 s) to the
    supervisor; only a plain number of seconds is admitted."""
    rule = supervisor_rule()
    assert "'OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS'" in rule
    assert ("e.name != 'OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS' || "
            "(has(e.value) && e.value.matches('^[1-9][0-9]{0,4}$'))") in rule


def test_identity_fences_cover_creation_and_label_removal_on_update():
    vap = render()["ValidatingAdmissionPolicy"]["spec"]
    variables = {item["name"]: item["expression"] for item in vap["variables"]}
    assert "oldObject != null" in variables["previousRole"]
    assert "oldObject != null" in variables["previousSandboxAccount"]
    assert "variables.previousSandboxAccount" in variables["runtimePod"]
    assert "variables.previousRole in ['workload', 'supervisor']" in variables["runtimePod"]
    checks = expressions(render())
    assert any("variables.previousRole == variables.role" in check for check in checks)
    assert any('request.userInfo.username == "system:serviceaccount:saw-alice:saw-alice-gateway"'
               in check for check in checks)
    assert any("r.kind == 'Sandbox'" in check for check in checks)
    assert all("r.controller" not in check for check in checks if "r.kind == 'Sandbox'" in check)  # stock supervisor owner is non-controlling
    assert any("variables.sandboxAccount && variables.role in ['workload', 'supervisor']" in check for check in checks)


@pytest.mark.parametrize("namespace", ["", "default", "openshift-dns", "openshift", "kube-system", "kube-public", "kube-node-lease", "kube-custom", "ALL", "a" * 51])
def test_empty_global_or_system_namespace_is_rejected(tmp_path, namespace):
    rejected(tmp_path, {"targetNamespace": namespace}, "targetNamespace")


@pytest.mark.parametrize("values", [
    {"gatewayId": ""}, {"gatewayServiceAccount": ""}, {"sandboxServiceAccount": ""},
    {"network": {"priority": None}}, {"network": {"priority": -1}},
    {"network": {"priority": 100}}, {"network": {"priority": 1.5}},
    {"network": {"egress": []}}, {"mode": "confidential"},
    {"mode": "kata"}, {"mode": "kata", "kata": {"workloadRuntimeClassName": "bad/class"}},
    {"kata": {"workloadRuntimeClassName": "kata"}},
    {"kata": {"supervisorRuntimeClassName": "kata"}},
    {"kata": {"kyvernoMutationEnabled": True}},
])
def test_missing_or_unsupported_inputs_fail_closed(tmp_path, values):
    rejected(tmp_path, values)


@pytest.mark.parametrize("rule", [
    {"name": "bad", "to": [{}], "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]},
    {"name": "bad", "to": [{"namespaces": {}}], "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]},
    {"name": "bad", "to": [{"pods": {"namespaceSelector": {}, "podSelector": {}}}],
     "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]},
    {"name": "bad", "to": [{"networks": ["0.0.0.0/0"]}], "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]},
    {"name": "bad", "to": [{"networks": ["::/0"]}], "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]},
    {"name": "bad", "to": [{"networks": ["192.0.2.0/24"]}], "ports": []},
    {"name": "bad", "to": [{"networks": ["192.0.2.0/24"]}], "ports": [{"portNumber": {"protocol": "TCP", "port": 0}}]},
    {"name": "bad", "to": [{"networks": ["192.0.2.0/24"]}], "ports": [{"portNumber": {"protocol": "TCP", "port": 65536}}]},
    {"name": "bad", "to": [{"networks": ["192.0.2.0/24"]}], "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}], "action": "Allow"},
    {"name": "deny-other-egress", "to": [{"networks": ["192.0.2.0/24"]}], "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]},
])
def test_policy_cannot_be_widened_with_empty_selectors_or_caller_actions(tmp_path, rule):
    rejected(tmp_path, {"network": {"egress": [rule]}})


def test_duplicate_rule_names_are_rejected(tmp_path):
    rule = {"name": "same", "to": [{"networks": ["192.0.2.0/24"]}],
            "ports": [{"portNumber": {"protocol": "TCP", "port": 443}}]}
    rejected(tmp_path, {"network": {"egress": [rule, rule]}}, "must be unique")


def test_priority_zero_is_a_valid_explicit_allocation():
    assert render("--set", "network.priority=0")["AdminNetworkPolicy"]["spec"]["priority"] == 0


def test_gateway_proxy_identity_requires_pinned_statefulset_and_controller():
    checks = expressions(render())
    assert any("r.kind == 'StatefulSet'" in c and "r.controller" in c and
               'r.name == "saw-alice-gateway-gateway"' in c for c in checks)
    assert any("variables.previousGatewayClaim == variables.gatewayClaim" in c for c in checks)
    assert any("system:serviceaccount:kube-system:statefulset-controller" in c and
               "request.operation != 'CREATE'" in c for c in checks)


def test_kata_enforces_reviewed_runtime_at_sandbox_and_pod():
    result = helm_template("--set", "mode=kata", "--set", "workloadRuntimeClassName=saw-kata")
    assert result.returncode == 0, result.stderr
    policies = [d["spec"] for d in yaml.safe_load_all(result.stdout)
                if d and d["kind"] == "ValidatingAdmissionPolicy"]
    assert len(policies) == 2
    for policy in policies:
        assert policy["failurePolicy"] == "Fail"
        checks = [entry["expression"] for entry in policy["validations"]]
        resource = policy["matchConstraints"]["resourceRules"][0]["resources"][0]
        if resource == "sandboxes":
            assert any('podTemplate.spec.runtimeClassName == "saw-kata"' in check for check in checks)
        else:
            assert resource == "pods"
            assert any('object.spec.runtimeClassName == "saw-kata"' in check for check in checks)
            # The supervisor runs in a Kata VM of its own, never the default runtime.
            assert any("variables.role != 'supervisor' || (has(object.spec.runtimeClassName) && "
                       'object.spec.runtimeClassName == "saw-kata")' in check for check in checks)
            assert not any("variables.role != 'supervisor' || !has(object.spec.runtimeClassName)" in check
                           for check in checks)


@pytest.mark.parametrize("packet,expected", [
    ({"ip": "203.0.113.7"}, "Pass"),                       # a public provider API on 443
    ({"ip": "203.0.113.7", "port": 80}, "Deny"),
    ({"ip": "10.20.30.40"}, "Deny"),                       # private ranges stay closed
    ({"ip": "172.16.0.9"}, "Deny"),
    ({"ip": "192.168.1.1"}, "Deny"),
    ({"ip": "169.254.169.254"}, "Deny"),                   # cloud metadata
    ({"ip": "192.0.2.10"}, "Pass"),                        # explicit rules still apply first
])
def test_public_https_lets_supervisors_reach_providers_but_not_private_networks(packet, expected):
    anp = render("--set", "network.publicHTTPS=true")["AdminNetworkPolicy"]
    assert packet_action(anp, **packet) == expected


def test_public_https_is_off_by_default():
    assert packet_action(render()["AdminNetworkPolicy"], ip="203.0.113.7") == "Deny"


@pytest.mark.parametrize("confidential", [False, True])
def test_workload_storage_rules_select_one_fixed_layout(confidential):
    result = helm_template("--set", "mode=kata", "--set", "workloadRuntimeClassName=kata-remote",
                          "--set", "confidentialMode=" + str(confidential).lower(),
                          "--set", "slots.default--notebook.base=notebook",
                          "--set", "slots.default--notebook.image=registry.example.test/agent@sha256:" + "a" * 64)
    assert result.returncode == 0, result.stderr
    pod, = [d for d in yaml.safe_load_all(result.stdout) if d and d["kind"] == "ValidatingAdmissionPolicy"
            and d["spec"]["matchConstraints"]["resourceRules"][0]["resources"] == ["pods"]]
    rule, = [v["expression"] for v in pod["spec"]["validations"]
             if v["message"] == "Workload image and PVC attachments must match the approved sandbox slot."]
    if confidential:
        assert "m.mountPath == '/sandbox/.saw/gate-volume'" in rule
        assert "m.mountPath == '/sandbox/.saw/audit-volume'" in rule
        assert "m.readOnly && !has(m.subPath)" in rule
        assert "m.subPath == 'bundle'" not in rule
        assert "m.subPath == 'log'" not in rule
        assert "/sandbox/briefing" not in rule
    else:
        assert "m.subPath == 'bundle'" in rule
        assert "m.subPath == 'log'" in rule
        assert "gate-volume" not in rule and "audit-volume" not in rule


def test_gateway_cannot_remove_the_confidential_administrator_gate(tmp_path):
    path = tmp_path / 'confidential.yaml'
    path.write_text(yaml.safe_dump({'mode': 'kata', 'workloadRuntimeClassName': 'kata-remote',
        'confidentialMode': True}))
    result = helm_template('-f', str(path))
    assert result.returncode == 0, result.stderr
    policy = next(obj for obj in yaml.safe_load_all(result.stdout)
                  if obj and obj['kind'] == 'ValidatingAdmissionPolicy'
                  and obj['spec']['matchConstraints']['resourceRules'][0]['resources'] == ['pods'])
    guard, = [entry for entry in policy['spec']['validations']
              if entry['message'] == 'Confidential launch review gate requires administrator release.']
    assert guard['reason'] == 'Forbidden'
    assert "!variables.gatewayCaller" in guard['expression']
    assert "request.userInfo.username in []" in guard['expression']
    assert "oldObject.spec.schedulingGates.exists" in guard['expression']
    assert "object.spec.schedulingGates.exists" in guard['expression']


def test_ordinary_runtime_policy_does_not_add_manual_review_authority():
    assert all('Confidential launch review gate' not in entry['message']
               for entry in render()['ValidatingAdmissionPolicy']['spec']['validations'])


def manual_review_values():
    return {'mode': 'kata', 'workloadRuntimeClassName': 'kata-remote', 'confidentialMode': True,
        'confidentialLaunchApprovalUsers': ['admin@example.test'],
        'confidentialReviewSlots': {'supervisor': ['default--notebook'], 'workload': ['default--notebook']},
        'confidentialSupervisors': {'default--notebook': {'runtime_class_name': 'kata-remote', 'init_data': 'eA==', 'bootstrap_json': '{}'}},
        'confidentialWorkloads': {'default--notebook': {'runtime_class_name': 'kata-remote', 'init_data': 'eA=='}}}


def test_only_named_users_can_release_a_review_gate(tmp_path):
    path = tmp_path / 'review.yaml'
    path.write_text(yaml.safe_dump(manual_review_values()))
    result = helm_template('-f', str(path))
    assert result.returncode == 0, result.stderr
    policy = next(obj for obj in yaml.safe_load_all(result.stdout) if obj and obj['kind'] == 'ValidatingAdmissionPolicy'
                  and obj['spec']['matchConstraints']['resourceRules'][0]['resources'] == ['pods'])
    rule = next(e['expression'] for e in policy['spec']['validations'] if e['message'] == 'Confidential launch review gate requires administrator release.')
    assert 'request.userInfo.username in ["admin@example.test"]' in rule
    assert '(!variables.gatewayCaller && request.userInfo.username in' in rule
    assert "|| !variables.gatewayCaller" not in rule
    create = next(e['expression'] for e in policy['spec']['validations'] if e['message'] == 'Reviewed confidential slots require their launch gate at creation.')
    assert "request.operation != 'CREATE'" in create
    assert "variables.role == 'supervisor'" in create and "variables.role == 'workload'" in create
    assert 'variables.slot in ["default--notebook"]' in create
    assert "object.spec.schedulingGates.exists(g, g.name == 'saw.redhat.com/confidential-launch')" in create


@pytest.mark.parametrize('user', ['*', 'system:serviceaccount:runtime:gateway', 'system:anonymous', 'private-input with spaces'])
def test_launch_approval_rejects_implicit_or_machine_users(tmp_path, user):
    config = manual_review_values()
    config['confidentialLaunchApprovalUsers'] = [user]
    rejected(tmp_path, config, 'ConfidentialLaunchApproverRejected')


def test_manual_slots_cannot_deploy_without_an_approver(tmp_path):
    config = manual_review_values()
    config['confidentialLaunchApprovalUsers'] = []
    rejected(tmp_path, config, 'ConfidentialLaunchApproverRequired')


def test_manual_slot_must_match_approved_confidential_placement(tmp_path):
    config = manual_review_values()
    config['confidentialReviewSlots']['workload'] = ['foreign-slot']
    rejected(tmp_path, config, 'ConfidentialReviewSlotRejected')


@pytest.mark.parametrize('user', ['admin@example.test', 'kube:admin', 'system:admin'])
def test_exact_administrator_user_names_are_supported(tmp_path, user):
    config = manual_review_values()
    config['confidentialLaunchApprovalUsers'] = [user]
    path = tmp_path / 'admin.yaml'
    path.write_text(yaml.safe_dump(config))
    result = helm_template('-f', str(path))
    assert result.returncode == 0, result.stderr


def instance_authority_values():
    config = manual_review_values()
    config['slots'] = {'default--notebook': {'base': 'notebook', 'image': 'registry.example.test/agent@sha256:' + 'a' * 64}}
    config['confidentialInstanceApproval'] = {'enabled': True, 'configMapName': 'saw-confidential-launch-approvals',
        'configMapUID': '11111111-1111-4111-8111-111111111111', 'namespaceUID': '22222222-2222-4222-8222-222222222222',
        'registration': '0123456789abcdef', 'slot': 'default--notebook', 'boundarySHA256': 'a' * 64}
    return config


def instance_resources(tmp_path):
    path = tmp_path / 'instance.yaml'
    path.write_text(yaml.safe_dump(instance_authority_values()))
    result = helm_template('-f', str(path))
    assert result.returncode == 0, result.stderr
    return [obj for obj in yaml.safe_load_all(result.stdout) if obj]


def test_instance_policy_pins_exact_parameter_and_namespace(tmp_path):
    objects = instance_resources(tmp_path)
    policy = next(obj for obj in objects if obj['kind'] == 'ValidatingAdmissionPolicy' and obj['metadata']['name'].endswith('-launch'))
    assert policy['spec']['failurePolicy'] == 'Fail'
    assert policy['spec']['paramKind'] == {'apiVersion': 'v1', 'kind': 'ConfigMap'}
    scope = policy['spec']['matchConditions'][0]['expression']
    assert 'oldObject' in scope and "['supervisor','workload']" in scope
    checks = ' '.join(v['expression'] for v in policy['spec']['validations'])
    assert 'params.metadata.uid == "11111111-1111-4111-8111-111111111111"' in checks
    assert 'namespaceObject.metadata.name == "saw-alice"' in checks
    assert 'namespaceObject.metadata.uid' not in checks
    assert 'params.data[\'namespaceUID\'] == "22222222-2222-4222-8222-222222222222"' in checks
    assert "request.operation != 'CREATE' || (variables.gated" in checks
    assert 'variables.initdata == variables.previousInitdata' in checks
    assert 'variables.approved' in checks
    binding = next(obj for obj in objects if obj['kind'] == 'ValidatingAdmissionPolicyBinding' and obj['metadata']['name'] == policy['metadata']['name'])
    assert binding['spec']['paramRef'] == {'name': 'saw-confidential-launch-approvals', 'namespace': 'saw-alice', 'parameterNotFoundAction': 'Deny'}
    assert binding['spec']['validationActions'] == ['Deny']


def test_parameter_readers_get_no_write_or_secret_permission(tmp_path):
    objects = instance_resources(tmp_path)
    reader = next(obj for obj in objects if obj['kind'] == 'Role' and obj['metadata']['name'].endswith('-launch-reader'))
    assert reader['metadata']['namespace'] == 'saw-alice'
    assert reader['rules'] == [{'apiGroups': [''], 'resources': ['configmaps'],
        'resourceNames': ['saw-confidential-launch-approvals'], 'verbs': ['get']}]
    assert not any(obj['kind'] in {'ConfigMap', 'Secret', 'ClusterRole', 'ClusterRoleBinding'} for obj in objects)
    grant = next(obj for obj in objects if obj['kind'] == 'RoleBinding' and obj['metadata']['name'] == reader['metadata']['name'])
    assert {'kind': 'ServiceAccount', 'name': 'saw-alice-gateway', 'namespace': 'saw-alice'} in grant['subjects']
    assert {'kind': 'ServiceAccount', 'name': 'agent-sandbox-controller', 'namespace': 'agent-sandbox-system'} in grant['subjects']
    writer = next(obj for obj in objects if obj['kind'] == 'ValidatingAdmissionPolicy' and obj['metadata']['name'].endswith('-launch-writer'))
    expression = writer['spec']['validations'][0]['expression']
    assert 'object.data == oldObject.data' in expression
    assert 'request.userInfo.username in ["admin@example.test"]' in expression
    # Namespace cleanup can delete the authority. Its old UID cannot authorize
    # a replacement namespace or ConfigMap afterward.
    assert writer['spec']['matchConstraints']['resourceRules'][0]['operations'] == ['UPDATE']


@pytest.mark.parametrize('field,bad', [('configMapUID', 'private-input'), ('namespaceUID', '11111111-1111-4111-8111-111111111111'),
    ('registration', '*'), ('slot', 'foreign-slot'), ('boundarySHA256', ''), ('configMapName', '../foreign')])
def test_instance_policy_rejects_unbound_authority(tmp_path, field, bad):
    config = instance_authority_values()
    config['confidentialInstanceApproval'][field] = bad
    rejected(tmp_path, config, 'ConfidentialInstanceAuthorityRejected')


def test_instance_reservation_requires_both_roles_to_use_manual_review(tmp_path):
    config = instance_authority_values()
    config['confidentialReviewSlots']['supervisor'] = []
    rejected(tmp_path, config, 'ConfidentialInstanceAuthorityRejected')


def test_manual_template_has_no_controller_owned_initdata_or_targets(tmp_path):
    objects = instance_resources(tmp_path)
    sandbox = next(obj for obj in objects if obj['kind'] == 'ValidatingAdmissionPolicy'
        and obj['spec']['matchConstraints']['resourceRules'][0]['resources'] == ['sandboxes'])
    rule = sandbox['spec']['validations'][1]['expression']
    assert "!('io.katacontainers.config.hypervisor.cc_init_data' in" in rule
    assert "!('io.confidentialcontainers.org.peerpodvolumes.target_path' in" in rule
    assert "schedulingGates.exists(g, g.name == 'saw.redhat.com/confidential-launch')" in rule
    pod = next(obj for obj in objects if obj['kind'] == 'ValidatingAdmissionPolicy'
        and obj['metadata']['name'].endswith('-launch'))
    create = next(e['expression'] for e in pod['spec']['validations'] if e['message'] == 'ConfidentialReservationRequired')
    assert 'variables.gated && !variables.hasInitdata' in create
    approved = next(v['expression'] for v in pod['spec']['variables'] if v['name'] == 'approved')
    assert "variables.hasInitdata && variables.initdata != ''" in approved


def test_storage_delegation_is_off_by_default():
    policy = render()['ValidatingAdmissionPolicy']
    assert 'matchConditions' not in policy['spec']


def test_storage_delegation_matches_canonical_native_scope(tmp_path):
    import sys
    sys.path.insert(0, str(ROOT/'kubernetes-runtime'))
    from saw_kubernetes import storage_admission
    config = instance_authority_values()
    config['confidentialStorage'] = {'enabled':True,'serviceAccount':'storage-guest'}
    path = tmp_path/'storage.yaml'; path.write_text(yaml.safe_dump(config))
    rendered = helm_template('-f',str(path))
    assert rendered.returncode == 0, rendered.stderr
    policy = next(obj for obj in yaml.safe_load_all(rendered.stdout) if obj and obj['kind']=='ValidatingAdmissionPolicy'
        and obj['metadata']['name']=='saw-saw-alice-runtime')
    condition, = policy['spec']['matchConditions']
    assert condition['name']=='confidential-storage-contract'
    assert ' '.join(condition['expression'].split()) == '!('+storage_admission.scope('storage-guest')+')'


@pytest.mark.parametrize('account', ['default','saw-alice-gateway','saw-sandbox','*','../foreign'])
def test_storage_delegation_cannot_use_an_existing_runtime_account(tmp_path, account):
    config = instance_authority_values()
    config['confidentialStorage'] = {'enabled':True,'serviceAccount':account}
    rejected(tmp_path,config,'ConfidentialStorageAccountRejected')


def test_storage_delegation_needs_the_exact_single_slot_authority(tmp_path):
    config = instance_authority_values()
    config['confidentialStorage'] = {'enabled':True,'serviceAccount':'storage-guest'}
    config['confidentialInstanceApproval']['enabled'] = False
    rejected(tmp_path,config,'ConfidentialStorageAuthorityRequired')


def test_bootstrap_binding_checks_the_canonical_helm_writer_guard(tmp_path):
    import sys
    sys.path.insert(0,str(ROOT/'kubernetes-runtime'))
    from saw_kubernetes import bootstrap_binding
    config=instance_authority_values()
    path=tmp_path/'authority.yaml';path.write_text(yaml.safe_dump(config))
    result=helm_template('-f',str(path));assert result.returncode==0,result.stderr
    objects=[obj for obj in yaml.safe_load_all(result.stdout) if obj]
    authority=config['confidentialInstanceApproval']
    expected=bootstrap_binding.writer_resources({'namespace':{'name':config.get('targetNamespace','saw-alice')},
        'authority':{'configMap':{'name':authority['configMapName'],'uid':authority['configMapUID']},
                     'approvalUsers':config['confidentialLaunchApprovalUsers']}})
    for wanted in expected:
        actual=next(o for o in objects if o['kind']==wanted['kind'] and o['metadata']['name']==wanted['metadata']['name'])
        if actual['kind']=='ValidatingAdmissionPolicy':
            actual['spec']['matchConstraints'].update(matchPolicy='Equivalent',objectSelector={})
            for rule in actual['spec']['matchConstraints']['resourceRules']:rule['scope']='*'
            for obj in (actual,wanted):
                for rule in obj['spec']['validations']:rule['expression']=' '.join(rule['expression'].split())
        assert actual['spec']==wanted['spec']
