"""Native storage admission generation uses synthetic enrolled public inputs."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

from saw_kubernetes import storage_admission as m
from .test_storage_contract import enrolled, observed, bound_setup, setup


def test_inventory_is_pinned_and_contains_the_complete_pod_fields():
    value = m.inventory()
    assert value['source'] == 'k8s.io/api@v0.35.2'
    fields = value['types'][value['root']]['fields']
    assert {'hostPID','hostIPC','hostNetwork','ephemeralContainers','volumes','containers','nodeName','schedulingGates'} <= set(fields)


def test_native_policy_locks_whole_specs_and_public_authority(enrolled, tmp_path):
    config, _ = enrolled
    original = copy.deepcopy(config)
    policy, binding = m.resources(config)
    (tmp_path/'policy.json').write_text(json.dumps(policy))
    (tmp_path/'binding.json').write_text(json.dumps(binding))
    assert config == original
    assert policy['spec']['failurePolicy'] == 'Fail'
    assert policy['spec']['paramKind'] == {'apiVersion':'v1','kind':'ConfigMap'}
    assert binding['spec']['paramRef'] == {'name':'launch-approvals','namespace':'saw-alice','parameterNotFoundAction':'Deny'}
    assert binding['spec']['validationActions'] == ['Deny']
    expressions = '\n'.join(v['expression'] for v in policy['spec']['validations'])
    for absent in ('hostPID','hostIPC','hostNetwork','ephemeralContainers'):
        assert '!has(object.spec.'+absent+')' in expressions
    assert 'params.metadata.uid == "'+config['authority']['configMap']['uid']+'"' in expressions
    assert 'object.spec.containers.size() == 1' in expressions
    assert 'object.spec.initContainers[0].securityContext.privileged == true' in expressions
    assert 'object.spec.initContainers[1].securityContext.privileged == false' in expressions
    assert 'object.spec.containers[0].securityContext.runAsUser == 65534' in expressions
    assert 'ConfidentialStorageApprovalMissing' in {v['message'] for v in policy['spec']['validations']}


def test_policy_scope_includes_old_identity_and_account(enrolled):
    config, _ = enrolled
    policy, _ = m.resources(config)
    expression = policy['spec']['matchConditions'][0]['expression']
    assert expression == m.scope(config['storage']['workspaceBinding']['serviceAccount'])
    assert 'oldObject' in expression
    assert "['initializer','workload']" in expression
    assert 'storage-guest' in expression


def test_inventory_change_cannot_generate_an_admission_policy(enrolled, monkeypatch):
    config, _ = enrolled
    monkeypatch.setattr(m, 'INVENTORY_SHA256', '0'*64)
    with pytest.raises(m.AdmissionError, match='^ConfidentialStorageAdmissionSourceChanged$'):
        m.resources(config)


@pytest.mark.parametrize('change', ['missing', 'uid', 'weak-policy', 'weak-binding', 'warnings', 'deleting', 'parent-uid', 'parent-selector','unchecked','stale-generation','missing-generation','parent-unchecked'])
def test_current_native_enforcement_is_required(enrolled, change):
    config, objects = enrolled
    base = '/apis/admissionregistration.k8s.io/v1/'
    policy, binding = m.resources(config)
    path = base+'validatingadmissionpolicies/'+policy['metadata']['name']
    if change == 'missing': del objects[path]
    elif change == 'uid': objects[path]['metadata']['uid'] = '00000000-0000-4000-8000-000000000999'
    elif change == 'weak-policy': objects[path]['spec']['failurePolicy'] = 'Ignore'
    elif change == 'weak-binding': objects[base+'validatingadmissionpolicybindings/'+binding['metadata']['name']]['spec']['validationActions'] = ['Warn']
    elif change == 'warnings': objects[path]['status'] = {'typeChecking':{'expressionWarnings':[{'warning':'private-input'}]}}
    elif change == 'deleting': objects[path]['metadata']['deletionTimestamp'] = '2026-01-01T00:00:00Z'
    elif change == 'parent-uid': objects[base+'validatingadmissionpolicies/saw-saw-alice-runtime']['metadata']['uid'] = '00000000-0000-4000-8000-000000000999'
    elif change == 'unchecked': objects[path].pop('status')
    elif change == 'stale-generation': objects[path]['status']['observedGeneration']=0
    elif change == 'missing-generation': objects[path]['metadata'].pop('generation')
    elif change == 'parent-unchecked': objects[base+'validatingadmissionpolicies/saw-saw-alice-runtime'].pop('status')
    else: objects[base+'validatingadmissionpolicies/saw-saw-alice-runtime']['spec']['matchConstraints']['namespaceSelector'] = {}
    reason = ('Unavailable' if change == 'missing' else 'Unqualified' if change in {'warnings','unchecked','stale-generation','missing-generation','parent-unchecked'} else 'Changed')
    with pytest.raises(m.AdmissionError, match='^ConfidentialStorageAdmission'+reason+'$'):
        m.verify(config, objects.__getitem__)


def test_artifact_command_renders_only_public_policy_without_overwrite(enrolled, tmp_path, monkeypatch, capsys):
    import importlib.util
    import sys
    import yaml
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location('storage_artifacts', root/'scripts/confidential-artifacts.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    config, _ = enrolled
    source, output = tmp_path/'storage.json', tmp_path/'admission.yaml'
    source.write_text(json.dumps(config))
    monkeypatch.setattr(sys,'argv',['confidential-artifacts.py','storage-admission',
        '--storage-boundary',str(source),'--output',str(output)])
    assert module.main() == 0
    assert list(yaml.safe_load_all(output.read_text())) == m.resources(config)
    assert output.stat().st_mode & 0o777 == 0o600
    before = output.read_bytes()
    assert module.main() == 1
    assert output.read_bytes() == before
    assert {obj['kind'] for obj in yaml.safe_load_all(output.read_text())} == {'ValidatingAdmissionPolicy','ValidatingAdmissionPolicyBinding'}
    assert 'registry.example.test' not in capsys.readouterr().out


def test_source_lock_and_container_context_include_the_policy_inventory():
    import yaml
    root = Path(__file__).resolve().parents[2]
    lock = yaml.safe_load((root/'deploy/confidential/source-lock.yaml').read_text())['experimentalStorageLaunch']
    assert lock['status'] == 'source-and-server-dry-run-only'
    assert lock['boundarySchemaVersion'] == 3
    assert lock['podAPI'] == 'k8s.io/api@v0.35.2'
    from saw_kubernetes import bootstrap_binding
    assert lock['bootstrapProtocol']['sourceSHA256'] == bootstrap_binding.source_digest()
    for entry in lock['files']:
        assert hashlib.sha256((root/entry['path']).read_bytes()).hexdigest() == entry['sha256']
    assert '!kubernetes-runtime/saw_kubernetes/pod_fields_v1_35.json' in (root/'kubernetes-runtime/Containerfile.dockerignore').read_text().splitlines()


@pytest.mark.parametrize('status,allowed', [
    ({'observedGeneration':2},True),
    ({'observedGeneration':2,'typeChecking':{}},True),
    ({'observedGeneration':2,'typeChecking':{'expressionWarnings':[]}},True),
    ({'observedGeneration':1},False),
    ({},False),
    ({'observedGeneration':True},False),
    ({'observedGeneration':2,'typeChecking':None},False),
    ({'observedGeneration':2,'typeChecking':{'expressionWarnings':[{'warning':'synthetic diagnostic'}]}},False),
    ({'observedGeneration':2,'typeChecking':{'expressionWarnings':{}}},False),
])
def test_completed_generation_without_an_empty_result_field(status,allowed):
    assert m.typechecked({'metadata':{'generation':2},'status':status}) is allowed
