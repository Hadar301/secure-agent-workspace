"""Exercise administrator command ordering without cluster access or real keys."""
import base64
import copy
from datetime import datetime, timezone
import gzip
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('confidential_launch_cli', ROOT / 'scripts/saw-confidential-launch.py')
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def uid(number):
    return f'00000000-0000-4000-8000-{number:012d}'


def encoded(value):
    return base64.b64encode(gzip.compress(value.encode())).decode()


def apply_patch(obj, patch):
    result = copy.deepcopy(obj)
    for step in patch:
        parts = [p.replace('~1', '/').replace('~0', '~') for p in step['path'].split('/')[1:]]
        parent = result
        for part in parts[:-1]:
            parent = parent[int(part)] if isinstance(parent, list) else parent[part]
        key = int(parts[-1]) if isinstance(parent, list) else parts[-1]
        if step['op'] == 'test':
            if parent[key] != step['value']:
                raise cli.launch.LaunchError('ConfidentialLaunchApiRejected')
        elif step['op'] == 'remove':
            del parent[key]
        else:
            assert step['op'] == 'add'
            parent[key] = copy.deepcopy(step['value'])
    return result


class Client:
    def __init__(self, objects):
        self.objects = objects
        self.actor = 'admin@example.test'
        self.actual = []
        self.after_preview = None
        self.after_read = None

    def username(self):
        return self.actor

    def read(self, path):
        assert '/secrets' not in path
        result = copy.deepcopy(self.objects[path])
        if self.after_read:
            self.after_read(path)
        return result

    def command(self, arguments, value=None):
        assert arguments[0] == 'patch'
        kind, name = arguments[1:3]
        namespace = arguments[arguments.index('-n') + 1]
        resource = {'pod': 'pods', 'configmap': 'configmaps'}[kind]
        path = f'/api/v1/namespaces/{namespace}/{resource}/{name}'
        result = apply_patch(self.objects[path], json.loads(value))
        if '--dry-run=server' in arguments:
            if self.after_preview:
                self.after_preview(kind)
        else:
            self.actual.append(kind)
            result['metadata']['resourceVersion'] = str(int(result['metadata']['resourceVersion']) + 1)
            self.objects[path] = copy.deepcopy(result)
        return result


@pytest.fixture
def setup(tmp_path, monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW
    monkeypatch.setattr(cli.launch, 'datetime', Clock)
    config = {'schemaVersion': 1, 'namespace': {'name': 'saw-alice', 'uid': uid(1)},
        'configMap': {'name': 'saw-confidential-launch-approvals', 'uid': uid(2)},
        'registration': '0123456789abcdef', 'slot': 'default--notebook', 'approvalUsers': ['admin@example.test']}
    config_file = tmp_path / 'authority.json'
    config_file.write_text(json.dumps(config))
    initdata = tmp_path / 'initdata.txt'
    initdata.write_text(encoded('public-measured-policy'))
    ns_path = '/api/v1/namespaces/saw-alice'
    pod_path = ns_path + '/pods/notebook'
    cm_path = ns_path + '/configmaps/' + config['configMap']['name']
    objects = {ns_path: {'kind': 'Namespace', 'metadata': copy.deepcopy(config['namespace'])},
        '/apis/node.k8s.io/v1/runtimeclasses/kata-remote': {'kind': 'RuntimeClass',
            'metadata': {'name': 'kata-remote', 'uid': uid(4)}, 'handler': 'kata-remote'},
        pod_path: {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'notebook', 'namespace': 'saw-alice',
            'uid': uid(3), 'resourceVersion': '1', 'annotations': {},
            'labels': {'openshell.ai/boundary-role': 'workload'},
            'ownerReferences': [{'kind': 'Sandbox', 'apiVersion': 'agents.x-k8s.io/v1beta1', 'name': config['slot'], 'uid': uid(5)}]},
            'spec': {'runtimeClassName': 'kata-remote', 'schedulingGates': [{'name': 'openshell.ai/bootstrap'}, {'name': cli.launch.GATE}],
                'containers': [{'name': 'agent', 'image': 'registry.example.test/agent@sha256:' + 'a' * 64}]}},
        cm_path: {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': config['configMap']['name'],
            'namespace': 'saw-alice', 'uid': uid(2), 'resourceVersion': '1'}, 'data': {}}}
    references = {}
    for index, name in enumerate(['trustee', 'resourcePolicy', 'referenceValues']):
        deployment = name == 'trustee'
        path = '/apis/apps/v1/namespaces/trustee/deployments/kbs' if deployment else '/api/v1/namespaces/trustee/configmaps/' + name.lower()
        obj = {'metadata': {'uid': uid(20 + index), 'generation': 1}}
        field = 'spec' if deployment else 'data'
        obj[field] = {'replicas': 1} if deployment else {'public': name}
        if deployment:
            obj['status'] = {'observedGeneration': 1, 'readyReplicas': 1, 'updatedReplicas': 1, 'availableReplicas': 1}
        objects[path] = obj
        references[name] = {'path': path, 'uid': obj['metadata']['uid'], 'sha256': cli.attestation.digest(obj[field])}
    client = Client(objects)
    common = ['--context', 'unit-context', '--namespace', 'saw-alice', '--boundary-sha256', 'a' * 64,
              '--authority', str(config_file)]
    def args(operation, *options):
        return cli.parser().parse_args([operation, *common, *options])
    def planned_args(operation, *options):
        return args(operation, '--pod', 'notebook', '--initdata-annotation', str(initdata), '--pod-uid', uid(3),
                    '--pod-sha256', cli.launch.pod_digest(objects[pod_path]), *options)
    return SimpleNamespace(client=client, objects=objects, config=config, args=args, planned_args=planned_args,
        initdata=initdata, pod=pod_path, cm=cm_path, ns=ns_path, references=references, directory=tmp_path)


def measurement(setup):
    s = setup
    request = cli.execute(s.planned_args('plan-instance'), s.client)
    review = {'schemaVersion': 1, 'request': request, 'checkedAt': '2026-01-01T00:00:00Z',
        'expiresAt': '2026-01-01T00:05:00Z', 'checks': {k: True for k in cli.launch.CHECKS},
        'references': copy.deepcopy(s.references),
        'azureUserDataBudget': cli.launch.azure_userdata_budget(s.initdata.read_text())}
    path = s.directory / 'measurement.json'
    path.write_text(json.dumps(review))
    return path, cli.attestation.digest(review), review


def publish(setup):
    path, sha, review = measurement(setup)
    result = cli.execute(setup.planned_args('approve-instance', '--approval', str(path), '--approved-sha256', sha), setup.client)
    assert result['reason'] == 'ConfidentialInstanceApproved'
    return sha, review


def final_review(setup):
    sha, _ = publish(setup)
    cli.execute(setup.planned_args('stage', '--measurement-review-sha256', sha), setup.client)
    snapshot = cli.execute(setup.args('capture', '--pod', 'notebook'), setup.client)
    encoded = setup.objects[setup.pod]['metadata']['annotations'][cli.attestation.ANNOTATION]
    review = {'schemaVersion': 1, 'request': snapshot['request'], 'checkedAt': '2026-01-01T00:00:00Z',
        'expiresAt': '2026-01-01T00:05:00Z', 'checks': {k: True for k in cli.launch.CHECKS},
        'references': {**setup.references, 'instanceApproval': snapshot['instanceApproval']},
        'azureUserDataBudget': cli.launch.azure_userdata_budget(encoded)}
    path = setup.directory / 'release.json'
    path.write_text(json.dumps(review))
    return setup.args('release', '--pod', 'notebook', '--approval', str(path), '--approved-sha256', cli.attestation.digest(review))


def test_complete_administrator_workflow_preserves_gate_until_final_release(setup):
    s = setup
    result = cli.execute(s.args('initialize-authority'), s.client)
    assert result['reason'] == 'ConfidentialLaunchAuthorityInitialized'
    assert not any(k.startswith('pod.') for k in s.objects[s.cm]['data'])
    args = final_review(s)
    assert {'name': cli.launch.GATE} in s.objects[s.pod]['spec']['schedulingGates']
    result = cli.execute(args, s.client)
    assert result == {'reason': 'ConfidentialLaunchGateReleased', 'podUID': uid(3)}
    assert s.objects[s.pod]['spec']['schedulingGates'] == [{'name': 'openshell.ai/bootstrap'}]
    assert s.client.actual == ['configmap', 'configmap', 'pod', 'pod']


def test_changed_namespace_after_authority_preview_prevents_write(setup):
    s = setup
    s.client.after_preview = lambda kind: s.objects[s.ns]['metadata'].update(uid=uid(999))
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialLaunchNamespaceChanged$'):
        cli.execute(s.args('initialize-authority'), s.client)
    assert s.client.actual == []
    assert s.objects[s.cm]['data'] == {}


def test_unknown_reviewer_cannot_write_public_authority(setup):
    s = setup
    s.client.actor = 'unapproved-user'
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialLaunchReviewerRejected$'):
        cli.execute(s.args('initialize-authority'), s.client)
    assert s.client.actual == []


def test_changed_reference_after_publication_preview_prevents_write(setup):
    s = setup
    path, sha, _ = measurement(s)
    ref_path = s.references['resourcePolicy']['path']
    s.client.after_preview = lambda kind: s.objects[ref_path]['data'].update(public='changed')
    with pytest.raises(cli.launch.LaunchError):
        cli.execute(s.planned_args('approve-instance', '--approval', str(path), '--approved-sha256', sha), s.client)
    assert s.client.actual == []


def test_namespace_change_during_reference_reads_prevents_publication(setup):
    s = setup
    path, sha, _ = measurement(s)
    def change_namespace(path):
        if path == s.references['referenceValues']['path']:
            s.objects[s.ns]['metadata']['uid'] = uid(999)
    s.client.after_read = change_namespace
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialLaunchNamespaceChanged$'):
        cli.execute(s.planned_args('approve-instance', '--approval', str(path), '--approved-sha256', sha), s.client)
    assert s.client.actual == []


@pytest.mark.parametrize('operation', ['stage', 'release'])
def test_namespace_change_after_pod_preview_prevents_real_patch(setup, operation):
    s = setup
    if operation == 'release':
        args = final_review(s)
    else:
        sha, _ = publish(s)
        args = s.planned_args('stage', '--measurement-review-sha256', sha)
    count = len(s.client.actual)
    s.client.after_preview = lambda kind: s.objects[s.ns]['metadata'].update(uid=uid(999))
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialLaunchNamespaceChanged$'):
        cli.execute(args, s.client)
    assert len(s.client.actual) == count
    assert {'name': cli.launch.GATE} in s.objects[s.pod]['spec']['schedulingGates']


def test_unapproved_annotation_cannot_be_staged(setup):
    s = setup
    sha, _ = publish(s)
    count = len(s.client.actual)
    s.initdata.write_text(encoded('changed-public-policy'))
    with pytest.raises(cli.authority.AuthorityError, match='^ConfidentialInstanceApprovalChanged$'):
        cli.execute(s.planned_args('stage', '--measurement-review-sha256', sha), s.client)
    assert len(s.client.actual) == count


def test_revoked_record_cannot_release_a_pod(setup):
    s = setup
    args = final_review(s)
    count = len(s.client.actual)
    s.objects[s.cm]['data'] = {k:v for k,v in s.objects[s.cm]['data'].items() if not k.startswith('pod.')}
    with pytest.raises(cli.launch.LaunchError):
        cli.execute(args, s.client)
    assert len(s.client.actual) == count


def test_api_errors_do_not_expose_output(monkeypatch):
    monkeypatch.setattr(cli.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=1, stdout='private-input', stderr='private-input'))
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialLaunchApiRejected$') as error:
        cli.OcClient('unit-context').read('/api/v1/namespaces/saw-alice')
    assert 'private-input' not in str(error.value)


def test_revocation_removes_only_the_public_record(setup):
    s = setup
    sha, review = publish(s)
    value = cli.authority.entry_from_request(s.config, 'a' * 64, review['request'], s.initdata.read_text(), 'workload', sha)
    old_annotations = copy.deepcopy(s.objects[s.pod]['metadata']['annotations'])
    result = cli.execute(s.args('revoke-instance', '--pod-uid', uid(3), '--entry-sha256', cli.attestation.digest(value)), s.client)
    assert result['reason'] == 'ConfidentialPublicApprovalRevoked'
    assert not any(k.startswith('pod.') for k in s.objects[s.cm]['data'])
    assert s.objects[s.pod]['metadata']['annotations'] == old_annotations
    assert {'name': cli.launch.GATE} in s.objects[s.pod]['spec']['schedulingGates']


def test_legacy_capture_keeps_its_existing_request_format(setup):
    s = setup
    args = s.args('capture', '--pod', 'notebook')
    args.authority = None
    s.objects[s.pod]['metadata']['annotations'][cli.attestation.ANNOTATION] = encoded('public-policy')
    result = cli.execute(args, s.client)
    assert result['schemaVersion'] == 1
    assert result['namespace'] == s.config['namespace']
    assert 'instance' not in result and 'instanceApproval' not in result


def test_self_subject_review_uses_no_token_request(monkeypatch):
    def run(command, **kwargs):
        assert '/apis/authentication.k8s.io/v1/selfsubjectreviews' in command
        assert json.loads(kwargs['input'])['kind'] == 'SelfSubjectReview'
        assert '/token' not in ' '.join(command)
        return SimpleNamespace(returncode=0, stdout=json.dumps({'status': {'userInfo': {'username': 'admin@example.test'}}}))
    monkeypatch.setattr(cli.subprocess, 'run', run)
    assert cli.OcClient('unit-context').username() == 'admin@example.test'


def test_namespace_change_during_authority_read_prevents_staging(setup):
    s = setup
    sha, _ = publish(s)
    count = len(s.client.actual)
    def change_namespace(path):
        if path == s.cm:
            s.objects[s.ns]['metadata']['uid'] = uid(999)
    s.client.after_read = change_namespace
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialLaunchNamespaceChanged$'):
        cli.execute(s.planned_args('stage', '--measurement-review-sha256', sha), s.client)
    assert len(s.client.actual) == count
    assert {'name': cli.launch.GATE} in s.objects[s.pod]['spec']['schedulingGates']


def test_storage_binding_cannot_run_without_storage_snapshot(setup):
    s = setup
    with pytest.raises(cli.launch.LaunchError, match='^ConfidentialStorageBindingRejected$'):
        cli.execute(s.planned_args('bind-storage'), s.client)
    assert s.client.actual == []
