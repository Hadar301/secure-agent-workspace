"""Public admission records do not grant themselves measurement approval."""
import base64
import copy
import gzip

import pytest

from saw_kubernetes import attestation as a, launch_approval as launch, launch_authority as m

BOUNDARY = 'a' * 64
REVIEW = 'b' * 64


def uid(number):
    return f'00000000-0000-4000-8000-{number:012d}'


@pytest.fixture
def setup():
    config = {'schemaVersion': 1, 'namespace': {'name': 'saw-alice', 'uid': uid(1)},
        'configMap': {'name': 'saw-confidential-launch-approvals', 'uid': uid(2)},
        'registration': '0123456789abcdef', 'slot': 'default--notebook', 'approvalUsers': ['admin@example.test']}
    obj = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': config['configMap']['name'],
        'namespace': 'saw-alice', 'uid': uid(2), 'resourceVersion': '1'}, 'data': {}}
    encoded = base64.b64encode(gzip.compress(b'public-policy')).decode()
    pod = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'namespace': 'saw-alice', 'name': 'notebook',
        'uid': uid(3), 'resourceVersion': '1', 'annotations': {a.ANNOTATION: encoded},
        'labels': {'openshell.ai/boundary-role': 'workload'}, 'ownerReferences': [{'name': config['slot'], 'kind': 'Sandbox', 'apiVersion': 'agents.x-k8s.io/v1beta1', 'uid': uid(5)}]},
        'spec': {'runtimeClassName': 'kata-remote', 'schedulingGates': [{'name': launch.GATE}], 'containers': []}}
    ns = {'kind': 'Namespace', 'metadata': config['namespace']}
    rc = {'kind': 'RuntimeClass', 'metadata': {'name': 'kata-remote', 'uid': uid(4)}, 'handler': 'kata-remote'}
    request = launch.capture(pod, ns, rc, BOUNDARY, authority=config)
    return config, obj, request, encoded


def published(setup, *, role='workload', number=3):
    config, obj, request, encoded = copy.deepcopy(setup)
    request['pod']['uid'] = uid(number)
    request['instance']['role'] = role
    patch = m.publish_patch(obj, config, BOUNDARY, request, encoded, role, REVIEW)
    result = copy.deepcopy(obj)
    result['data'] = patch[-1]['value']
    result['metadata']['resourceVersion'] = str(int(obj['metadata']['resourceVersion']) + 1)
    return config, result, request, encoded, patch


def test_publish_is_atomic_and_has_no_side_effects(setup):
    original = copy.deepcopy(setup)
    config, obj, request, encoded, patch = published(setup)
    assert setup == original
    assert patch[:2] == [{'op': 'test', 'path': '/metadata/uid', 'value': uid(2)},
                         {'op': 'test', 'path': '/metadata/resourceVersion', 'value': '1'}]
    assert m.verify_entry(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW) == a.digest(obj['data'])
    assert obj['data'][f'pod.{uid(3)}.reviewSHA256'] == REVIEW
    assert obj['data'][f'pod.{uid(3)}.requestSHA256'] == a.digest(request)
    assert m.publish_patch(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW) == []


@pytest.mark.parametrize('change', ['config-uid', 'namespace', 'owner-reference', 'deleting', 'immutable', 'binary-data'])
def test_changed_authority_identity_stops_publication(setup, change):
    config, obj, request, encoded = setup
    if change == 'config-uid': obj['metadata']['uid'] = uid(999)
    elif change == 'namespace': obj['metadata']['namespace'] = 'foreign'
    elif change == 'owner-reference': obj['metadata']['ownerReferences'] = [{'uid': uid(999)}]
    elif change == 'deleting': obj['metadata']['deletionTimestamp'] = '2026-01-01T00:00:00Z'
    elif change == 'immutable': obj['immutable'] = True
    else: obj['binaryData'] = {'private-input': 'not-used'}
    with pytest.raises(m.AuthorityError, match='^ConfidentialLaunchAuthorityChanged$'):
        m.publish_patch(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW)


@pytest.mark.parametrize('change', ['namespace', 'boundary', 'unknown-field', 'schema', 'class', 'uid', 'initdata', 'role'])
def test_foreign_or_changed_review_cannot_create_entry(setup, change):
    config, obj, request, encoded = setup
    role = 'workload'
    if change == 'namespace': request['namespace']['uid'] = uid(999)
    elif change == 'boundary': request['boundarySHA256'] = 'c' * 64
    elif change == 'unknown-field': request['api_key'] = 'private-input'
    elif change == 'schema': request['schemaVersion'] = True
    elif change == 'class': request['runtimeClass']['sha256'] = 'private-input'
    elif change == 'uid': request['pod']['uid'] = 'private-input/foreign'
    elif change == 'initdata': encoded = base64.b64encode(gzip.compress(b'foreign')).decode()
    else: role = 'private-input'
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceReviewRejected$') as error:
        m.publish_patch(obj, config, BOUNDARY, request, encoded, role, REVIEW)
    assert 'private-input' not in str(error.value)


def test_old_instance_must_be_revoked_before_replacement(setup):
    config, obj, request, encoded, _ = published(setup)
    replacement = copy.deepcopy(request)
    replacement['pod']['uid'] = uid(5)
    with pytest.raises(m.AuthorityError, match='^ConfidentialPreviousInstanceApprovalPresent$'):
        m.publish_patch(obj, config, BOUNDARY, replacement, encoded, 'workload', REVIEW)
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceReviewRejected$'):
        m.publish_patch(obj, config, BOUNDARY, request, encoded, 'supervisor', REVIEW)


def test_other_roles_remain_bound_and_revocation_is_exact(setup):
    config, obj, request, encoded, _ = published(setup)
    for role, number in [('supervisor', 5), ('initializer', 6)]:
        next_request = copy.deepcopy(request)
        next_request['pod']['uid'] = uid(number)
        next_request['instance']['role'] = role
        patch = m.publish_patch(obj, config, BOUNDARY, next_request, encoded, role, REVIEW)
        obj['data'] = patch[-1]['value']
        obj['metadata']['resourceVersion'] = str(int(obj['metadata']['resourceVersion']) + 1)
    entry = m.entry_from_request(config, BOUNDARY, request, encoded, 'workload', REVIEW)
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceApprovalChanged$'):
        m.revoke_patch(obj, config, BOUNDARY, uid(3), 'c' * 64)
    patch = m.revoke_patch(obj, config, BOUNDARY, uid(3), a.digest(entry))
    obj['data'] = patch[-1]['value']
    assert not any(k.startswith('pod.' + uid(3) + '.') for k in obj['data'])
    assert obj['data']['pod.' + uid(5) + '.role'] == 'supervisor'
    assert obj['data']['pod.' + uid(6) + '.role'] == 'initializer'
    assert m.revoke_patch(obj, config, BOUNDARY, uid(3), a.digest(entry)) == []
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceApprovalMissing$'):
        m.verify_entry(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW)


@pytest.mark.parametrize('change', ['extra-field', 'partial', 'wrong-root', 'wrong-measurement', 'oversized'])
def test_malformed_public_data_fails_closed(setup, change):
    config, obj, request, encoded, _ = published(setup)
    if change == 'extra-field': obj['data'][f'pod.{uid(3)}.api_key'] = 'private-input'
    elif change == 'partial': del obj['data'][f'pod.{uid(3)}.role']
    elif change == 'wrong-root': obj['data']['namespaceUID'] = uid(999)
    elif change == 'wrong-measurement': obj['data'][f'pod.{uid(3)}.initdataSHA256'] = 'c' * 64
    else: obj['data']['unknown'] = 'x' * m.MAX_BYTES
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceApprovalRejected$') as error:
        m.verify_entry(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW)
    assert 'private-input' not in str(error.value)


@pytest.mark.parametrize('user', ['*', 'system:serviceaccount:runtime:gateway', 'system:kube-controller-manager', 'private-input with spaces'])
def test_only_exact_administrator_users_can_be_configured(setup, user):
    config = setup[0]
    config['approvalUsers'] = [user]
    with pytest.raises(m.AuthorityError, match='^ConfidentialLaunchAuthorityRejected$'):
        m.configuration(config)


def test_publication_does_not_release_a_gate_or_grant_review(setup):
    # Records carry the separate measurement-review digest. They do not call
    # Trustee, approve themselves or remove a scheduling gate.
    config, obj, request, encoded, patch = published(setup)
    assert all(not e['path'].startswith('/spec/') for e in patch)
    assert m.verify_entry(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW)
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceApprovalChanged$'):
        m.verify_entry(obj, config, BOUNDARY, request, encoded, 'workload', 'c' * 64)


def test_initialization_has_no_instance_or_gate_authority(setup):
    config, obj, request, encoded = setup
    patch = m.initialize_patch(obj, config, BOUNDARY)
    assert set(patch[-1]['value']) == {'schemaVersion', 'registration', 'slot', 'namespaceUID', 'boundarySHA256'}
    obj['data'] = patch[-1]['value']
    assert m.initialize_patch(obj, config, BOUNDARY) == []
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceApprovalMissing$'):
        m.verify_entry(obj, config, BOUNDARY, request, encoded, 'workload', REVIEW)


def test_review_identity_rechecks_current_namespace_uid(setup):
    config = setup[0]
    pod = {'metadata': {'namespace': 'saw-alice', 'labels': {'openshell.ai/boundary-role': 'workload'},
        'ownerReferences': [{'kind': 'Sandbox', 'apiVersion': 'agents.x-k8s.io/v1beta1', 'name': config['slot'], 'uid': uid(9)}]}}
    identity = m.review_identity(pod, config['namespace'], config)
    assert identity['authoritySHA256'] == a.digest(config)
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceIdentityRejected$'):
        m.review_identity(pod, {'name': 'saw-alice', 'uid': uid(999)}, config)
    pod['metadata']['ownerReferences'][0]['apiVersion'] = 'foreign.example.test/v1'
    with pytest.raises(m.AuthorityError, match='^ConfidentialInstanceIdentityRejected$'):
        m.review_identity(pod, config['namespace'], config)
