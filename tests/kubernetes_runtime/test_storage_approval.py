"""Exact storage identity checks use synthetic public objects and no cluster."""
import copy

import pytest

from saw_kubernetes import attestation as a, launch_approval as launch, storage_approval as m


def uid(number):
    return f'00000000-0000-4000-8000-{number:012d}'


def obj(identity, **values):
    return {'metadata': {'uid': uid(identity)}, **values}


@pytest.fixture
def setup():
    namespace = 'saw-alice'
    control = 'storage-control'
    driver = control + '.disk.csi.saw.redhat.com'
    approval = {'schemaVersion': 1, 'role': 'workload', 'namespace': {'name': namespace, 'uid': uid(1)},
        'transport': {'namespace': control, 'namespaceUID': uid(2), 'driver': driver,
                      'storageClass': 'approved-disks', 'storageClassUID': uid(3)}, 'volumes': []}
    objects = {'/api/v1/namespaces/' + namespace: obj(1), '/api/v1/namespaces/' + control: obj(2),
        '/apis/storage.k8s.io/v1/storageclasses/approved-disks': obj(3, provisioner=driver, reclaimPolicy='Retain'),
        '/apis/storage.k8s.io/v1/volumeattachments': {'items': []}}
    pod = {'metadata': {'namespace': namespace}, 'spec': {'volumes': [], 'containers': [{
        'name': 'agent', 'securityContext': {'runAsUser': 65534, 'runAsGroup': 65534, 'runAsNonRoot': True}, 'volumeMounts': []}]}}
    paths = {'work': '/sandbox/workspace', 'gate': '/sandbox/.saw/gate-volume', 'audit': '/sandbox/.saw/audit-volume'}
    for index, role in enumerate(['work', 'gate', 'audit']):
        number = index * 3 + 10
        claim, pv, record = role + '-claim', 'pvc-' + role, role + '-record'
        disk = '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/test-rg/providers/Microsoft.Compute/disks/' + pv
        entry = {'role': role, 'claimName': claim, 'claimUID': uid(number), 'pvName': pv, 'pvUID': uid(number+1),
                 'recordName': record, 'recordUID': uid(number+2), 'volumeID': disk}
        approval['volumes'].append(entry)
        objects[f'/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim}'] = obj(number,
            spec={'volumeName': pv, 'storageClassName': 'approved-disks', 'accessModes': ['ReadWriteOnce']}, status={'phase': 'Bound'})
        objects['/api/v1/persistentvolumes/' + pv] = obj(number+1, spec={
            'claimRef': {'namespace': namespace, 'name': claim, 'uid': uid(number)}, 'storageClassName': 'approved-disks',
            'persistentVolumeReclaimPolicy': 'Retain', 'csi': {'driver': driver, 'volumeHandle': disk, 'fsType': 'ext4'}}, status={'phase': 'Bound'})
        objects[f'/apis/confidentialcontainers.org/v1alpha1/namespaces/{control}/peerpodvolumes/{record}'] = obj(number+2,
            spec={'volumeName': pv, 'volumeID': pv})
        pod['spec']['volumes'].append({'name': role, 'persistentVolumeClaim': {'claimName': claim}})
        pod['spec']['containers'][0]['volumeMounts'].append({'name': role, 'mountPath': paths[role], 'readOnly': role == 'gate'})
    return pod, approval, objects


def test_read_only_check_binds_all_three_identities(setup):
    pod, approval, objects = setup
    original = copy.deepcopy(setup)
    calls = []
    def read(path):
        assert '/secrets/' not in path
        calls.append(path)
        return objects[path]
    assert m.verify(pod, approval, read) == a.digest(approval)
    assert setup == original
    assert len(calls) == 13


@pytest.mark.parametrize('kind,index', [('claim', 0), ('pv', 1), ('record', 2)])
def test_replaced_objects_fail_with_safe_reason(setup, kind, index):
    pod, approval, objects = setup
    victim, = [o for o in objects.values() if o.get('metadata', {}).get('uid') == uid(10 + index)]
    victim['metadata']['uid'] = uid(900)
    with pytest.raises(m.StorageError, match='^ConfidentialStorageIdentityChanged$'):
        m.verify(pod, approval, objects.__getitem__)


@pytest.mark.parametrize('change', ['foreign-namespace', 'claim-pending', 'disk', 'driver', 'reclaim',
    'filesystem', 'secret-reference', 'attached', 'incomplete-inventory', 'writable-gate', 'subpath', 'application-uid', 'extra-pvc'])
def test_changed_storage_or_mounts_block_release(setup, change):
    pod, approval, objects = setup
    pvc = objects['/api/v1/namespaces/saw-alice/persistentvolumeclaims/work-claim']
    pv = objects['/api/v1/persistentvolumes/pvc-work']
    if change == 'foreign-namespace': pod['metadata']['namespace'] = 'foreign'
    elif change == 'claim-pending': pvc['status']['phase'] = 'Pending'
    elif change == 'disk': pv['spec']['csi']['volumeHandle'] += '-foreign'
    elif change == 'driver': pv['spec']['csi']['driver'] = 'foreign.example'
    elif change == 'reclaim': pv['spec']['persistentVolumeReclaimPolicy'] = 'Delete'
    elif change == 'filesystem': pv['spec']['csi']['fsType'] = 'xfs'
    elif change == 'secret-reference': pv['spec']['csi']['nodeStageSecretRef'] = {'name': 'private-input'}
    elif change == 'attached': objects['/apis/storage.k8s.io/v1/volumeattachments']['items'] = [{'spec': {'source': {'persistentVolumeName': 'pvc-work'}}}]
    elif change == 'incomplete-inventory': objects['/apis/storage.k8s.io/v1/volumeattachments']['metadata'] = {'continue': 'token'}
    elif change == 'writable-gate': pod['spec']['containers'][0]['volumeMounts'][1]['readOnly'] = False
    elif change == 'subpath': pod['spec']['containers'][0]['volumeMounts'][0]['subPath'] = 'directory'
    elif change == 'application-uid': pod['spec']['containers'][0]['securityContext']['runAsUser'] = 0
    else: pod['spec']['volumes'].append({'name': 'extra', 'persistentVolumeClaim': {'claimName': 'extra'}})
    with pytest.raises(m.StorageError) as error:
        m.verify(pod, approval, objects.__getitem__)
    assert 'private-input' not in str(error.value)


def test_initializer_requires_its_own_writable_mount_shape(setup):
    pod, approval, objects = setup
    approval['role'] = 'initializer'
    app = pod['spec']['containers'][0]
    app['name'] = 'initializer'
    for mount in app['volumeMounts']:
        mount.update(mountPath='/' + mount['name'], readOnly=False)
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)
    app['volumeMounts'][1]['readOnly'] = True
    with pytest.raises(m.StorageError):
        m.verify(pod, approval, objects.__getitem__)


def test_other_owners_attachments_are_outside_this_disk_set(setup):
    pod, approval, objects = setup
    objects['/apis/storage.k8s.io/v1/volumeattachments']['items'] = [{'spec': {'source': {'persistentVolumeName': 'other-owner'}}}]
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)


def test_privileged_helper_cannot_omit_its_storage_approval():
    pod = {'spec': {'containers': [{'name': 'azure-disk-helper', 'securityContext': {'privileged': True}}]}}
    with pytest.raises(launch.LaunchError, match='^ConfidentialStorageApprovalRequired$'):
        launch._storage_check(pod, None, None)


def test_launch_request_binds_the_checked_storage_snapshot(setup):
    pod, approval, objects = setup
    assert launch._storage_check(pod, approval, objects.__getitem__) == {'storageSHA256': a.digest(approval)}


def test_capture_binds_storage_and_rechecks_replaced_pv(setup):
    import base64
    import gzip

    pod, approval, objects = setup
    pod.update(apiVersion='v1', kind='Pod')
    pod['metadata'].update(name='notebook', uid=uid(100), resourceVersion='1',
        annotations={a.ANNOTATION: base64.b64encode(gzip.compress(b'measured-public-config')).decode()})
    pod['spec'].update(runtimeClassName='kata-remote', schedulingGates=[{'name': launch.GATE}])
    namespace = {'kind': 'Namespace', 'metadata': {'name': 'saw-alice', 'uid': uid(1)}}
    runtime = {'kind': 'RuntimeClass', 'metadata': {'name': 'kata-remote', 'uid': uid(101)}, 'handler': 'kata-remote'}
    first = launch.capture(pod, namespace, runtime, 'a' * 64, storage=approval, read=objects.__getitem__)
    assert first['storageSHA256'] == a.digest(approval)
    objects['/api/v1/persistentvolumes/pvc-work']['metadata']['uid'] = uid(999)
    with pytest.raises(launch.LaunchError, match='^ConfidentialStorageIdentityChanged$'):
        launch.capture(pod, namespace, runtime, 'a' * 64, storage=approval, read=objects.__getitem__)


def test_pinned_backend_default_matches_the_qualified_lab_pv(setup):
    pod, approval, objects = setup
    for value in approval['volumes']:
        objects['/api/v1/persistentvolumes/' + value['pvName']]['spec']['csi'].pop('fsType')
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)
    objects['/apis/storage.k8s.io/v1/storageclasses/approved-disks']['parameters'] = {'csi.storage.k8s.io/fstype': 'xfs'}
    with pytest.raises(m.StorageError):
        m.verify(pod, approval, objects.__getitem__)


def test_guest_plan_rejects_disks_outside_its_approved_group(setup):
    pod, approval, objects = setup
    gate = approval['volumes'][1]
    changed = gate['volumeID'].replace('/resourceGroups/test-rg/', '/resourceGroups/foreign-rg/')
    gate['volumeID'] = changed
    objects['/api/v1/persistentvolumes/' + gate['pvName']]['spec']['csi']['volumeHandle'] = changed
    with pytest.raises(m.StorageError):
        m.verify(pod, approval, objects.__getitem__)


def native_arguments(approval):
    plan = [{k: v[k] for k in ('role', 'pvName', 'pvUID', 'claimName', 'claimUID', 'recordUID', 'volumeID')}
            | {'readOnly': v['role'] == 'gate' and approval['role'] == 'workload'} for v in approval['volumes']]
    return ['--endpoint=/csi/guest.sock', '--target-endpoint=/csi/backend.sock', '--ownership-socket=/csi/ownership.sock',
            '--namespace=' + approval['transport']['namespace'], '--v=0',
            '--volume-plan-json=' + a.canonical(plan), '--workspace-binding-json=' + a.canonical(approval['workspaceBinding'])]


@pytest.fixture
def bound_setup(setup):
    import hashlib
    import json

    control = 'saw-ppvc-0123456789abcdef'
    pod, approval, objects = json.loads(json.dumps(setup).replace('storage-control', control).replace('approved-disks', control))
    for v in approval['volumes']:
        prefix = f'/apis/confidentialcontainers.org/v1alpha1/namespaces/{control}/peerpodvolumes/'
        objects[prefix + v['pvName']] = objects.pop(prefix + v['recordName'])
        v['recordName'] = v['pvName']
    binding = {'schemaVersion': 1, 'registration': 'fedcba9876543210', 'namespace': 'saw-alice', 'namespaceUID': uid(1),
        'transportNamespace': control, 'transportNamespaceUID': uid(2), 'serviceAccount': 'storage-guest',
        'serviceAccountUID': uid(200), 'apiServer': 'https://api.example.test:443',
        'apiCASHA256': hashlib.sha256(b'public-test-ca').hexdigest(), 'claims': [v['claimName'] for v in approval['volumes']]}
    approval['workspaceBinding'] = binding
    objects['/api/v1/namespaces/saw-alice/serviceaccounts/storage-guest'] = obj(200)
    objects['/api/v1/namespaces/saw-alice/configmaps/kube-root-ca.crt'] = {'data': {'ca.crt': 'public-test-ca'}}
    pod['metadata'].update(uid=uid(100), annotations={m.TARGET_PATH_ANNOTATION: m.target_paths({'metadata': {'uid': uid(100)}}, approval)})
    pod['spec'].update(serviceAccountName='storage-guest', automountServiceAccountToken=False)
    projection = {'defaultMode': 0o400, 'sources': [
        {'serviceAccountToken': {'audience': 'https://kubernetes.default.svc', 'expirationSeconds': 600, 'path': 'token'}},
        {'configMap': {'name': 'kube-root-ca.crt', 'items': [{'key': 'ca.crt', 'path': 'ca.crt'}]}},
        {'downwardAPI': {'items': [{'path': 'namespace', 'fieldRef': {'fieldPath': 'metadata.namespace'}}]}}]}
    pod['spec']['volumes'].append({'name': 'api-identity', 'projected': projection})
    env = [{'name': name, 'valueFrom': {'fieldRef': {'fieldPath': path}}} for name, path in (
        ('POD_NAME', 'metadata.name'), ('POD_NAME_SPACE', 'metadata.namespace'), ('POD_UID', 'metadata.uid'), ('POD_NODE_NAME', 'spec.nodeName'))]
    env += [{'name': 'KUBERNETES_SERVICE_HOST', 'value': 'api.example.test'}, {'name': 'KUBERNETES_SERVICE_PORT', 'value': '443'}]
    pod['spec']['containers'].append({'name': 'volume-wrapper', 'command': ['/usr/local/bin/csi-podvm-wrapper'],
        'args': native_arguments(approval), 'env': env,
        'volumeMounts': [{'name': 'api-identity', 'mountPath': '/var/run/secrets/kubernetes.io/serviceaccount', 'readOnly': True}]})
    return pod, approval, objects


def test_launch_storage_snapshot_binds_native_api_identity(bound_setup):
    pod, approval, objects = bound_setup
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)
    assert launch._storage_check(pod, approval, objects.__getitem__) == {'storageSHA256': a.digest(approval)}


@pytest.mark.parametrize('change', ['no-binding', 'wrong-account', 'changed-account', 'changed-ca', 'foreign-endpoint',
    'kubeconfig', 'binding-flag', 'plan-flag', 'token-mount', 'foreign-ca-projection', 'token-audience', 'extra-binding-field'])
def test_changed_native_identity_blocks_launch(bound_setup, change):
    pod, approval, objects = bound_setup
    wrapper = pod['spec']['containers'][1]
    if change == 'no-binding': approval.pop('workspaceBinding')
    elif change == 'wrong-account': pod['spec']['serviceAccountName'] = 'foreign'
    elif change == 'changed-account': objects['/api/v1/namespaces/saw-alice/serviceaccounts/storage-guest']['metadata']['uid'] = uid(999)
    elif change == 'changed-ca': objects['/api/v1/namespaces/saw-alice/configmaps/kube-root-ca.crt']['data']['ca.crt'] = 'foreign'
    elif change == 'foreign-endpoint': wrapper['env'][-2]['value'] = 'foreign.example.test'
    elif change == 'kubeconfig': wrapper['env'].append({'name': 'KUBECONFIG', 'value': '/private-input'})
    elif change == 'binding-flag': wrapper['args'].append('-workspace-binding-json=private-input')
    elif change == 'plan-flag': wrapper['args'][-2] = '--volume-plan-json=private-input'
    elif change == 'token-mount': pod['spec']['containers'][0]['volumeMounts'].append(copy.deepcopy(wrapper['volumeMounts'][0]))
    elif change == 'foreign-ca-projection': pod['spec']['volumes'][-1]['projected']['sources'][1]['configMap']['name'] = 'foreign'
    elif change == 'token-audience': pod['spec']['volumes'][-1]['projected']['sources'][0]['serviceAccountToken']['audience'] = '*'
    else: approval['workspaceBinding']['api_key'] = 'private-input'
    with pytest.raises(m.StorageError) as error:
        m.verify(pod, approval, objects.__getitem__)
    assert 'private-input' not in str(error.value)


def test_unavailable_api_ca_returns_dependency_reason(bound_setup):
    pod, approval, objects = bound_setup
    del objects['/api/v1/namespaces/saw-alice/configmaps/kube-root-ca.crt']
    with pytest.raises(m.StorageError, match='^ConfidentialStorageDependencyUnavailable$'):
        m.verify(pod, approval, objects.__getitem__)


def test_initializer_native_plan_requires_writable_gate(bound_setup):
    pod, approval, objects = bound_setup
    approval['role'] = 'initializer'
    app, wrapper = pod['spec']['containers']
    app['name'] = 'initializer'
    for mount in app['volumeMounts']:
        mount.update(mountPath='/' + mount['name'], readOnly=False)
    with pytest.raises(m.StorageError):
        m.verify(pod, approval, objects.__getitem__)
    wrapper['args'] = native_arguments(approval)
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)


@pytest.mark.parametrize('change', ['missing', 'foreign-pod', 'foreign-volume', 'order', 'wildcard'])
def test_native_storage_requires_exact_pod_targets(bound_setup, change):
    pod, approval, objects = bound_setup
    annotations = pod['metadata']['annotations']
    key = m.TARGET_PATH_ANNOTATION
    if change == 'missing': del annotations[key]
    elif change == 'foreign-pod': annotations[key] = annotations[key].replace(uid(100), uid(999))
    elif change == 'foreign-volume': annotations[key] += ',/var/lib/kubelet/pods/foreign/volumes/extra/mount'
    elif change == 'order': annotations[key] = ','.join(reversed(annotations[key].split(',')))
    else: annotations[key] = annotations[key].replace(uid(100), '*')
    with pytest.raises(m.StorageError, match='^ConfidentialStorageTargetRejected$'):
        m.verify(pod, approval, objects.__getitem__)


def test_targets_use_whole_mounts_and_have_no_mutating_side_effects(bound_setup):
    pod, approval, objects = bound_setup
    original = copy.deepcopy(bound_setup)
    expected = ','.join('/var/lib/kubelet/pods/' + uid(100)
        + '/volumes/kubernetes.io~csi/' + v['pvName'] + '/mount' for v in approval['volumes'])
    assert m.target_paths(pod, approval) == expected
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)
    assert bound_setup == original


@pytest.fixture
def reserved_storage(bound_setup):
    pod, approval, objects = bound_setup
    pod.update(apiVersion='v1', kind='Pod')
    pod['metadata'].update(name='notebook', resourceVersion='1',
        labels={'openshell.ai/boundary-role': 'workload'},
        ownerReferences=[{'kind': 'Sandbox', 'apiVersion': 'agents.x-k8s.io/v1beta1',
                          'name': 'default--notebook', 'uid': uid(300)}])
    pod['metadata']['annotations'].pop(m.TARGET_PATH_ANNOTATION)
    pod['spec'].update(runtimeClassName='kata-remote', schedulingGates=[{'name': launch.GATE}])
    namespace = {'kind': 'Namespace', 'metadata': copy.deepcopy(approval['namespace'])}
    runtime = {'kind': 'RuntimeClass', 'metadata': {'name': 'kata-remote', 'uid': uid(301)}, 'handler': 'kata-remote'}
    config = {'schemaVersion': 1, 'namespace': copy.deepcopy(approval['namespace']),
        'configMap': {'name': 'launch-approvals', 'uid': uid(302)},
        'registration': approval['workspaceBinding']['registration'], 'slot': 'default--notebook',
        'approvalUsers': ['admin@example.test']}
    return pod, namespace, runtime, approval, objects, config


def bind_reserved(values):
    pod, namespace, runtime, approval, objects, config = values
    return launch.storage_binding_patch(pod, namespace, runtime, 'a' * 64,
        pod['metadata']['uid'], launch.pod_digest(pod), storage=approval,
        read=objects.__getitem__, authority=config)


def test_storage_binding_uses_actual_uid_and_preserves_all_gates(reserved_storage):
    pod, namespace, runtime, approval, objects, config = reserved_storage
    original = copy.deepcopy(reserved_storage)
    patch, request = bind_reserved(reserved_storage)
    assert reserved_storage == original
    assert patch[:3] == [
        {'op': 'test', 'path': '/metadata/uid', 'value': uid(100)},
        {'op': 'test', 'path': '/metadata/resourceVersion', 'value': '1'},
        {'op': 'test', 'path': '/spec/schedulingGates', 'value': [{'name': launch.GATE}]}]
    assert patch[-1]['path'] == '/metadata/annotations'
    assert patch[-1]['value'][m.TARGET_PATH_ANNOTATION] == m.target_paths(pod, approval)
    pod['metadata']['annotations'] = patch[-1]['value']
    assert launch.reservation_request(pod, namespace, runtime, 'a' * 64, storage=approval,
                          read=objects.__getitem__, authority=config) == request
    assert request['initdataPending'] is True and 'initdataSHA256' not in request
    assert a.ANNOTATION not in pod['metadata']['annotations']
    assert pod['spec']['schedulingGates'] == [{'name': launch.GATE}]


@pytest.mark.parametrize('change', ['foreign-target', 'scheduled', 'no-gate', 'authority-missing', 'changed-pv', 'foreign-registration'])
def test_storage_binding_rejects_changed_or_ungated_inputs(reserved_storage, change):
    pod, _, _, approval, objects, _ = reserved_storage
    if change == 'foreign-target': pod['metadata']['annotations'][m.TARGET_PATH_ANNOTATION] = '/private-input'
    elif change == 'scheduled': pod['spec']['nodeName'] = 'worker'
    elif change == 'no-gate': pod['spec']['schedulingGates'] = []
    elif change == 'authority-missing': reserved_storage = (*reserved_storage[:-1], None)
    elif change == 'foreign-registration': reserved_storage[-1]['registration'] = '0123456789abcdef'
    else: objects['/api/v1/persistentvolumes/' + approval['volumes'][0]['pvName']]['metadata']['uid'] = uid(999)
    with pytest.raises(launch.LaunchError) as error:
        bind_reserved(reserved_storage)
    assert '/private-input' not in str(error.value)


def test_storage_capture_is_blocked_until_targets_are_bound(reserved_storage):
    import base64
    import gzip
    pod, namespace, runtime, approval, objects, config = reserved_storage
    pod['metadata']['annotations'][a.ANNOTATION] = base64.b64encode(gzip.compress(b'public-policy')).decode()
    with pytest.raises(launch.LaunchError, match='^ConfidentialStorageTargetRejected$'):
        launch.capture(pod, namespace, runtime, 'a' * 64, storage=approval,
                       read=objects.__getitem__, authority=config)


def test_create_reservation_defers_targets_until_api_assigns_uid(reserved_storage):
    pod, namespace, runtime, approval, objects, config = reserved_storage
    manifest = copy.deepcopy(pod)
    for key in ['uid', 'resourceVersion']:
        del manifest['metadata'][key]
    result = launch.reservation_manifest(manifest, namespace, runtime, 'a' * 64,
        storage=approval, read=objects.__getitem__, authority=config)
    assert m.TARGET_PATH_ANNOTATION not in result['metadata']['annotations']
    assert 'uid' not in result['metadata']
    assert result['spec']['schedulingGates'] == [{'name': launch.GATE}]
    manifest['metadata']['annotations'][m.TARGET_PATH_ANNOTATION] = m.target_paths(pod, approval)
    with pytest.raises(launch.LaunchError, match='^ConfidentialStorageReservationTargetRejected$'):
        launch.reservation_manifest(manifest, namespace, runtime, 'a' * 64,
            storage=approval, read=objects.__getitem__, authority=config)


def test_binding_rejects_a_stale_pod_snapshot(reserved_storage):
    pod, namespace, runtime, approval, objects, config = reserved_storage
    expected = launch.pod_digest(pod)
    pod['metadata']['labels']['changed'] = 'yes'
    with pytest.raises(launch.LaunchError, match='^ConfidentialStorageBindingRejected$'):
        launch.storage_binding_patch(pod, namespace, runtime, 'a' * 64, uid(100), expected,
            storage=approval, read=objects.__getitem__, authority=config)


@pytest.mark.parametrize('field', sorted(m.ACTIVE_RECORD_FIELDS))
def test_old_storage_requests_block_a_new_launch(setup, field):
    pod, approval, objects = setup
    record = objects['/apis/confidentialcontainers.org/v1alpha1/namespaces/storage-control/peerpodvolumes/work-record']
    record['spec'][field] = 'private-input'
    with pytest.raises(m.StorageError, match='^ConfidentialStorageStillInUse$') as error:
        m.verify(pod, approval, objects.__getitem__)
    assert 'private-input' not in str(error.value)


@pytest.mark.parametrize('status', [{'state': 'nodePublishVolumeApplied'}, {'state': 'nodeUnpublishVolumeCached'},
    {'state': 'nodePublishVolumeFailed'}, {'reason': 'GuestMountFailed'}])
def test_incomplete_record_cleanup_blocks_a_new_launch(setup, status):
    pod, approval, objects = setup
    record = objects['/apis/confidentialcontainers.org/v1alpha1/namespaces/storage-control/peerpodvolumes/gate-record']
    record['status'] = status
    with pytest.raises(m.StorageError, match='^ConfidentialStorageStillInUse$'):
        m.verify(pod, approval, objects.__getitem__)


def test_exact_empty_record_fields_match_the_pinned_cleanup(setup):
    pod, approval, objects = setup
    for value in approval['volumes']:
        path = '/apis/confidentialcontainers.org/v1alpha1/namespaces/storage-control/peerpodvolumes/' + value['recordName']
        record = objects[path]
        record['spec'].update({field: '' for field in m.ACTIVE_RECORD_FIELDS})
        record['status'] = {'state': ''}
    assert m.verify(pod, approval, objects.__getitem__) == a.digest(approval)


def test_unknown_record_authority_is_not_ignored(setup):
    pod, approval, objects = setup
    record = objects['/apis/confidentialcontainers.org/v1alpha1/namespaces/storage-control/peerpodvolumes/audit-record']
    record['spec']['unknownBinding'] = 'private-input'
    with pytest.raises(m.StorageError, match='^ConfidentialStorageApprovalRejected$'):
        m.verify(pod, approval, objects.__getitem__)
