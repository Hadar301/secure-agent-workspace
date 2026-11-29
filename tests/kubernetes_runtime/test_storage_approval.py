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
