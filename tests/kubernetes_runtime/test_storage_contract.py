"""Schema-3 storage contracts use public data and no cluster or credentials."""
import base64
import copy
from datetime import datetime, timedelta, timezone
import gzip
import json
import os
from pathlib import Path
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

from saw_kubernetes import attestation as a, guest_initialize, launch_approval, storage_approval, storage_contract as m, storage_admission
from .test_storage_approval import setup, bound_setup, uid

ROOT = Path(__file__).resolve().parents[2]


def ready_policy(obj):
    """Synthetic API status. This does not qualify a live policy."""
    if obj.get('kind')=='ValidatingAdmissionPolicy':
        obj['metadata']['generation']=1
        obj['status']={'observedGeneration':1,'typeChecking':{}}
    return obj


def approved_settings():
    """Use the pinned vendor rules and fixture data, not a mock validator."""
    base = ROOT / 'tests/fixtures/confidential'
    original_pod = json.loads((base/'crio-pod.json').read_text())
    original_data = json.loads((base/'crio-generator-data.json').read_text())
    rules = (base/'osc-1.13-rules.rego').read_text()
    policies = {}
    for role in ('supervisor', 'workload'):
        pod, data = copy.deepcopy((original_pod, original_data))
        container = pod['spec']['containers'][0]
        oci = data['containers'][1]['OCI']
        container['name'] = 'supervisor' if role == 'supervisor' else 'agent'
        oci['Annotations']['io.kubernetes.cri.container-name'] = container['name']
        if role == 'supervisor':
            container['command'] = ['/usr/local/bin/saw-credential-proxy', 'supervise', '/openshell-supervisor',
                '--upstream-proxy', 'http://127.0.0.1:3128', '--upstream-proxy-ca-bundle', '/run/openshell/saw-proxy-ca.pem']
            policy = {'markerPrefix': 'saw-cred', 'allowHosts': ['integrate.api.nvidia.com'], 'profiles': {'nvidia': ['integrate.api.nvidia.com']},
                'bindings': [{'secret': 'inference', 'key': 'api_key', 'providers': ['nvidia']}]}
            raw = a.supervisor_bootstrap(policy, 'alice', 'fedcba9876543210')
            container['env'] = [{'name': a.BOOTSTRAP_ENV, 'value': raw}]
            oci['Process']['Env'].append(a.BOOTSTRAP_ENV + '=' + raw)
        else:
            container['command'] = ['/.openshell/runtime/openshell-sandbox', '--bootstrap', '/.openshell/state/bootstrap/boundary.json']
        oci['Process']['Args'] = container['command']
        policies[role] = {'pod': pod, 'template': a.compile_launch_policy(pod, rules + '\n\npolicy_data := ' + json.dumps(data))}
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'trustee.example.test')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
        .not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())
    image = original_pod['spec']['containers'][0]['image']
    paths = {'peerPods': '/api/v1/namespaces/openshift-sandboxed-containers-operator/configmaps/peer-pods-cm',
        'trustee': '/apis/apps/v1/namespaces/trustee/deployments/kbs',
        'trusteeConfig': '/apis/confidentialcontainers.org/v1alpha1/namespaces/trustee/kbsconfigs/kbs',
        **{key: '/api/v1/namespaces/trustee/configmaps/' + value for key,value in {
            'attestationPolicy': 'attestation', 'resourcePolicy': 'resources', 'referenceValues': 'values', 'qualification': 'qualification'}.items()}}
    return {'enabled': True, 'schemaVersion': 2, 'tee': 'snp', 'kbsURL': 'https://trustee.example.test', 'kbsCA': cert,
        'policyDigest': a.digest({'default/notebook': policies}), 'referenceSet': 'd'*64,
        'launchPolicies': {'default/notebook': policies},
        'imagePolicy': {'default': [{'type': 'reject'}], 'transports': {'docker': {
            'registry.example.test': [{'type': 'sigstoreSigned', 'keyPath': '/public/signing.pem'}]}}},
        'driver': {'capability': a.CAPABILITY, 'sourceRevision': 'c'*40, 'gatewayImage': image, 'supervisorImage': image},
        'references': {key: {'path': path, 'uid': uid(500+i), 'sha256': 'e'*64} for i,(key,path) in enumerate(paths.items())}}


@pytest.fixture
def enrolled(bound_setup):
    pod, storage, objects = bound_setup
    identity = {'owner': 'alice', 'subject': uid(300), 'installation': uid(301),
        'registration': storage['workspaceBinding']['registration'], 'workspace': 'default', 'sandbox': 'notebook'}
    runtime = {'kind': 'RuntimeClass', 'metadata': {'name': 'kata-remote', 'uid': uid(401)}, 'handler': 'kata-remote',
        'scheduling': {'nodeSelector': {'node-role.kubernetes.io/kata-oc': ''}}}
    objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'] = runtime
    objects['/api/v1/nodes/worker-canary'] = {'metadata': {'name': 'worker-canary', 'uid': uid(400),
        'labels': {'kubernetes.io/hostname': 'worker-canary', 'node-role.kubernetes.io/kata-oc': ''}},
        'status': {'conditions': [{'type': 'Ready', 'status': 'True'}]}}
    config = {'schemaVersion': 3, 'identity': identity, 'namespace': storage['namespace'],
        'runtimeClass': {'name': 'kata-remote', 'uid': uid(401),
            'sha256': a.digest({k: runtime.get(k) for k in ('handler','scheduling','overhead')})},
        'transportNode': {'name': 'worker-canary', 'uid': uid(400)}, 'attestation': approved_settings(),
        'authority': {'schemaVersion': 1, 'namespace': storage['namespace'], 'configMap': {'name': 'launch-approvals', 'uid': uid(402)},
            'registration': identity['registration'], 'slot': 'default--notebook', 'approvalUsers': ['admin@example.test']},
        'storage': storage, 'helperImage': 'registry.example.test/helper@sha256:'+'b'*64,
        'bundle': guest_initialize.configuration('alice', identity['subject'], 'default', 'notebook'), 'pods': {},
        'admission':{'policyUID':uid(700),'bindingUID':uid(701),'parentPolicyUID':uid(702),'parentBindingUID':uid(703),
            'parentPolicySHA256':'0'*64,'parentBindingSHA256':'0'*64}}
    app = copy.deepcopy(pod['spec']['containers'][0])
    app.update(image='registry.example.test/agent@sha256:'+'a'*64,
        command=['/.openshell/runtime/openshell-sandbox','--bootstrap','/.openshell/state/bootstrap/boundary.json'],
        securityContext=m._security(uid=65534))
    for mount in app['volumeMounts']: mount['mountPropagation'] = 'HostToContainer'
    for role in m.ROLES:
        expected = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'namespace': 'saw-alice',
            'labels': {'openshell.ai/boundary-role': role}, 'annotations': {'openshift.io/required-scc': storage['transport']['namespace']+'-guest'}},
            'spec': copy.deepcopy(pod['spec'])}
        spec = expected['spec']
        spec.update(runtimeClassName='kata-remote', nodeSelector={'kubernetes.io/hostname': 'worker-canary'},
            restartPolicy='Never', terminationGracePeriodSeconds=20, enableServiceLinks=False,
            securityContext={'fsGroup': 65534, 'supplementalGroupsPolicy': 'Strict'},
            schedulingGates=[{'name': a.MANUAL_LAUNCH_GATE}])
        selected = copy.deepcopy(app)
        if role == 'initializer':
            spec['activeDeadlineSeconds'] = 300
            selected.update(name='initializer', image='registry.example.test/initializer@sha256:'+'c'*64,
                command=['python3','-m','saw_kubernetes.guest_initialize'],
                env=[{'name': guest_initialize.ENVIRONMENT, 'value': a.canonical(config['bundle'])}])
            for mount in selected['volumeMounts']: mount.update(mountPath='/'+mount['name'], readOnly=False)
        spec['containers'] = [selected]
        selected['resources'] = {'requests':{'kata.peerpods.io/vm':'1'}, 'limits':{'kata.peerpods.io/vm':'1'}}
        spec['initContainers'] = m.helper_containers(config, role)
        for helper in spec['initContainers']: helper['resources'] = {}
        if role == 'workload':
            ready = {'name':'saw-volume-readiness', 'image':'registry.example.test/initializer@sha256:'+'c'*64,
                'command':['python3','-m','saw_kubernetes.guest_initialize'], 'args':['--verify-only'],
                'env':[{'name':guest_initialize.ENVIRONMENT,'value':a.canonical(config['bundle'])}],
                'securityContext':m._security(uid=65534), 'volumeMounts':[]}
            for mount in selected['volumeMounts']:
                ready['volumeMounts'].append({'name':mount['name'],'mountPath':'/'+mount['name'],
                    'mountPropagation':'HostToContainer','readOnly':mount['name']=='gate'})
            spec['initContainers'] += [ready, {'name':'openshell-sandbox-bootstrap','image':'registry.example.test/runtime@sha256:'+'d'*64,
                'command':['/openshell-sandbox','bootstrap'],'securityContext':m._security(uid=65534)}]
        spec['volumes'] += [{'name': 'guest-kubelet', 'hostPath': {'path': '/var/lib/kubelet', 'type': 'Directory'}},
            {'name': 'socket', 'emptyDir': {}}, {'name': 'tmp', 'emptyDir': {}}]
        if role == 'workload':
            spec['volumes'] += [{'name':name,'emptyDir':{'medium':'Memory'}} for name in
                ('openshell-runtime','openshell-runtime-state','openshell-run')] + [
                {'name':'openshell-pod-identity','downwardAPI':{'items':[{'path':'uid','fieldRef':{'fieldPath':'metadata.uid'}}]}},
                {'name':'openshell-sandbox-bootstrap','secret':{'secretName':'os-sandbox-01234567-89ab-4cde-8fab-0123456789ab-abcdef012345','defaultMode':0o440}}]
            selected['volumeMounts'] += [
                {'name':'openshell-runtime','mountPath':'/.openshell/runtime','readOnly':True},
                {'name':'openshell-runtime-state','mountPath':'/.openshell/state'},
                {'name':'openshell-pod-identity','mountPath':'/.openshell/pod-identity','readOnly':True},
                {'name':'openshell-run','mountPath':'/run'}]
            spec['initContainers'][-1]['volumeMounts'] = [
                {'name':'openshell-sandbox-bootstrap','mountPath':'/.openshell/bootstrap-input','readOnly':True},
                {'name':'openshell-runtime','mountPath':'/.openshell/runtime'},
                {'name':'openshell-runtime-state','mountPath':'/.openshell/state'}]
        if role == 'initializer':
            for volume in spec['volumes']:
                if 'persistentVolumeClaim' in volume: volume['persistentVolumeClaim']['readOnly'] = False
        config['pods'][role] = expected
    parent_name = 'saw-saw-alice-runtime'
    parent = {'metadata':{'name':parent_name,'uid':uid(702)},'spec':{'failurePolicy':'Fail','matchConstraints':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'saw-alice'}}},'matchConditions':[
        {'name':'confidential-storage-contract','expression':'!('+storage_admission.scope(storage['workspaceBinding']['serviceAccount'])+')'}]}}
    parent_binding = {'metadata':{'name':parent_name,'uid':uid(703)},'spec':{'policyName':parent_name,'validationActions':['Deny'], 'matchResources':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'saw-alice'}}}}}
    parent['metadata']['generation']=1
    parent['status']={'observedGeneration':1,'typeChecking':{}}
    config['admission']['parentPolicySHA256'] = a.digest(parent['spec'])
    config['admission']['parentBindingSHA256'] = a.digest(parent_binding['spec'])
    base = '/apis/admissionregistration.k8s.io/v1/'
    objects[base+'validatingadmissionpolicies/'+parent_name] = parent
    objects[base+'validatingadmissionpolicybindings/'+parent_name] = parent_binding
    for resource, item, identity in zip(['validatingadmissionpolicies','validatingadmissionpolicybindings'], storage_admission.resources(config), [uid(700),uid(701)]):
        item['metadata']['uid'] = identity
        ready_policy(item)
        objects[base+resource+'/'+item['metadata']['name']] = item
    return config, objects


def observed(enrolled, role='workload'):
    config, _ = enrolled
    pod = copy.deepcopy(config['pods'][role])
    pod['metadata'].update(name='notebook', uid=uid(100), resourceVersion='1',
        ownerReferences=[{'kind': 'Sandbox', 'apiVersion': 'agents.x-k8s.io/v1beta1', 'name': 'default--notebook', 'uid': uid(600), 'controller':True, 'blockOwnerDeletion':True}])
    if role == 'initializer':
        pod['metadata']['ownerReferences'][0].update(kind='Job', apiVersion='batch/v1', name='initialize-notebook')
        pod['metadata']['labels']['saw.redhat.com/slot'] = 'default--notebook'
        pod['metadata']['labels']['batch.kubernetes.io/job-name'] = 'initialize-notebook'
    pod['metadata']['annotations'].update({a.ANNOTATION: base64.b64encode(gzip.compress(b'public-reviewed-initdata')).decode(),
        storage_approval.TARGET_PATH_ANNOTATION: storage_approval.target_paths(pod, config['storage'])})
    return pod


def test_closed_schema_binds_all_authority_without_mutating_input(enrolled):
    config, _ = enrolled
    original = copy.deepcopy(config)
    assert m.validate(config) == config
    assert config == original


@pytest.mark.parametrize('role', m.ROLES)
def test_exact_role_and_storage_snapshot_pass(enrolled, role):
    config, objects = enrolled
    pod = observed(enrolled, role)
    assert m.verify(pod, config, objects.__getitem__) == {
        'storageBoundarySHA256': a.digest(config), 'storageSHA256': a.digest(m.snapshot(config, role))}


@pytest.mark.parametrize('change', ['extra', 'schema', 'owner', 'registration', 'namespace', 'authority', 'runtime',
    'worker', 'bundle', 'helper-image', 'helper-command', 'helper-env', 'helper-privilege', 'wrapper-privilege',
    'host-path', 'extra-sidecar', 'extra-volume', 'application-root', 'secret-env', 'unbounded-initializer', 'workload-deadline'])
def test_changed_enrolled_authority_or_helper_shape_is_rejected(enrolled, change):
    config, _ = enrolled
    spec = config['pods']['workload']['spec']
    if change == 'extra': config['unknown'] = 'private-input'
    elif change == 'schema': config['schemaVersion'] = True
    elif change == 'owner': config['identity']['owner'] = 'foreign'
    elif change == 'registration': config['identity']['registration'] = '0123456789abcdef'
    elif change == 'namespace': config['namespace']['uid'] = uid(999)
    elif change == 'authority': config['authority']['approvalUsers'] = ['system:serviceaccount:runtime:gateway']
    elif change == 'runtime': config['runtimeClass']['sha256'] = '*'
    elif change == 'worker': config['transportNode']['name'] = 'foreign-worker'
    elif change == 'bundle': config['bundle']['subject'] = uid(999)
    elif change == 'helper-image': spec['initContainers'][0]['image'] = 'registry.example.test/foreign:latest'
    elif change == 'helper-command': spec['initContainers'][0]['args'] = ['private-input']
    elif change == 'helper-env': spec['initContainers'][1]['env'].append({'name': 'KUBECONFIG', 'value': '/private-input'})
    elif change == 'helper-privilege': spec['initContainers'][0]['securityContext']['capabilities'] = {'add': ['ALL']}
    elif change == 'wrapper-privilege': spec['initContainers'][1]['securityContext']['privileged'] = True
    elif change == 'host-path': next(v for v in spec['volumes'] if v['name']=='guest-kubelet')['hostPath']['path'] = '/'
    elif change == 'extra-sidecar': spec['containers'].append(copy.deepcopy(spec['containers'][0]))
    elif change == 'extra-volume': spec['volumes'].append({'name': 'foreign', 'hostPath': {'path': '/'}})
    elif change == 'application-root': spec['containers'][0]['securityContext']['runAsUser'] = 0
    elif change == 'secret-env': spec['containers'][0]['env'] = [{'name': 'API_KEY', 'valueFrom': {'secretKeyRef': {'name': 'private-input','key':'api_key'}}}]
    elif change == 'unbounded-initializer': config['pods']['initializer']['spec']['activeDeadlineSeconds'] = 301
    else: spec['activeDeadlineSeconds'] = 300
    with pytest.raises(m.StorageContractError, match='^ConfidentialStorageBoundaryRejected$'):
        m.validate(config)


@pytest.mark.parametrize('change', ['command', 'mount', 'annotation', 'runtime-uid', 'runtime-handler', 'runtime-placement', 'node-uid', 'node-not-ready', 'node-draining', 'attached'])
def test_live_drift_blocks_a_launch(enrolled, change):
    config, objects = enrolled
    pod = observed(enrolled)
    runtime = objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    node = objects['/api/v1/nodes/worker-canary']
    if change == 'command': pod['spec']['containers'][0]['command'] = ['private-input']
    elif change == 'mount': pod['spec']['containers'][0]['volumeMounts'][1]['readOnly'] = False
    elif change == 'annotation': pod['metadata']['annotations']['io.katacontainers.config.hypervisor.kernel_params'] = 'private-input'
    elif change == 'runtime-uid': runtime['metadata']['uid'] = uid(999)
    elif change == 'runtime-handler': runtime['handler'] = 'kata'
    elif change == 'runtime-placement': runtime['scheduling']['nodeSelector'] = {'foreign': ''}
    elif change == 'node-uid': node['metadata']['uid'] = uid(999)
    elif change == 'node-not-ready': node['status']['conditions'][0]['status'] = 'False'
    elif change == 'node-draining': node['spec'] = {'unschedulable': True}
    else: objects['/apis/storage.k8s.io/v1/volumeattachments']['items'] = [{'spec': {'source': {'persistentVolumeName': 'pvc-work'}}}]
    with pytest.raises((m.StorageContractError, storage_approval.StorageError)) as error:
        m.verify(pod, config, objects.__getitem__)
    assert 'private-input' not in str(error.value)


@pytest.mark.parametrize('role', m.ROLES)
def test_launch_capture_binds_the_complete_boundary_and_role(enrolled, role):
    config, objects = enrolled
    pod = observed(enrolled, role)
    namespace = {'kind': 'Namespace', 'metadata': copy.deepcopy(config['namespace'])}
    runtime = objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    request = launch_approval.capture(pod, namespace, runtime, a.digest(config), storage=config,
        read=objects.__getitem__, authority=config['authority'])
    assert request['storageBoundarySHA256'] == a.digest(config)
    assert request['storageSHA256'] == a.digest(m.snapshot(config, role))
    assert request['instance']['role'] == role
    assert request['instance']['registration'] == config['identity']['registration']


@pytest.mark.parametrize('change', ['authority-omitted', 'authority-changed', 'boundary-digest'])
def test_launch_cannot_downgrade_the_enrolled_authority_protocol(enrolled, change):
    config, objects = enrolled
    pod = observed(enrolled)
    authority = copy.deepcopy(config['authority'])
    digest = a.digest(config)
    if change == 'authority-omitted': authority = None
    elif change == 'authority-changed': authority['approvalUsers'] = ['foreign@example.test']
    else: digest = 'f'*64
    with pytest.raises(launch_approval.LaunchError):
        launch_approval.capture(pod, {'kind':'Namespace','metadata':config['namespace']},
            objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'], digest,
            storage=config, read=objects.__getitem__, authority=authority)


@pytest.mark.parametrize('role', m.ROLES)
def test_full_boundary_reservation_binds_only_actual_pod_targets(enrolled, role):
    config, objects = enrolled
    pod = observed(enrolled, role)
    del pod['metadata']['annotations'][a.ANNOTATION]
    del pod['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]
    namespace = {'kind':'Namespace','metadata':config['namespace']}
    runtime = objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    manifest = copy.deepcopy(pod)
    for key in ['uid', 'resourceVersion']: del manifest['metadata'][key]
    assert launch_approval.reservation_manifest(manifest, namespace, runtime, a.digest(config),
        storage=config, read=objects.__getitem__, authority=config['authority']) == manifest
    patch, request = launch_approval.storage_binding_patch(pod, namespace, runtime, a.digest(config),
        pod['metadata']['uid'], launch_approval.pod_digest(pod), storage=config,
        read=objects.__getitem__, authority=config['authority'])
    assert patch[:3] == [
        {'op':'test','path':'/metadata/uid','value':uid(100)},
        {'op':'test','path':'/metadata/resourceVersion','value':'1'},
        {'op':'test','path':'/spec/schedulingGates','value':[{'name':a.MANUAL_LAUNCH_GATE}]}]
    assert patch[-1]['value'][storage_approval.TARGET_PATH_ANNOTATION] == storage_approval.target_paths(pod, config['storage'])
    assert a.ANNOTATION not in patch[-1]['value']
    assert request['initdataPending'] is True and 'initdataSHA256' not in request
    assert pod['spec']['schedulingGates'] == [{'name':a.MANUAL_LAUNCH_GATE}]


@pytest.mark.parametrize('change', ['extra-init', 'missing-init', 'api-mount-on-app', 'app-unknown-env', 'app-secret-value', 'sysctl', 'pod-root', 'extra-pod-security', 'foreign-scc', 'no-propagation'])
def test_closed_contract_rejects_additional_authority(enrolled, change):
    config, _ = enrolled
    spec = config['pods']['workload']['spec']
    if change == 'extra-init': spec['initContainers'].append(copy.deepcopy(spec['initContainers'][0]))
    elif change == 'missing-init': del spec['initContainers']
    elif change == 'api-mount-on-app': spec['containers'][-1]['volumeMounts'].append({'name':'api-identity','mountPath':'/private-input','readOnly':True})
    elif change == 'app-unknown-env': spec['containers'][-1]['env'] = [{'name':'API_KEY','value':'private-input'}]
    elif change == 'app-secret-value': spec['containers'][-1]['env'] = [{'name':'OPENSHELL_OCI_IMAGE_USER','value':'private-input'}]
    elif change == 'sysctl': spec['securityContext']['sysctls'] = [{'name':'kernel.sysrq','value':'1'}]
    elif change == 'pod-root': spec['securityContext']['runAsUser'] = 0
    elif change == 'extra-pod-security': spec['securityContext']['windowsOptions'] = {}
    elif change == 'foreign-scc': config['pods']['workload']['metadata']['annotations']['openshift.io/required-scc'] = 'privileged'
    else: del spec['containers'][-1]['volumeMounts'][0]['mountPropagation']
    with pytest.raises(m.StorageContractError, match='^ConfidentialStorageBoundaryRejected$'):
        m.validate(config)


def test_driver_may_remove_only_its_bootstrap_gate_before_review(enrolled):
    config, objects = enrolled
    config['pods']['workload']['spec']['schedulingGates'].insert(0, {'name':'openshell.ai/bootstrap'})
    # Re-enroll the changed template and regenerate its public enforcement spec.
    for item in storage_admission.resources(config):
        resource = 'validatingadmissionpolicies' if item['kind']=='ValidatingAdmissionPolicy' else 'validatingadmissionpolicybindings'
        path = '/apis/admissionregistration.k8s.io/v1/'+resource+'/'+item['metadata']['name']
        item['metadata']['uid'] = objects[path]['metadata']['uid']
        objects[path] = ready_policy(item)
    pod = observed(enrolled)
    pod['spec']['schedulingGates'] = [{'name':a.MANUAL_LAUNCH_GATE}]
    assert m.verify(pod,config,objects.__getitem__)['storageBoundarySHA256']==a.digest(config)
    pod['spec']['schedulingGates']=[]
    with pytest.raises(m.StorageContractError, match='^ConfidentialStoragePodChanged$'):
        m.verify(pod,config,objects.__getitem__)


def test_transport_installation_identity_is_not_the_workspace_registration(enrolled):
    config, _ = enrolled
    transport = config['storage']['transport']['namespace'].removeprefix('saw-ppvc-')
    registration = config['identity']['registration']
    assert transport != registration
    disk, wrapper = m.helper_containers(config,'workload')
    assert '--registration='+transport+' ' in disk['args'][0]
    assert '--registration='+registration+' ' not in disk['args'][0]
    assert '--workspace-binding-json=' + a.canonical(config['storage']['workspaceBinding']) in wrapper['args']


def test_disk_helper_reports_fixed_startup_phase(enrolled, tmp_path):
    config, _ = enrolled
    disk, _ = m.helper_containers(config, 'workload')
    command = disk['args'][0]
    status_path = tmp_path / 'termination-message'
    command = command.replace('status=' + m.HELPER_TERMINATION_PATH, 'status=' + str(status_path))
    assert disk['terminationMessagePath'] == '/tmp/saw-azure-disk-helper-termination'
    for role in ('initializer', 'workload'):
        disk_defaults, wrapper_defaults = m.helper_containers(config, role)
        for helper in (disk_defaults, wrapper_defaults):
            assert helper['resources'] == {}
            assert helper['terminationMessagePolicy'] == 'File'
            assert all(env['valueFrom']['fieldRef']['apiVersion'] == 'v1'
                       for env in helper.get('env', []) if 'valueFrom' in env)
        assert disk_defaults['terminationMessagePath'] == '/tmp/saw-azure-disk-helper-termination'
        assert wrapper_defaults['terminationMessagePath'] == '/dev/termination-log'
    assert 'phase=mount-devtmpfs result=starting' in command
    assert 'phase=mount-devtmpfs result=ok' in command
    assert 'phase=mount-devtmpfs result=failed' in command
    assert 'phase=disk-link-service result=starting' in command
    assert 'phase=disk-link-service exit=$rc' in command
    assert 'if mount -t devtmpfs none /dev; then' in command
    assert 'if /usr/local/bin/saw-azure-disk-links' in command
    assert command.endswith('exit "$rc"')
    assert subprocess.run(['/bin/sh', '-n', '-c', command], capture_output=True, check=False).returncode == 0

    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    fake_mount = fake_bin / 'mount'
    fake_mount.write_text('#!/bin/sh\nexit "${MOUNT_EXIT:-0}"\n')
    fake_mount.chmod(0o755)
    fake_helper = fake_bin / 'saw-azure-disk-links'
    fake_helper.write_text('#!/bin/sh\nexit "${HELPER_EXIT:-0}"\n')
    fake_helper.chmod(0o755)
    command = command.replace('/usr/local/bin/saw-azure-disk-links', str(fake_helper))
    env = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ['PATH'])

    mount_failure = subprocess.run(
        ['/bin/sh', '-ec', command], env={**env, 'MOUNT_EXIT': '1'},
        capture_output=True, text=True, check=False)
    assert mount_failure.returncode == 1
    assert status_path.read_text() == 'phase=mount-devtmpfs result=failed\n'

    helper_failure = subprocess.run(
        ['/bin/sh', '-ec', command], env={**env, 'MOUNT_EXIT': '0', 'HELPER_EXIT': '7'},
        capture_output=True, text=True, check=False)
    assert helper_failure.returncode == 7
    assert status_path.read_text() == 'phase=disk-link-service exit=7\n'


@pytest.mark.parametrize('change', ['none', 'foreign-path', 'foreign-uid', 'policy-digest', 'reference-digest', 'trustee-digest'])
def test_fresh_release_receipt_uses_the_enrolled_trustee_objects(enrolled, change):
    config, _ = enrolled
    references = copy.deepcopy(config['attestation']['references'])
    observed = {'trustee': {'spec': {'template':{'spec':{'containers':[{'name':'kbs','image':'registry.example.test/kbs@sha256:'+'a'*64}]}}}},
                'resourcePolicy': {'data':{'policy.rego':'package policy\ndefault allow = false'}},
                'referenceValues': {'data':{'reference_value':'[]'}}}
    for key, obj in observed.items():
        digest = a.trustee_deployment_digest(obj['spec']) if key == 'trustee' else a.digest(obj['data'])
        config['attestation']['references'][key]['sha256'] = digest
        references[key]['sha256'] = a.digest(obj['spec'] if key=='trustee' else obj['data'])
    if change == 'foreign-path': references['resourcePolicy']['path'] = '/api/v1/namespaces/foreign/configmaps/private-input'
    elif change == 'foreign-uid': references['referenceValues']['uid'] = uid(999)
    elif change == 'policy-digest': observed['resourcePolicy']['data']['policy.rego'] = 'private-input'
    elif change == 'reference-digest': observed['referenceValues']['data']['reference_value'] = 'private-input'
    elif change == 'trustee-digest': observed['trustee']['spec']['template']['spec']['containers'][0]['image'] = 'private-input'
    if change == 'none':
        assert m.verify_release_references(config, references, observed) is None
    else:
        with pytest.raises(m.StorageContractError, match='^ConfidentialStorageTrusteeApprovalChanged$'):
            m.verify_release_references(config, references, observed)


def test_cli_storage_binding_uses_embedded_authority_and_rechecks_preview(enrolled, tmp_path):
    import importlib.util
    config, objects = enrolled
    pod = observed(enrolled)
    del pod['metadata']['annotations'][a.ANNOTATION]
    del pod['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]
    ns = {'kind':'Namespace','metadata':config['namespace']}
    objects['/api/v1/namespaces/saw-alice'] = ns
    objects['/api/v1/namespaces/saw-alice/pods/notebook'] = pod
    spec = importlib.util.spec_from_file_location('schema3_launch_cli', ROOT/'scripts/saw-confidential-launch.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    path = tmp_path/'storage.json'; path.write_text(json.dumps(config))
    args = module.parser().parse_args(['bind-storage','--context','test-context','--namespace','saw-alice',
        '--pod','notebook','--boundary-sha256',a.digest(config),'--storage-approval',str(path),
        '--pod-uid',pod['metadata']['uid'],'--pod-sha256',launch_approval.pod_digest(pod)])
    calls = []
    class Client:
        def username(self): return 'admin@example.test'
        def read(self, path):
            assert '/secrets/' not in path
            return copy.deepcopy(objects[path])
        def command(self, arguments, value):
            calls.append(arguments)
            candidate = copy.deepcopy(pod)
            for operation in json.loads(value):
                parts = operation['path'].strip('/').split('/')
                parent = candidate
                for key in parts[:-1]: parent = parent[key]
                if operation['op'] == 'test': assert parent[parts[-1]] == operation['value']
                else: parent[parts[-1]] = operation['value']
            if '--dry-run=server' not in arguments:
                pod.clear(); pod.update(candidate)
            return candidate
    result = module.execute(args, Client())
    assert result['reason'] == 'ConfidentialStorageTargetsBound'
    assert len(calls) == 2 and '--dry-run=server' in calls[0] and '--dry-run=server' not in calls[1]
    assert a.ANNOTATION not in pod['metadata']['annotations']
    assert pod['spec']['schedulingGates'] == [{'name':a.MANUAL_LAUNCH_GATE}]
    assert pod['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION] == storage_approval.target_paths(pod,config['storage'])


@pytest.mark.parametrize('role', m.ROLES)
def test_generator_preserves_sidecars_and_guest_authority(enrolled, role):
    config, objects = enrolled
    objects['/api/v1/namespaces/saw-alice'].update(kind='Namespace')
    objects['/api/v1/namespaces/saw-alice']['metadata']['name'] = 'saw-alice'
    pod = observed(enrolled, role)
    del pod['metadata']['annotations'][a.ANNOTATION]
    original = copy.deepcopy(pod)
    result, request = m.generator_input(pod, config, objects.__getitem__)
    assert pod == original
    assert request['initdataPending'] is True
    assert request['pod']['uid'] == pod['metadata']['uid']
    assert request['pod']['sha256'] == launch_approval.pod_digest(pod)
    assert request['storageBoundarySHA256'] == a.digest(config)
    assert request['instance']['role'] == role
    assert set(result['metadata']) == {'name','namespace','labels','annotations'}
    for generated, actual in zip(result['spec']['initContainers'], pod['spec']['initContainers']):
        assert generated.get('restartPolicy') == actual.get('restartPolicy')
        assert generated['command'] == actual['command']
        assert generated.get('args') == actual.get('args')
        assert generated.get('volumeMounts') == actual.get('volumeMounts')
        expected = copy.deepcopy(actual['securityContext']); del expected['runAsNonRoot']
        assert generated['securityContext'] == expected
    assert [c['securityContext']['runAsUser'] for c in result['spec']['initContainers'][:2]] == [0,0]
    assert result['spec']['initContainers'][0]['securityContext']['privileged'] is True
    assert all('valueFrom' not in env for c in result['spec']['containers']+result['spec']['initContainers'] for env in c.get('env',[]))
    for env in result['spec']['initContainers'][0]['env']:
        assert env['value'] == (pod['metadata']['uid'] if env['name']=='POD_UID' else config['transportNode']['name'])
    assert result['spec']['containers'][0]['volumeMounts'] == pod['spec']['containers'][0]['volumeMounts']
    assert next(v for v in result['spec']['volumes'] if v['name']=='api-identity')['projected'] == {'defaultMode':0o400}


@pytest.mark.parametrize('change', ['staged', 'unknown-field', 'extra-token', 'changed-helper', 'foreign-pod-uid'])
def test_generator_rejects_unreviewed_or_stale_reservations(enrolled, change):
    config, objects = enrolled
    objects['/api/v1/namespaces/saw-alice'].update(kind='Namespace')
    objects['/api/v1/namespaces/saw-alice']['metadata']['name'] = 'saw-alice'
    pod = observed(enrolled)
    if change != 'staged': del pod['metadata']['annotations'][a.ANNOTATION]
    if change == 'unknown-field': pod['spec']['hostPID'] = True
    elif change == 'extra-token': next(v for v in pod['spec']['volumes'] if v['name']=='api-identity')['projected']['sources'].append({'secret':{'name':'private-input'}})
    elif change == 'changed-helper': pod['spec']['initContainers'][0]['args'] = ['private-input']
    elif change == 'foreign-pod-uid': pod['metadata']['uid'] = uid(999)
    with pytest.raises(m.StorageContractError) as error:
        m.generator_input(pod, config, objects.__getitem__)
    assert 'private-input' not in str(error.value)


@pytest.mark.parametrize('change', ['none','stale-uid','stale-spec','existing-output'])
def test_policy_input_cli_reads_public_objects_without_cluster_writes(enrolled, tmp_path, change):
    import importlib.util
    import yaml
    config, objects = enrolled
    pod = observed(enrolled)
    del pod['metadata']['annotations'][a.ANNOTATION]
    objects['/api/v1/namespaces/saw-alice'] = {'kind':'Namespace','metadata':config['namespace']}
    objects['/api/v1/namespaces/saw-alice/pods/notebook'] = pod
    source, output = tmp_path/'storage.json', tmp_path/'generator.yaml'
    source.write_text(json.dumps(config))
    expected_uid, expected_sha = pod['metadata']['uid'], launch_approval.pod_digest(pod)
    if change == 'stale-uid': expected_uid = uid(999)
    elif change == 'stale-spec': expected_sha = 'f'*64
    elif change == 'existing-output': output.write_text('retained public data')
    spec = importlib.util.spec_from_file_location('policy_input_cli', ROOT/'scripts/saw-confidential-launch.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    args = module.parser().parse_args(['policy-input','--context','test-context','--namespace','saw-alice',
        '--pod','notebook','--boundary-sha256',a.digest(config),'--storage-approval',str(source),
        '--pod-uid',expected_uid,'--pod-sha256',expected_sha,'--output',str(output)])
    class Client:
        def read(self, path):
            assert '/secrets/' not in path
            return copy.deepcopy(objects[path])
        def command(self, *args): pytest.fail('policy input cannot write to the cluster')
    if change == 'none':
        result = module.execute(args, Client())
        assert result['reason'] == 'ConfidentialStorageGeneratorInputPrepared'
        assert result['request']['pod']['uid'] == expected_uid
        assert yaml.safe_load(output.read_text())['spec']['initContainers'][0]['restartPolicy'] == 'Always'
        assert output.stat().st_mode & 0o777 == 0o600
    elif change == 'existing-output':
        with pytest.raises(FileExistsError): module.execute(args, Client())
        assert output.read_text() == 'retained public data'
    else:
        with pytest.raises(module.launch.LaunchError, match='^ConfidentialLaunchReservationRequired$'):
            module.execute(args, Client())
        assert not output.exists()


@pytest.mark.parametrize('annotation,value', [
    ('io.katacontainers.config.hypervisor.kernel_params','debug'),
    ('io.katacontainers.config.hypervisor.disable_image_nvdimm','true'),
    ('io.katacontainers.config.agent.policy','allow-all'),
    ('io.katacontainers.config.hypervisor.default_memory','0'),
    ('io.katacontainers.config.hypervisor.default_vcpus','-1')])
def test_enrollment_rejects_unmodeled_runtime_overrides(enrolled, annotation, value):
    config, _ = enrolled
    config['pods']['workload']['metadata']['annotations'][annotation] = value
    with pytest.raises(m.StorageContractError, match='^ConfidentialStorageBoundaryRejected$'):
        m.validate(config)


def test_upstream_capability_free_workload_defaults_remain_supported(enrolled):
    config, _ = enrolled
    spec = config['pods']['workload']['spec']
    spec.update(hostNetwork=False, hostPID=False, hostIPC=False, shareProcessNamespace=False,
        dnsPolicy='None', dnsConfig={'nameservers':['127.0.0.53'], 'options':[
            {'name':'ndots','value':'5'},{'name':'timeout','value':'2'},{'name':'attempts','value':'2'}]})
    spec['securityContext'].update(runAsUser=65534,runAsGroup=65534,runAsNonRoot=True,
        fsGroupChangePolicy='OnRootMismatch', supplementalGroups=[],
        seccompProfile={'type':'RuntimeDefault'}, sysctls=[{'name':'net.ipv4.ip_unprivileged_port_start','value':'0'}])
    for container in (spec['containers'][0],spec['initContainers'][-1]):
        container['securityContext'].pop('privileged')
        container['securityContext'].pop('seccompProfile')
    spec['containers'][0]['securityContext'].pop('readOnlyRootFilesystem')
    assert m.validate(config) == config


@pytest.mark.parametrize('change', ['runtime-volume-missing','runtime-on-disk','identity-other-field',
    'bootstrap-writable','bootstrap-wrong-path','app-runtime-writable','host-network','extra-group','unsafe-dns'])
def test_bootstrap_transport_cannot_change_its_authority(enrolled, change):
    config, _ = enrolled
    spec = config['pods']['workload']['spec']
    if change == 'runtime-volume-missing': spec['volumes'] = [v for v in spec['volumes'] if v['name']!='openshell-runtime']
    elif change == 'runtime-on-disk': next(v for v in spec['volumes'] if v['name']=='openshell-runtime')['emptyDir'] = {}
    elif change == 'identity-other-field': next(v for v in spec['volumes'] if v['name']=='openshell-pod-identity')['downwardAPI']['items'][0]['fieldRef']['fieldPath']='metadata.name'
    elif change == 'bootstrap-writable': spec['initContainers'][-1]['volumeMounts'][0]['readOnly'] = False
    elif change == 'bootstrap-wrong-path': spec['initContainers'][-1]['volumeMounts'][0]['mountPath'] = '/private-input'
    elif change == 'app-runtime-writable': next(v for v in spec['containers'][0]['volumeMounts'] if v['name']=='openshell-runtime')['readOnly']=False
    elif change == 'host-network': spec['hostNetwork'] = True
    elif change == 'extra-group': spec['securityContext']['supplementalGroups'] = [0]
    else: spec.update(dnsPolicy='None',dnsConfig={'nameservers':['192.0.2.1']})
    with pytest.raises(m.StorageContractError, match='^ConfidentialStorageBoundaryRejected$'):
        m.validate(config)


def test_new_bootstrap_generation_needs_a_new_exact_boundary(enrolled):
    config, objects = enrolled
    pod = observed(enrolled)
    next(v for v in pod['spec']['volumes'] if v['name']=='openshell-sandbox-bootstrap')['secret']['secretName']='os-sandbox-01234567-89ab-4cde-8fab-0123456789ab-999999999999'
    with pytest.raises(m.StorageContractError, match='^ConfidentialStoragePodChanged$'):
        m.verify(pod,config,objects.__getitem__)


@pytest.mark.parametrize('role', m.ROLES)
def test_complete_schema3_request_can_publish_and_verify_authority(enrolled, role):
    from saw_kubernetes import launch_authority
    config, objects = enrolled
    pod = observed(enrolled, role)
    namespace = {'kind':'Namespace','metadata':config['namespace']}
    runtime = objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    request = launch_approval.capture(pod,namespace,runtime,a.digest(config),storage=config,
        read=objects.__getitem__,authority=config['authority'])
    cm = {'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':config['authority']['configMap']['name'],
        'namespace':'saw-alice','uid':config['authority']['configMap']['uid'],'resourceVersion':'1'},'data':{}}
    encoded = pod['metadata']['annotations'][a.ANNOTATION]
    patch = launch_authority.publish_patch(cm,config['authority'],a.digest(config),request,encoded,role,'f'*64)
    cm['data'] = patch[-1]['value']
    assert launch_authority.verify_entry(cm,config['authority'],a.digest(config),request,encoded,role,'f'*64) == a.digest(cm['data'])
    request['storageBoundarySHA256'] = 'e'*64
    with pytest.raises(launch_authority.AuthorityError, match='^ConfidentialInstanceReviewRejected$'):
        launch_authority.entry_from_request(config['authority'],a.digest(config),request,encoded,role,'f'*64)


@pytest.mark.parametrize('role', m.ROLES)
@pytest.mark.parametrize('budget_change', [None, 'missing-check', 'missing-proof', 'changed-budget', 'oversized'])
def test_schema3_measurement_publication_and_release_form_one_protocol(enrolled, role, budget_change):
    from saw_kubernetes import launch_authority
    config, objects = enrolled
    refs = {}
    for key in ('trustee','resourcePolicy','referenceValues'):
        enrolled_ref = config['attestation']['references'][key]
        obj = {'metadata':{'uid':enrolled_ref['uid'],'generation':1}}
        field = 'spec' if key=='trustee' else 'data'
        obj[field] = ({'replicas':1,'template':{'spec':{'containers':[{'name':'kbs','image':'registry.example.test/kbs@sha256:'+'a'*64}]}}}
                      if key=='trustee' else {'reviewed':'public-'+key})
        if key=='trustee':
            obj['status']={'observedGeneration':1,'readyReplicas':1,'updatedReplicas':1,'availableReplicas':1}
        enrolled_ref['sha256'] = a.trustee_deployment_digest(obj[field]) if key=='trustee' else a.digest(obj[field])
        refs[key] = {'path':enrolled_ref['path'],'uid':enrolled_ref['uid'],'sha256':a.digest(obj[field])}
        objects[enrolled_ref['path']] = obj
    # Changing an enrolled reference changes the complete boundary and policy.
    for item in storage_admission.resources(config):
        resource = 'validatingadmissionpolicies' if item['kind']=='ValidatingAdmissionPolicy' else 'validatingadmissionpolicybindings'
        path = '/apis/admissionregistration.k8s.io/v1/'+resource+'/'+item['metadata']['name']
        item['metadata']['uid'] = objects[path]['metadata']['uid']; objects[path] = ready_policy(item)
    namespace = {'kind':'Namespace','metadata':config['namespace']}
    objects['/api/v1/namespaces/saw-alice'] = namespace
    pod = observed(enrolled,role)
    runtime = objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    boundary = a.digest(config)
    request = launch_approval.capture(pod,namespace,runtime,boundary,storage=config,read=objects.__getitem__,authority=config['authority'])
    receipt = {'schemaVersion':1,'request':request,'checkedAt':'2026-01-01T00:00:00Z','expiresAt':'2026-01-01T00:05:00Z',
        'checks':{key:True for key in launch_approval.CHECKS},'references':refs,
        'azureUserDataBudget':launch_approval.azure_userdata_budget(pod['metadata']['annotations'][a.ANNOTATION])}
    now = datetime(2026,1,1,tzinfo=timezone.utc)
    if budget_change == 'missing-check':
        receipt['checks'].pop(launch_approval.AZURE_BUDGET_CHECK)
        with pytest.raises(launch_approval.LaunchError,match='^ConfidentialLaunchApprovalRejected$'):
            launch_approval.verify_review(pod,namespace,runtime,boundary,receipt,a.digest(receipt),objects.__getitem__,
                now=now,storage=config,authority=config['authority'],measurement_only=True)
        return
    if budget_change == 'missing-proof':
        receipt.pop('azureUserDataBudget')
        with pytest.raises(launch_approval.LaunchError,match='^ConfidentialLaunchApprovalRejected$'):
            launch_approval.verify_review(pod,namespace,runtime,boundary,receipt,a.digest(receipt),objects.__getitem__,
                now=now,storage=config,authority=config['authority'],measurement_only=True)
        return
    if budget_change == 'changed-budget':
        receipt['azureUserDataBudget']['base64UserDataBytesMax'] -= 1
        with pytest.raises(launch_approval.LaunchError,match='^ConfidentialAzureUserDataBudgetChanged$'):
            launch_approval.verify_review(pod,namespace,runtime,boundary,receipt,a.digest(receipt),objects.__getitem__,
                now=now,storage=config,authority=config['authority'],measurement_only=True)
        return
    if budget_change == 'oversized':
        pod['metadata']['annotations'][a.ANNOTATION] = base64.b64encode(
            gzip.compress(os.urandom(40_000),mtime=0)).decode()
        with pytest.raises(launch_approval.LaunchError,match='^ConfidentialAzureUserDataTooLarge$'):
            launch_approval.verify_review(pod,namespace,runtime,boundary,receipt,a.digest(receipt),objects.__getitem__,
                now=now,storage=config,authority=config['authority'],measurement_only=True)
        return
    assert launch_approval.verify_review(pod,namespace,runtime,boundary,receipt,a.digest(receipt),objects.__getitem__,
        now=now,storage=config,authority=config['authority'],measurement_only=True) == request
    review_digest = a.digest(receipt)
    cm = {'apiVersion':'v1','kind':'ConfigMap','metadata':{'namespace':'saw-alice','name':config['authority']['configMap']['name'],
        'uid':config['authority']['configMap']['uid'],'resourceVersion':'1'},'data':{}}
    encoded = pod['metadata']['annotations'][a.ANNOTATION]
    cm['data'] = launch_authority.publish_patch(cm,config['authority'],boundary,request,encoded,role,review_digest)[-1]['value']
    path = '/api/v1/namespaces/saw-alice/configmaps/'+cm['metadata']['name']; objects[path] = cm
    final = copy.deepcopy(receipt)
    final['references']['instanceApproval'] = {'path':path,'uid':cm['metadata']['uid'],'sha256':a.digest(cm['data']),'reviewSHA256':review_digest}
    patch = launch_approval.release_patch(pod,namespace,runtime,boundary,final,a.digest(final),objects.__getitem__,
        now=now,storage=config,authority=config['authority'])
    assert patch[-1] == {'op':'remove','path':'/spec/schedulingGates/0'}
    assert [op['op'] for op in patch] == ['test','test','test','remove']
    assert pod['spec']['schedulingGates'] == [{'name':a.MANUAL_LAUNCH_GATE}]


def test_schema2_compiler_does_not_accept_the_schema3_helper_path(enrolled):
    pod = observed(enrolled)
    with pytest.raises(a.AttestationError, match='^LaunchPolicyInputRejected$'):
        a.launch_policy_input(pod)


def supervisor_observed(enrolled):
    config,objects=enrolled
    objects['/api/v1/namespaces/saw-alice'].update(kind='Namespace')
    objects['/api/v1/namespaces/saw-alice']['metadata']['name']='saw-alice'
    baseline=config['attestation']['launchPolicies']['default/notebook']['supervisor']['pod']
    baseline['spec']['schedulingGates']=[{'name':a.MANUAL_LAUNCH_GATE}]
    config['attestation']['policyDigest']=a.digest(config['attestation']['launchPolicies'])
    for kind,item,identity in zip(('validatingadmissionpolicies','validatingadmissionpolicybindings'),storage_admission.resources(config),(uid(700),uid(701))):
        item['metadata']['uid']=identity;ready_policy(item)
        objects['/apis/admissionregistration.k8s.io/v1/'+kind+'/'+item['metadata']['name']]=item
    pod=copy.deepcopy(baseline)
    pod['metadata'].update(name='supervisor',uid=uid(105),resourceVersion='1',namespace=config['namespace']['name'],
        ownerReferences=[{'kind':'Sandbox','apiVersion':'agents.x-k8s.io/v1beta1','name':'default--notebook',
            'uid':uid(600),'controller':True,'blockOwnerDeletion':True}])
    pod['metadata'].setdefault('labels',{})['openshell.ai/boundary-role']='supervisor'
    pod['metadata'].setdefault('annotations',{})[a.ANNOTATION]=base64.b64encode(gzip.compress(b'public-reviewed-supervisor')).decode()
    return pod


def test_schema3_supervisor_keeps_its_nonroot_boundary(enrolled):
    config,objects=enrolled;pod=supervisor_observed(enrolled)
    assert m.verify(pod,config,objects.__getitem__)=={'storageBoundarySHA256':a.digest(config)}
    assert launch_approval.storage_snapshot(pod,config) is None
    request=launch_approval.capture(pod,objects['/api/v1/namespaces/saw-alice'],
        objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'],a.digest(config),
        storage=config,read=objects.__getitem__,authority=config['authority'])
    from saw_kubernetes import launch_authority
    entry=launch_authority.entry_from_request(config['authority'],a.digest(config),request,
        pod['metadata']['annotations'][a.ANNOTATION],'supervisor','b'*64)
    assert entry['role']=='supervisor'
    assert 'storageSHA256' not in request


@pytest.mark.parametrize('change',['image','command','privilege','helper','runtime-uid','runtime-hash','namespace'])
def test_schema3_supervisor_rejects_changed_launch_inputs(enrolled,change):
    config,objects=enrolled;pod=supervisor_observed(enrolled)
    if change=='image':pod['spec']['containers'][0]['image']='PRIVATE_INPUT'
    elif change=='command':pod['spec']['containers'][0]['command']=['PRIVATE_INPUT']
    elif change=='privilege':pod['spec']['containers'][0]['securityContext']['privileged']=True
    elif change=='helper':pod['spec'].setdefault('initContainers',[]).append(copy.deepcopy(config['pods']['workload']['spec']['initContainers'][0]))
    elif change=='runtime-uid':objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']['metadata']['uid']=uid(999)
    elif change=='runtime-hash':objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']['overhead']={'podFixed':{'memory':'1Gi'}}
    else:pod['metadata']['namespace']='foreign'
    with pytest.raises((m.StorageContractError,ValueError)) as error:m.verify(pod,config,objects.__getitem__)
    assert 'PRIVATE_INPUT' not in str(error.value)


def test_pinned_driver_empty_image_user_requires_resolved_identity(enrolled):
    config, _ = enrolled
    environment = [{'name':'OPENSHELL_OCI_IMAGE_USER','value':''},
                   {'name':'OPENSHELL_SANDBOX_UID','value':'65534'},
                   {'name':'OPENSHELL_SANDBOX_GID','value':'65534'}]
    config['pods']['workload']['spec']['containers'][0]['env'] = environment
    assert m.validate(config) == config


@pytest.mark.parametrize('change',['missing-uid','missing-gid','uid','gid','duplicate','extra'])
def test_empty_image_user_rejects_unresolved_or_changed_identity(enrolled,change):
    config, _ = enrolled
    env = [{'name':'OPENSHELL_OCI_IMAGE_USER','value':''},
           {'name':'OPENSHELL_SANDBOX_UID','value':'65534'},
           {'name':'OPENSHELL_SANDBOX_GID','value':'65534'}]
    if change=='missing-uid':env.pop(1)
    elif change=='missing-gid':env.pop(2)
    elif change=='uid':env[1]['value']='0'
    elif change=='gid':env[2]['value']='0'
    elif change=='duplicate':env.append(dict(env[0]))
    else:env.append({'name':'UNAPPROVED_IDENTITY','value':'PRIVATE_INPUT'})
    if change == 'missing-uid': env = [e for e in env if e['name'] != 'OPENSHELL_SANDBOX_UID']
    elif change == 'missing-gid': env = [e for e in env if e['name'] != 'OPENSHELL_SANDBOX_GID']
    elif change == 'uid': env[1]['value'] = '0'
    elif change == 'gid': env[2]['value'] = '0'
    elif change == 'duplicate': env.append({'name':'OPENSHELL_SANDBOX_UID','value':'65534'})
    else: env.append({'name':'UNAPPROVED_INPUT','value':'PRIVATE_INPUT'})
    config['pods']['workload']['spec']['containers'][0]['env'] = env
    with pytest.raises(m.StorageContractError) as error:m.validate(config)
    assert str(error.value) == 'ConfidentialStorageBoundaryRejected'
    assert 'PRIVATE_INPUT' not in str(error.value)


@pytest.mark.parametrize('change',['canonical','missing-uid','missing-gid','root-uid','value-from','duplicate'])
def test_api_omitted_empty_identity_retains_nonroot_binding(enrolled,change):
    config,_=enrolled
    env=[{'name':'OPENSHELL_OCI_IMAGE_USER'},
         {'name':'OPENSHELL_SANDBOX_UID','value':'65534'},
         {'name':'OPENSHELL_SANDBOX_GID','value':'65534'}]
    if change=='missing-uid':env.pop(1)
    elif change=='missing-gid':env.pop(2)
    elif change=='root-uid':env[1]['value']='0'
    elif change=='value-from':env[0]['valueFrom']={'fieldRef':{'fieldPath':'metadata.name'}}
    elif change=='duplicate':env.append(dict(env[0]))
    config['pods']['workload']['spec']['containers'][0]['env']=env
    if change=='canonical':assert m.validate(config)==config
    else:
        with pytest.raises(m.StorageContractError):m.validate(config)


@pytest.mark.parametrize('change',['omitted-false','omitted-true','numeric-false'])
def test_readiness_mount_api_boolean_defaults_stay_exact(enrolled,change):
    config,_=enrolled
    readiness=next(c for c in config['pods']['workload']['spec']['initContainers'] if c['name']=='saw-volume-readiness')
    if change=='omitted-false':
        for mount in readiness['volumeMounts']:
            if mount['readOnly'] is False:del mount['readOnly']
        assert m.validate(config)==config
    else:
        selected=next(v for v in readiness['volumeMounts'] if v['readOnly'] is (change=='omitted-true'))
        if change=='omitted-true':del selected['readOnly']
        else:selected['readOnly']=0
        with pytest.raises(m.StorageContractError):m.validate(config)
