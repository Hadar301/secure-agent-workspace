"""Schema-3 storage contracts use public data and no cluster or credentials."""
import base64
import copy
from datetime import datetime, timedelta, timezone
import gzip
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

from saw_kubernetes import attestation as a, guest_initialize, launch_approval, storage_approval, storage_contract as m, storage_admission
from .test_storage_approval import setup, bound_setup, uid

ROOT = Path(__file__).resolve().parents[2]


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
            policy = {'markerPrefix': 'saw', 'allowHosts': ['api.example.test'], 'profiles': {'nvidia': ['api.example.test']},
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
        if role == 'initializer':
            for volume in spec['volumes']:
                if 'persistentVolumeClaim' in volume: volume['persistentVolumeClaim']['readOnly'] = False
        config['pods'][role] = expected
    parent_name = 'saw-saw-alice-runtime'
    parent = {'metadata':{'name':parent_name,'uid':uid(702)},'spec':{'failurePolicy':'Fail','matchConstraints':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'saw-alice'}}},'matchConditions':[
        {'name':'confidential-storage-contract','expression':'!('+storage_admission.scope(storage['workspaceBinding']['serviceAccount'])+')'}]}}
    parent_binding = {'metadata':{'name':parent_name,'uid':uid(703)},'spec':{'policyName':parent_name,'validationActions':['Deny'], 'matchResources':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'saw-alice'}}}}}
    config['admission']['parentPolicySHA256'] = a.digest(parent['spec'])
    config['admission']['parentBindingSHA256'] = a.digest(parent_binding['spec'])
    base = '/apis/admissionregistration.k8s.io/v1/'
    objects[base+'validatingadmissionpolicies/'+parent_name] = parent
    objects[base+'validatingadmissionpolicybindings/'+parent_name] = parent_binding
    for resource, item, identity in zip(['validatingadmissionpolicies','validatingadmissionpolicybindings'], storage_admission.resources(config), [uid(700),uid(701)]):
        item['metadata']['uid'] = identity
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
        objects[path] = item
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
