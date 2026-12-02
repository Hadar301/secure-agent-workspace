"""Closed, experimental schema-3 storage launch boundary.

This validates administrator-enrolled inputs and exact Pod shapes. It does not
qualify a platform, publish measurements or enable the schema-2 reconciler.
"""
import copy
import re
import shlex
import uuid

from . import attestation, guest_initialize, storage_approval, bootstrap_binding, storage_lifecycle, browser_proof

ROLES = ('initializer', 'workload')
FIELDS = {'schemaVersion', 'identity', 'namespace', 'runtimeClass', 'attestation',
          'authority', 'storage', 'helperImage', 'bundle', 'pods', 'transportNode', 'admission'}
HELPERS = {'azure-disk-helper', 'volume-wrapper'}
HELPER_TERMINATION_PATH = '/tmp/saw-azure-disk-helper-termination'
TOKEN_PATH = '/var/run/secrets/kubernetes.io/serviceaccount'
SPEC_FIELDS = {'containers', 'initContainers', 'volumes', 'runtimeClassName', 'serviceAccountName',
               'serviceAccount', 'automountServiceAccountToken', 'enableServiceLinks', 'restartPolicy',
               'activeDeadlineSeconds', 'terminationGracePeriodSeconds', 'schedulingGates', 'securityContext',
               'nodeSelector', 'affinity', 'tolerations', 'overhead', 'dnsPolicy', 'schedulerName',
               'priority', 'preemptionPolicy', 'imagePullSecrets', 'hostNetwork', 'hostPID', 'hostIPC',
               'shareProcessNamespace', 'dnsConfig'}
CONTAINER_FIELDS = {'name', 'image', 'imagePullPolicy', 'command', 'args', 'env', 'securityContext',
                    'resources', 'volumeMounts', 'terminationMessagePath', 'terminationMessagePolicy',
                    'ports', 'workingDir', 'restartPolicy'}


class StorageContractError(ValueError):
    """Fixed reasons only. Never include a Pod or provider input."""


def _uid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value or uuid.UUID(value).int == 0:
        raise ValueError()


def _sha(value):
    if not isinstance(value, str) or not attestation.SHA.fullmatch(value):
        raise ValueError()


def _name(value, maximum=63):
    if not isinstance(value, str) or len(value) > maximum or not attestation.LABEL.fullmatch(value):
        raise ValueError()


def _equal(left, right):
    # JSON comparison keeps booleans distinct from integers.
    return attestation.canonical(left) == attestation.canonical(right)


def snapshot(config, role):
    if role not in ROLES:
        raise StorageContractError('ConfidentialStorageRoleRejected')
    result = copy.deepcopy(config['storage'])
    result['role'] = role
    return result


def volume_plan(config, role):
    return [{k: v[k] for k in ('role', 'pvName', 'pvUID', 'claimName', 'claimUID', 'recordUID', 'volumeID')}
            | {'readOnly': v['role'] == 'gate' and role == 'workload'} for v in config['storage']['volumes']]


def _security(privileged=False, uid=0):
    return {'runAsUser': uid, 'runAsGroup': uid, 'runAsNonRoot': uid != 0,
            'privileged': privileged, 'allowPrivilegeEscalation': privileged,
            'readOnlyRootFilesystem': True,
            'seccompProfile': {'type': 'Unconfined' if privileged else 'RuntimeDefault'},
            **({} if privileged else {'capabilities': {'drop': ['ALL']}})}


def _field(name, path):
    # Keep the API server's default explicit in the enrolled Pod shape.
    return {'name': name, 'valueFrom': {'fieldRef': {'apiVersion': 'v1', 'fieldPath': path}}}


def helper_containers(config, role):
    """Render only the two fixed helper roles. No free-form helper settings."""
    from urllib.parse import urlsplit
    binding = config['storage']['workspaceBinding']
    plan = attestation.canonical(volume_plan(config, role))
    endpoint = urlsplit(binding['apiServer'])
    driver = config['storage']['transport']['driver']
    command = ('status=' + HELPER_TERMINATION_PATH + '; '
               "printf '%s\\n' 'phase=mount-devtmpfs result=starting' > \"$status\"; "
               'if mount -t devtmpfs none /dev; then '
               "printf '%s\\n' 'phase=mount-devtmpfs result=ok' > \"$status\"; "
               'else '
               "printf '%s\\n' 'phase=mount-devtmpfs result=failed' > \"$status\"; "
               'exit 1; fi; '
               "printf '%s\\n' 'phase=disk-link-service result=starting' > \"$status\"; "
               'if /usr/local/bin/saw-azure-disk-links --serve-ownership --registration='
               + binding['transportNamespace'].removeprefix('saw-ppvc-')
               + ' --pod-uid=$POD_UID --driver=' + driver + ' --volume-plan-json=' + shlex.quote(plan)
               + '; then rc=0; else rc=$?; fi; '
               "printf '%s\\n' \"phase=disk-link-service exit=$rc\" > \"$status\"; "
               'exit "$rc"')
    # These fields are defaults on an admitted Pod. Include them in the
    # measured template so native admission compares the post-defaulted shape.
    common = {'image': config['helperImage'], 'imagePullPolicy': 'Always', 'restartPolicy':'Always',
              'resources': {}, 'terminationMessagePolicy': 'File'}
    return [
        {**common, 'name': 'azure-disk-helper', 'command': ['/bin/sh', '-ec'], 'args': [command],
         'terminationMessagePath': HELPER_TERMINATION_PATH,
         'env': [_field('KUBE_NODE_NAME', 'spec.nodeName'), _field('POD_UID', 'metadata.uid')],
         'securityContext': _security(True), 'volumeMounts': [
             {'name': 'guest-kubelet', 'mountPath': '/var/lib/kubelet', 'mountPropagation': 'Bidirectional'},
             {'name': 'socket', 'mountPath': '/csi'}, {'name': 'tmp', 'mountPath': '/tmp'}]},
        {**common, 'name': 'volume-wrapper', 'command': ['/usr/local/bin/csi-podvm-wrapper'],
         'terminationMessagePath': '/dev/termination-log',
         'args': ['--endpoint=/csi/guest.sock', '--target-endpoint=/csi/backend.sock',
                  '--ownership-socket=/csi/ownership.sock', '--namespace=' + binding['transportNamespace'],
                  '--v=0', '--volume-plan-json=' + plan,
                  '--workspace-binding-json=' + attestation.canonical(binding)],
         'env': [_field(name, path) for name, path in (
             ('POD_NAME', 'metadata.name'), ('POD_NAME_SPACE', 'metadata.namespace'),
             ('POD_UID', 'metadata.uid'), ('POD_NODE_NAME', 'spec.nodeName'))] + [
             {'name': 'KUBERNETES_SERVICE_HOST', 'value': endpoint.hostname},
             {'name': 'KUBERNETES_SERVICE_PORT', 'value': str(endpoint.port or 443)}],
         'securityContext': _security(), 'volumeMounts': [
             {'name': 'socket', 'mountPath': '/csi'},
             {'name': 'api-identity', 'mountPath': TOKEN_PATH, 'readOnly': True}]}]


def _api_defaults(container):
    """Require API defaults in the measured Pod shape."""
    result = copy.deepcopy(container)
    if result.get('name') == 'azure-disk-helper':
        if result.get('terminationMessagePath') != HELPER_TERMINATION_PATH:
            raise ValueError()
    elif result.get('terminationMessagePath') != '/dev/termination-log':
        raise ValueError()
    if result.get('terminationMessagePolicy') != 'File':
        raise ValueError()
    if 'securityContext' in result:
        attestation._host_mcs_label(result['securityContext'])
    for env in result.get('env', []):
        field = env.get('valueFrom', {}).get('fieldRef', {})
        if field and field.get('apiVersion') != 'v1':
            raise ValueError()
    return result


def _pod_shape(config, role, pod):
    spec = pod['spec']
    binding = config['storage']['workspaceBinding']
    if (set(pod) != {'apiVersion', 'kind', 'metadata', 'spec'} or pod['apiVersion'] != 'v1' or pod['kind'] != 'Pod'
            or set(pod['metadata']) != {'namespace', 'labels', 'annotations'}
            or pod['metadata']['namespace'] != config['namespace']['name']
            or pod['metadata']['labels'].get('openshell.ai/boundary-role') != role
            or not isinstance(pod['metadata']['annotations'], dict)
            or attestation.ANNOTATION in pod['metadata']['annotations']
            or storage_approval.TARGET_PATH_ANNOTATION in pod['metadata']['annotations']
            or set(spec) - SPEC_FIELDS or spec.get('runtimeClassName') != config['runtimeClass']['name']
            or spec.get('serviceAccountName') != binding['serviceAccount']
            or spec.get('serviceAccount', binding['serviceAccount']) != binding['serviceAccount']
            or spec.get('automountServiceAccountToken') is not False or spec.get('enableServiceLinks') is not False
            or spec.get('restartPolicy') != 'Never'
            or spec.get('securityContext', {}).get('fsGroup') != 65534
            or type(spec['securityContext']['fsGroup']) is not int
            or spec['securityContext'].get('supplementalGroupsPolicy') != 'Strict'
            or not _equal(spec.get('schedulingGates'), [{'name': attestation.MANUAL_LAUNCH_GATE}])
               and not _equal(spec.get('schedulingGates'), [{'name': 'openshell.ai/bootstrap'}, {'name': attestation.MANUAL_LAUNCH_GATE}])):
        raise ValueError()
    if role == 'initializer' and (type(spec.get('activeDeadlineSeconds')) is not int or not 1 <= spec['activeDeadlineSeconds'] <= 300):
        raise ValueError()
    if role == 'workload' and 'activeDeadlineSeconds' in spec:
        raise ValueError()
    if type(spec.get('terminationGracePeriodSeconds')) is not int or not 1 <= spec['terminationGracePeriodSeconds'] <= 30:
        raise ValueError()
    pod_security = copy.deepcopy(spec['securityContext'])
    attestation._host_mcs_label(pod_security)
    if set(pod_security) - {'fsGroup','supplementalGroupsPolicy','runAsUser','runAsGroup','runAsNonRoot','seccompProfile','sysctls','fsGroupChangePolicy','supplementalGroups'}:
        raise ValueError()
    for key in ('runAsUser','runAsGroup'):
        if key in pod_security and (type(pod_security[key]) is not int or pod_security[key] != 65534):
            raise ValueError()
    if 'runAsNonRoot' in pod_security and pod_security['runAsNonRoot'] is not True:
        raise ValueError()
    for key in ('hostNetwork','hostPID','hostIPC','shareProcessNamespace'):
        if key in spec and spec[key] is not False:
            raise ValueError()
    if 'fsGroupChangePolicy' in pod_security and pod_security['fsGroupChangePolicy'] != 'OnRootMismatch':
        raise ValueError()
    if 'supplementalGroups' in pod_security and pod_security['supplementalGroups'] != []:
        raise ValueError()
    if 'dnsConfig' in spec and spec['dnsConfig'] != {'nameservers':['127.0.0.53'], 'options':[
            {'name':'ndots','value':'5'}, {'name':'timeout','value':'2'}, {'name':'attempts','value':'2'}]}:
        raise ValueError()
    if 'dnsConfig' in spec and spec.get('dnsPolicy') != 'None':
        raise ValueError()
    if 'seccompProfile' in pod_security and pod_security['seccompProfile'] != {'type':'RuntimeDefault'}:
        raise ValueError()
    if 'sysctls' in pod_security and pod_security['sysctls'] != [{'name':'net.ipv4.ip_unprivileged_port_start','value':'0'}]:
        raise ValueError()
    annotations = pod['metadata']['annotations']
    sizing = {'io.katacontainers.config.hypervisor.default_memory',
              'io.katacontainers.config.hypervisor.default_vcpus'}
    for key, value in annotations.items():
        if key.startswith('io.katacontainers.config.'):
            if key not in sizing or not isinstance(value, str) or not re.fullmatch(r'[1-9][0-9]{0,8}', value):
                raise ValueError()
    required_scc = config['storage']['transport']['namespace'] + '-guest'
    if pod['metadata']['annotations'].get('openshift.io/required-scc') != required_scc:
        raise ValueError()
    if pod['metadata']['annotations'].get('openshift.io/scc',required_scc) != required_scc:
        raise ValueError()
    if spec.get('nodeSelector',{}).get('kubernetes.io/hostname') != config['transportNode']['name']:
        raise ValueError()
    containers = spec['containers']
    app_name = 'initializer' if role == 'initializer' else 'agent'
    init = spec.get('initContainers', [])
    expected_names = ['azure-disk-helper', 'volume-wrapper']
    if role == 'workload':
        expected_names += ['saw-volume-readiness', 'openshell-sandbox-bootstrap']
    if [c['name'] for c in containers] != [app_name] or [c['name'] for c in init] != expected_names:
        raise ValueError()
    expected = helper_containers(config, role)
    for actual, fixed in zip(init[:2], expected):
        actual = _api_defaults(actual)
        # Keep API defaults and peer-pod allocation inside the enrolled shape.
        if not _equal(actual, fixed):
            raise ValueError()
    all_containers = containers + init
    for container in all_containers:
        if set(container) - CONTAINER_FIELDS or not attestation.IMAGE.fullmatch(container['image']):
            raise ValueError()
        if container['name'] in HELPERS:
            continue
        if 'restartPolicy' in container:
            raise ValueError()
        security = copy.deepcopy(container['securityContext'])
        attestation._host_mcs_label(security)
        security.setdefault('privileged', False)
        if 'seccompProfile' not in security and pod_security.get('seccompProfile') == {'type':'RuntimeDefault'}:
            security['seccompProfile'] = {'type':'RuntimeDefault'}
        expected_security = _security(uid=65534)
        if container['name'] == 'agent':
            readonly = security.setdefault('readOnlyRootFilesystem', False)
            if type(readonly) is not bool:
                raise ValueError()
            expected_security['readOnlyRootFilesystem'] = readonly
        if not _equal(security, expected_security):
            raise ValueError()
        if container.get('envFrom') or any('valueFrom' in env for env in container.get('env', [])):
            raise ValueError()
        if role == 'workload' and container['name'] == 'agent':
            environment = copy.deepcopy(container.get('env', []))
            # EnvVar.value is omitted by the API for a literal empty string.
            # Only this driver identity field can use that representation.
            for entry in environment:
                if entry == {'name':'OPENSHELL_OCI_IMAGE_USER'}:
                    entry['value'] = ''
            if len({e['name'] for e in environment}) != len(environment):
                raise ValueError()
            for entry in environment:
                if set(entry) != {'name', 'value'} or not isinstance(entry['value'], str):
                    raise ValueError()
                name, value = entry['name'], entry['value']
                if ((name == 'TMPDIR' and value == '/tmp')
                        or (name == 'OPENSHELL_TELEMETRY_ENABLED' and value in {'true','false'})
                        or (name == 'OPENSHELL_OCI_IMAGE_USER' and (
                            re.fullmatch(r'[0-9]{1,10}(?::[0-9]{1,10})?', value)
                            # The pinned driver clears the image identity only
                            # with its exact resolved non-root UID and GID.
                            or (value == '' and all({'name': key, 'value': '65534'} in environment
                                for key in ('OPENSHELL_SANDBOX_UID', 'OPENSHELL_SANDBOX_GID')))))
                        or (name in {'OPENSHELL_SANDBOX_UID','OPENSHELL_SANDBOX_GID'} and value == '65534')):
                    continue
                raise ValueError()
        if container['name'] in {'initializer', 'saw-volume-readiness'}:
            expected_args = ['--verify-only'] if container['name'] == 'saw-volume-readiness' else []
            if (container['command'] != ['python3', '-m', 'saw_kubernetes.guest_initialize']
                    or container.get('args', []) != expected_args or container.get('env') != [
                        {'name': guest_initialize.ENVIRONMENT, 'value': attestation.canonical(config['bundle'])}]):
                raise ValueError()
            if container['name'] == 'saw-volume-readiness' and container['image'] != config['pods']['initializer']['spec']['containers'][0]['image']:
                raise ValueError()
        elif container['name'] == 'agent':
            if container.get('command') != ['/.openshell/runtime/openshell-sandbox', '--bootstrap', '/.openshell/state/bootstrap/boundary.json'] or container.get('args'):
                raise ValueError()
        elif (container['name'] != 'openshell-sandbox-bootstrap'
              or container.get('command') != ['/openshell-sandbox', 'bootstrap'] or container.get('args') or container.get('env')):
            raise ValueError()
    volumes = spec['volumes']
    if len({v['name'] for v in volumes}) != len(volumes):
        raise ValueError()
    expected_aux = {'guest-kubelet': {'name': 'guest-kubelet', 'hostPath': {'path': '/var/lib/kubelet', 'type': 'Directory'}},
                    'socket': {'name': 'socket', 'emptyDir': {}}, 'tmp': {'name': 'tmp', 'emptyDir': {}}}
    for volume in volumes:
        name = volume['name']
        if name in expected_aux:
            if not _equal(volume, expected_aux[name]):
                raise ValueError()
        elif name == 'api-identity':
            if set(volume) != {'name', 'projected'}:
                raise ValueError()
        elif 'persistentVolumeClaim' in volume:
            if set(volume) != {'name', 'persistentVolumeClaim'}:
                raise ValueError()
        elif role == 'workload' and name in {'openshell-runtime', 'openshell-runtime-state', 'openshell-run'}:
            if not _equal(volume, {'name': name, 'emptyDir': {'medium':'Memory'}}):
                raise ValueError()
        elif role == 'workload' and name == 'openshell-pod-identity':
            actual_volume = copy.deepcopy(volume)
            projection = actual_volume['downwardAPI']
            if 'defaultMode' in projection and projection.pop('defaultMode') != 0o644:
                raise ValueError()
            field = projection['items'][0]['fieldRef']
            if 'apiVersion' in field and field.pop('apiVersion') != 'v1':
                raise ValueError()
            if not _equal(actual_volume, {'name':name, 'downwardAPI':{'items':[
                    {'path':'uid','fieldRef':{'fieldPath':'metadata.uid'}}]}}):
                raise ValueError()
        elif role == 'workload' and name == 'openshell-sandbox-bootstrap':
            if (set(volume) != {'name', 'secret'} or set(volume['secret']) != {'secretName', 'defaultMode'}
                    or type(volume['secret']['defaultMode']) is not int or volume['secret']['defaultMode'] != 0o440):
                raise ValueError()
            if not re.fullmatch(r'os-sandbox-[a-f0-9-]+-[a-f0-9]{12}', volume['secret']['secretName']):
                raise ValueError()
        else:
            raise ValueError()
    runtime_names = {'openshell-runtime','openshell-runtime-state','openshell-run',
                     'openshell-pod-identity','openshell-sandbox-bootstrap'}
    if role == 'workload' and not runtime_names <= {v['name'] for v in volumes}:
        raise ValueError()
    for name in expected_aux:
        if not any(v['name'] == name for v in volumes):
            raise ValueError()
    data_names = {v['name'] for v in volumes if 'persistentVolumeClaim' in v}
    runtime_mounts = {
        'openshell-runtime': {'name':'openshell-runtime','mountPath':'/.openshell/runtime','readOnly':True},
        'openshell-runtime-state': {'name':'openshell-runtime-state','mountPath':'/.openshell/state'},
        'openshell-pod-identity': {'name':'openshell-pod-identity','mountPath':'/.openshell/pod-identity','readOnly':True},
        'openshell-run': {'name':'openshell-run','mountPath':'/run'},
    }
    for container in all_containers:
        if role == 'workload' and container['name'] == 'agent':
            actual_mounts = {m['name']:m for m in container.get('volumeMounts',[])}
            if any(actual_mounts.get(name) != mount for name,mount in runtime_mounts.items()):
                raise ValueError()
        if container['name'] == 'openshell-sandbox-bootstrap':
            if not _equal(container.get('volumeMounts'), [
                    {'name':'openshell-sandbox-bootstrap','mountPath':'/.openshell/bootstrap-input','readOnly':True},
                    {'name':'openshell-runtime','mountPath':'/.openshell/runtime'},
                    {'name':'openshell-runtime-state','mountPath':'/.openshell/state'}]):
                raise ValueError()
        if container['name'] == 'saw-volume-readiness':
            mounts = container.get('volumeMounts', [])
            if len(mounts) != 3 or {m['name'] for m in mounts} != data_names:
                raise ValueError()
        for mount in container.get('volumeMounts', []):
            if container['name'] == app_name:
                if mount['name'] in data_names:
                    if mount.get('mountPropagation') != 'HostToContainer':
                        raise ValueError()
                elif role != 'workload' or mount['name'] not in runtime_mounts or not _equal(mount, runtime_mounts[mount['name']]):
                    raise ValueError()
            elif container['name'] == 'saw-volume-readiness':
                by_name = {v['name']:v['persistentVolumeClaim']['claimName'] for v in volumes if 'persistentVolumeClaim' in v}
                by_claim = {v['claimName']:v['role'] for v in config['storage']['volumes']}
                if mount['name'] not in by_name:
                    raise ValueError()
                data_role = by_claim[by_name[mount['name']]]
                fixed = {'name':mount['name'],'mountPath':'/'+data_role,'mountPropagation':'HostToContainer','readOnly':data_role=='gate'}
                actual_mount = dict(mount)
                actual_mount.setdefault('readOnly', False)
                if not _equal(actual_mount, fixed):
                    raise ValueError()
            elif container['name'] == 'openshell-sandbox-bootstrap':
                if mount['name'] not in {'openshell-sandbox-bootstrap','openshell-runtime','openshell-runtime-state'}:
                    raise ValueError()
            if 'subPath' in mount or 'subPathExpr' in mount or 'volumeDevices' in container:
                raise ValueError()
            if mount['name'] == 'guest-kubelet' and container['name'] != 'azure-disk-helper':
                raise ValueError()
            if mount['name'] in {'socket', 'tmp'} and container['name'] not in HELPERS:
                raise ValueError()
            if mount['name'] == 'api-identity' and container['name'] != 'volume-wrapper':
                raise ValueError()


def validate(value):
    """Validate enrolled authority and helper shape, with no API or key reads."""
    try:
        from . import launch_authority
        if (not isinstance(value, dict) or not FIELDS <= set(value) <= FIELDS | {'bootstrapBinding','lifecycle','browserProof'}
                or type(value['schemaVersion']) is not int or value['schemaVersion'] != 3
                or len(attestation.canonical(value).encode()) > 1024 * 1024):
            raise ValueError()
        if 'lifecycle' in value and value['lifecycle']!={'mode':'administrator-sequential'}:
            raise ValueError()
        if 'bootstrapBinding' in value:
            bootstrap_binding.configuration(value['bootstrapBinding'])
            if value['bootstrapBinding']['gatewayServiceAccount'] == value['storage']['workspaceBinding']['serviceAccount']:
                raise ValueError()
        identity = value['identity']
        if set(identity) != {'owner', 'subject', 'registration', 'installation', 'workspace', 'sandbox'}:
            raise ValueError()
        for field in ('owner', 'workspace', 'sandbox'):
            _name(identity[field], 19 if field == 'owner' else 63)
        for field in ('subject', 'installation'):
            _uid(identity[field])
        if not re.fullmatch(r'[a-f0-9]{16}', identity['registration']):
            raise ValueError()
        if 'browserProof' in value:
            browser_proof.validate(value['browserProof'], identity)
        node = value['transportNode']
        if set(node) != {'name', 'uid'}:
            raise ValueError()
        _name(node['name'], 253); _uid(node['uid'])
        namespace = value['namespace']
        if set(namespace) != {'name', 'uid'} or namespace['name'] != 'saw-' + identity['owner']:
            raise ValueError()
        _uid(namespace['uid'])
        authority = launch_authority.configuration(value['authority'])
        if (authority['namespace'] != namespace or authority['registration'] != identity['registration']
                or authority['slot'] != identity['workspace'] + '--' + identity['sandbox']):
            raise ValueError()
        admission = value['admission']
        if set(admission) != {'policyUID','bindingUID','parentPolicyUID','parentBindingUID','parentPolicySHA256','parentBindingSHA256'}:
            raise ValueError()
        for key in ('policyUID','bindingUID','parentPolicyUID','parentBindingUID'):
            _uid(admission[key])
        if len({admission[key] for key in ('policyUID','bindingUID','parentPolicyUID','parentBindingUID')}) != 4:
            raise ValueError()
        for key in ('parentPolicySHA256','parentBindingSHA256'):
            _sha(admission[key])
        runtime = value['runtimeClass']
        if set(runtime) != {'name', 'uid', 'sha256'}:
            raise ValueError()
        _name(runtime['name']); _uid(runtime['uid']); _sha(runtime['sha256'])
        settings = attestation.validate({'attestation': value['attestation']})
        if settings is None or settings['schemaVersion'] != 2 or set(settings['launchPolicies']) != {identity['workspace'] + '/' + identity['sandbox']}:
            raise ValueError()
        if not attestation.IMAGE.fullmatch(value['helperImage']):
            raise ValueError()
        bundle = guest_initialize.public_input(attestation.canonical(value['bundle']))
        if any(bundle[key] != identity[key] for key in ('owner', 'subject', 'workspace', 'sandbox')):
            raise ValueError()
        storage = value['storage']
        if (set(storage) != {'schemaVersion', 'role', 'namespace', 'transport', 'volumes', 'workspaceBinding'}
                or type(storage['schemaVersion']) is not int or storage['schemaVersion'] != 1
                or storage['role'] != 'workload' or storage['namespace'] != namespace
                or storage['workspaceBinding']['registration'] != identity['registration']
                or storage['workspaceBinding']['namespace'] != namespace['name']
                or storage['workspaceBinding']['namespaceUID'] != namespace['uid']
                or storage['workspaceBinding']['transportNamespace'] != storage['transport']['namespace']
                or storage['workspaceBinding']['transportNamespaceUID'] != storage['transport']['namespaceUID']):
            raise ValueError()
        if set(value['pods']) != set(ROLES):
            raise ValueError()
        for role in ROLES:
            _pod_shape(value, role, value['pods'][role])
        baseline = settings['launchPolicies'][identity['workspace'] + '/' + identity['sandbox']]
        for role, entry in baseline.items():
            if entry['pod']['metadata']['namespace'] != namespace['name']:
                raise ValueError()
        workload, = [c for c in baseline['workload']['pod']['spec']['containers'] if c['name'] == 'agent']
        if workload['image'] != value['pods']['workload']['spec']['containers'][-1]['image']:
            raise ValueError()
        return copy.deepcopy(value)
    except (bootstrap_binding.BootstrapError,storage_lifecycle.LifecycleError,browser_proof.BrowserProofError) as error:
        raise StorageContractError(str(error)) from None
    except Exception:
        raise StorageContractError('ConfidentialStorageBoundaryRejected') from None


def verify(pod, value, read):
    """Check the exact enrolled Pod and current public storage identities."""
    from . import storage_admission
    config = validate(value)
    try:
        role = pod['metadata']['labels']['openshell.ai/boundary-role']
        if role not in (*ROLES,'supervisor') or pod['metadata']['namespace'] != config['namespace']['name']:
            raise ValueError()
        if role=='supervisor':
            slot=config['identity']['workspace']+'/'+config['identity']['sandbox']
            expected=config['attestation']['launchPolicies'][slot]['supervisor']['pod']
            # Supervisors retain the schema-2 non-root shape. They never inherit
            # disk helpers, projected storage authority or the workspace SCC.
            attestation.launch_policy_input(pod)
        else:
            expected = config['pods'][role]
        actual_spec, expected_spec = copy.deepcopy((pod['spec'], expected['spec']))
        if role == 'workload' and 'bootstrapBinding' in config:
            bootstrap_binding.secret_name(pod)
            current, = [v for v in actual_spec['volumes'] if v['name']==bootstrap_binding.VOLUME]
            prototype, = [v for v in expected_spec['volumes'] if v['name']==bootstrap_binding.VOLUME]
            current['secret']['secretName'] = prototype['secret']['secretName']
        for spec in (actual_spec, expected_spec):
            spec['schedulingGates'] = [g for g in spec.get('schedulingGates', []) if g.get('name') != 'openshell.ai/bootstrap']
        if not _equal(actual_spec, expected_spec):
            raise StorageContractError('ConfidentialStoragePodChanged')
        if any(pod['metadata'].get('labels', {}).get(k) != v for k, v in expected['metadata'].get('labels',{}).items()):
            raise ValueError()
        annotations = pod['metadata'].get('annotations', {})
        if any(annotations.get(k) != v for k, v in expected['metadata'].get('annotations',{}).items()):
            raise ValueError()
        expected_scc=expected['metadata'].get('annotations',{}).get('openshift.io/required-scc')
        if expected_scc and annotations.get('openshift.io/scc',expected_scc)!=expected_scc:
            raise ValueError()
        if any(k.startswith('io.katacontainers.config.') and k not in expected['metadata'].get('annotations',{})
               and k != attestation.ANNOTATION for k in annotations):
            raise ValueError()
        runtime = read('/apis/node.k8s.io/v1/runtimeclasses/' + config['runtimeClass']['name'])
        namespace = read('/api/v1/namespaces/' + config['namespace']['name'])
        if (namespace['metadata']['uid'] != config['namespace']['uid'] or namespace['metadata'].get('deletionTimestamp')
                or runtime['metadata']['uid'] != config['runtimeClass']['uid'] or runtime['metadata'].get('deletionTimestamp')
                or runtime.get('handler') != 'kata-remote'
                or attestation.digest({k: runtime.get(k) for k in ('handler', 'scheduling', 'overhead')}) != config['runtimeClass']['sha256']):
            raise StorageContractError('ConfidentialStorageBoundaryChanged')
        node = read('/api/v1/nodes/' + config['transportNode']['name'])
        if (node['metadata']['uid'] != config['transportNode']['uid'] or node['metadata'].get('deletionTimestamp')
                or node.get('spec', {}).get('unschedulable') is True
                or not any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in node.get('status', {}).get('conditions', []))
                or node['metadata'].get('labels', {}).get('kubernetes.io/hostname') != config['transportNode']['name']
                or any(node['metadata'].get('labels', {}).get(k) != v for k,v in runtime.get('scheduling', {}).get('nodeSelector', {}).items())):
            raise StorageContractError('ConfidentialStorageBoundaryChanged')
        storage_admission.verify(config, read)
        fields = {'storageBoundarySHA256': attestation.digest(config)}
        if role!='supervisor':
            fields['storageSHA256']=storage_approval.verify(pod, snapshot(config, role), read)
        if role=='workload' and 'lifecycle' in config:
            fields['initializationSHA256']=storage_lifecycle.verify(config,read)
        if 'bootstrapBinding' in config:
            bootstrap_binding.verify_guard(config,read)
            if role == 'workload':
                fields['bootstrapReference'] = bootstrap_binding.capture(pod,config,read)
        return fields
    except (bootstrap_binding.BootstrapError,storage_lifecycle.LifecycleError,browser_proof.BrowserProofError) as error:
        raise StorageContractError(str(error)) from None
    except (StorageContractError, storage_approval.StorageError):
        raise
    except storage_admission.AdmissionError as error:
        raise StorageContractError(str(error)) from None
    except Exception:
        raise StorageContractError('ConfidentialStorageBoundaryChanged') from None


def verify_release_references(config, references, observed):
    """Bind the fresh administrator receipt to the enrolled Trustee objects.

    Receipt deployment hashes include the complete live spec. The enrolled
    deployment hash excludes only the documented rollout bookkeeping. Check
    each format rather than treating them as interchangeable.
    """
    try:
        for name in ('trustee', 'resourcePolicy', 'referenceValues'):
            expected = config['attestation']['references'][name]
            reference, obj = references[name], observed[name]
            if reference['path'] != expected['path'] or reference['uid'] != expected['uid']:
                raise ValueError()
            digest = (attestation.trustee_deployment_digest(obj['spec']) if name == 'trustee'
                      else attestation.digest(obj['data']))
            if digest != expected['sha256']:
                raise ValueError()
    except Exception:
        raise StorageContractError('ConfidentialStorageTrusteeApprovalChanged') from None


def generator_input(pod, value, read):
    """Adapt one checked reservation to the pinned generator, without deployment.

    Preserve native sidecar restart policy and all guest commands, privileges
    and mounts. Remove only API controls checked in the complete boundary.
    Resolve the downward fields from this actual Pod and pinned worker.
    """
    from . import launch_approval
    config = validate(value)
    try:
        if attestation.ANNOTATION in pod['metadata'].get('annotations', {}):
            raise ValueError()
        namespace = read('/api/v1/namespaces/' + config['namespace']['name'])
        runtime = read('/apis/node.k8s.io/v1/runtimeclasses/' + config['runtimeClass']['name'])
        request = launch_approval.reservation_request(pod, namespace, runtime,
            attestation.digest(config), storage=config, read=read, authority=config['authority'])
        if request.get('initdataPending') is not True or 'initdataSHA256' in request:
            raise ValueError()
        result = copy.deepcopy(pod)
        result.pop('status', None)
        result['metadata'] = {key: result['metadata'][key] for key in ('name','namespace','labels','annotations')
                              if key in result['metadata']}
        spec = result['spec']
        for key in ('schedulingGates','activeDeadlineSeconds','automountServiceAccountToken','enableServiceLinks','overhead','hostPID','hostIPC'):
            spec.pop(key, None)
        pod_security = spec['securityContext']
        pod_security.pop('supplementalGroupsPolicy')
        pod_security.pop('fsGroupChangePolicy', None)
        pod_security.pop('seccompProfile', None)
        pod_security.pop('sysctls', None)
        pod_security.pop('runAsNonRoot', None)
        attestation._host_mcs_label(pod_security)
        resolved = {'metadata.name':pod['metadata']['name'], 'metadata.namespace':config['namespace']['name'],
                    'metadata.uid':pod['metadata']['uid'], 'spec.nodeName':config['transportNode']['name']}
        for container in spec['containers'] + spec['initContainers']:
            container['securityContext'].pop('runAsNonRoot')
            attestation._host_mcs_label(container['securityContext'])
            for env in container.get('env', []):
                if 'valueFrom' in env:
                    field = env.pop('valueFrom')['fieldRef']['fieldPath']
                    env['value'] = resolved[field]
        for volume in spec['volumes']:
            if 'projected' in volume:
                # The exact audience, lifetime, CA and namespace projection are
                # validated by storage_approval. The parser models type only.
                del volume['projected']['sources']
            if 'persistentVolumeClaim' in volume:
                volume['persistentVolumeClaim'].pop('readOnly', None)
        return result, request
    except StorageContractError:
        raise
    except Exception:
        raise StorageContractError('ConfidentialStorageGeneratorInputRejected') from None



def launch_inputs_digest(value):
    """Seal launch authority without a cycle through its measurement approvals.

    Full enrollment still pins the complete observation snapshots. The guest
    measures their object identities and all executable/trust inputs. Snapshot
    hashes and the RVPS set digest are verified at enrollment and release; they
    cannot enter the preimage of the measurement they approve.
    """
    config=validate(value)
    settings=config['attestation']
    inputs={key:copy.deepcopy(value) for key,value in config.items() if key!='attestation'}
    inputs['attestation']={key:copy.deepcopy(settings[key]) for key in (
        'enabled','schemaVersion','tee','kbsURL','kbsCA','policyDigest','launchPolicies','imagePolicy','driver')}
    dependent={'resourcePolicy','referenceValues','qualification'}
    inputs['approvalObjects']={key:{field:ref[field] for field in (
        ('path','uid') if key in dependent else ('path','uid','sha256'))}
        for key,ref in settings['references'].items()}
    return attestation.digest(inputs)


def validate_site(site,mode):
    """Validate optional storage inputs before an entry point changes state."""
    try:
        if not isinstance(site,dict):raise ValueError()
        if 'confidentialStorageContracts' not in site:return None
        contracts=site['confidentialStorageContracts']
        if mode!='kata' or not isinstance(contracts,dict) or len(contracts)!=1:raise ValueError()
        settings=attestation.validate(site)
        if settings is None:raise ValueError()
        for slot,value in contracts.items():
            config=validate(value)
            if (slot!=config['identity']['workspace']+'/'+config['identity']['sandbox']
                    or not _equal(settings,attestation.validate({'attestation':config['attestation']}))):raise ValueError()
            driver_placement(config)
        return copy.deepcopy(contracts)
    except Exception:
        raise StorageContractError('ConfidentialStoragePlanRejected') from None



def registration_identity(site, mode, owner, slots, read, current=None):
    """Use only the prepared identity in an administrator's closed contract.

    This selects no measurements and grants no launch approval. Entry points
    must still run the full preflight before publishing a registration.
    """
    try:
        contracts = validate_site(site, mode)
        if contracts is None:
            return None
        if (not isinstance(slots, (list, tuple, set)) or len(slots) != len(set(slots))
                or set(slots) != set(contracts)):
            raise ValueError()
        config = next(iter(contracts.values()))
        identity = config['identity']
        if (identity['owner'] != owner or identity['subject'] != site.get('subject')
                or config['namespace']['name'] != 'saw-' + owner
                or (current is not None and current != identity['registration'])):
            raise ValueError()
        namespace = read('/api/v1/namespaces/' + config['namespace']['name'])
        metadata = namespace['metadata']
        if (metadata.get('uid') != config['namespace']['uid']
                or metadata.get('deletionTimestamp')
                or namespace.get('status', {}).get('phase') != 'Active'
                or metadata.get('annotations', {}).get('saw.redhat.com/prepared-registration') != identity['registration']
                or metadata.get('labels', {}).get('saw.redhat.com/runtime-owner') != identity['installation']):
            raise ValueError()
        return copy.deepcopy(identity)
    except Exception:
        raise StorageContractError('ConfidentialStorageRegistrationRejected') from None


def driver_placement(value):
    """Derive an optional driver template from this exact enrolled boundary.

    This grants no admission exception or measurement authority. The driver
    still creates an inert, gated Pod. Its executable inputs must match the
    stock generation and its actual bootstrap reference needs a fresh review.
    """
    config=validate(value)
    try:
        if (config.get('bootstrapBinding',{}).get('mode')!='per-pod'
                or config.get('lifecycle')!={'mode':'administrator-sequential'}): raise ValueError()
        expected=[{'name':'openshell.ai/bootstrap'},{'name':attestation.MANUAL_LAUNCH_GATE}]
        if not _equal(config['pods']['workload']['spec']['schedulingGates'],expected): raise ValueError()
        slot=config['identity']['workspace']+'/'+config['identity']['sandbox']
        supervisor=config['attestation']['launchPolicies'][slot]['supervisor']['pod']
        if {'name':attestation.MANUAL_LAUNCH_GATE} not in supervisor['spec'].get('schedulingGates',[]): raise ValueError()
        return {'schema_version':3,'boundary_sha256':attestation.digest(config),
                'pod_template':copy.deepcopy(config['pods']['workload'])}
    except Exception:
        raise StorageContractError('ConfidentialStorageDriverPlacementRejected') from None


def bind_placements(base,contracts):
    """Add only derived storage data to an already validated placement set."""
    try:
        if not isinstance(contracts,dict) or len(contracts)!=1 or set(contracts)!=set(base['placements']):raise ValueError()
        result=copy.deepcopy(base)
        for slot,value in contracts.items():
            config=validate(value);identity=config['identity']
            if (slot!=identity['workspace']+'/'+identity['sandbox']
                    or base['identity']!={k:identity[k] for k in ('owner','registration','installation')}
                    or base['settings_sha256']!=attestation.digest(attestation.validate({'attestation':config['attestation']}))
                    or any(base['placements'][slot][role].get('manual_launch_review') is not True
                           or base['placements'][slot][role]['runtime_class_name']!=config['runtimeClass']['name']
                           for role in ('supervisor','workload'))):raise ValueError()
            result['placements'][slot]['workload']['experimental_storage_json']=attestation.canonical(driver_placement(config))
        return result
    except StorageContractError:raise
    except Exception:
        raise StorageContractError('ConfidentialStoragePlacementMismatch') from None


def validate_plan(plan):
    """Validate schema 3 before a reconciler can perform any RPC or mutation."""
    try:
        if type(plan['schemaVersion']) is not int or plan['schemaVersion']!=3 or plan['mode']!='kata':raise ValueError()
        contracts=plan['storageContracts']
        if not isinstance(contracts,dict) or len(contracts)!=1:raise ValueError()
        slots={w['name']+'/'+s['name'] for w in plan['workspaces'] for s in w['sandboxes']}
        if slots!=set(contracts):raise ValueError()
        for slot,config in contracts.items():
            config=validate(config);identity=config['identity']
            if (plan['namespace']!=config['namespace']['name'] or plan['namespaceUID']!=config['namespace']['uid']
                    or plan['ownerID']!=identity['installation'] or plan['ownerSubject']!=identity['subject']
                    or plan['runtimeClass']!=config['runtimeClass']):raise ValueError()
            claims={(r['workspace'],r['name']):r['uid'] for r in plan['claims']}
            if len(claims)!=3 or claims!={(identity['workspace'],v['claimName']):v['claimUID'] for v in config['storage']['volumes']}:raise ValueError()
            base=attestation.placement_contract({'attestation':config['attestation']},identity['owner'],identity['registration'],
                identity['installation'],[slot],config['runtimeClass']['name'])
            if not _equal(plan['attestation'],bind_placements(base,contracts)):raise ValueError()
        return copy.deepcopy(contracts)
    except Exception:
        raise StorageContractError('ConfidentialStoragePlanRejected') from None


def initializer_job(value,name):
    """Render one inert initializer Job. No retries, TTL or provider material."""
    config=validate(value)
    try:
        _name(name,52)
        if config.get('lifecycle')!={'mode':'administrator-sequential'}:raise ValueError()
        template=copy.deepcopy(config['pods']['initializer'])
        template['metadata'].pop('namespace')
        template['metadata']['labels']['saw.redhat.com/slot']=config['authority']['slot']
        return {'apiVersion':'batch/v1','kind':'Job','metadata':{'name':name,'namespace':config['namespace']['name']},
                'spec':{'backoffLimit':0,'completions':1,'parallelism':1,'template':{'metadata':template['metadata'],'spec':template['spec']}}}
    except Exception:
        raise StorageContractError('ConfidentialInitializerJobRejected') from None
