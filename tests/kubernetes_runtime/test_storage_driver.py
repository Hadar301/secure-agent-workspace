"""The driver payload is derived from a closed boundary, not caller Pod YAML."""
import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

from saw_kubernetes import attestation as a, storage_contract as m
from .test_storage_contract import enrolled, setup, bound_setup
from .test_bootstrap_binding import bound

ROOT=Path(__file__).resolve().parents[2]


@pytest.fixture
def ready(bound):
    _,config,_,_,_=bound
    config['lifecycle']={'mode':'administrator-sequential'}
    config['pods']['workload']['spec']['schedulingGates']=[{'name':'openshell.ai/bootstrap'},{'name':a.MANUAL_LAUNCH_GATE}]
    roles=config['attestation']['launchPolicies']['default/notebook']
    for entry in roles.values():entry['pod']['spec']['schedulingGates']=[{'name':a.MANUAL_LAUNCH_GATE}]
    config['attestation']['policyDigest']=a.digest(config['attestation']['launchPolicies'])
    return config


def test_payload_is_exactly_derived_from_the_enrolled_template(ready):
    before=copy.deepcopy(ready)
    payload=m.driver_placement(ready)
    assert payload=={'schema_version':3,'boundary_sha256':a.digest(ready),'pod_template':ready['pods']['workload']}
    assert ready==before
    payload['pod_template']['spec']['containers'][0]['image']='changed'
    assert ready==before
    assert a.ANNOTATION not in payload['pod_template']['metadata']['annotations']


@pytest.mark.parametrize('change',['no-lifecycle','no-bootstrap-binding','no-driver-gate','no-admin-gate','no-supervisor-review','helper','runtime','unknown'])
def test_payload_rejects_unreviewed_input(ready,change):
    if change=='no-lifecycle': del ready['lifecycle']
    elif change=='no-bootstrap-binding': del ready['bootstrapBinding']
    elif change=='no-driver-gate': ready['pods']['workload']['spec']['schedulingGates']=[{'name':a.MANUAL_LAUNCH_GATE}]
    elif change=='no-admin-gate': ready['pods']['workload']['spec']['schedulingGates']=[{'name':'openshell.ai/bootstrap'}]
    elif change=='no-supervisor-review':
        del ready['attestation']['launchPolicies']['default/notebook']['supervisor']['pod']['spec']['schedulingGates']
        ready['attestation']['policyDigest']=a.digest(ready['attestation']['launchPolicies'])
    elif change=='helper': ready['pods']['workload']['spec']['initContainers'][0]['image']='PRIVATE_INPUT'
    elif change=='runtime': ready['runtimeClass']['name']='foreign'
    else: ready['unreviewed']='PRIVATE_INPUT'
    with pytest.raises(m.StorageContractError) as exc: m.driver_placement(ready)
    assert 'PRIVATE_INPUT' not in str(exc.value)


def test_artifact_action_writes_only_a_new_public_file(ready,tmp_path,monkeypatch,capsys):
    spec=importlib.util.spec_from_file_location('storage_driver_artifact',ROOT/'scripts/confidential-artifacts.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    source,output=tmp_path/'boundary.json',tmp_path/'driver.json'
    source.write_text(a.canonical(ready))
    monkeypatch.setattr(sys,'argv',['confidential-artifacts.py','storage-driver','--storage-boundary',str(source),'--output',str(output)])
    assert module.main()==0
    assert json.loads(output.read_text())==m.driver_placement(ready)
    assert output.stat().st_mode & 0o777==0o600
    before=output.read_bytes()
    assert module.main()==1
    assert output.read_bytes()==before
    assert 'registry.example.test' not in capsys.readouterr().out


def plan_for(config):
    from saw_kubernetes.compiler import SOURCE_REVISION
    identity=config['identity'];slot=identity['workspace']+'/'+identity['sandbox']
    base=a.placement_contract({'attestation':config['attestation']},identity['owner'],identity['registration'],
        identity['installation'],[slot],config['runtimeClass']['name'])
    contracts={slot:config}
    body={'schemaVersion':3,'sourceRevision':SOURCE_REVISION,'mode':'kata','ownerID':identity['installation'],
        'ownerSubject':identity['subject'],'namespace':config['namespace']['name'],'namespaceUID':config['namespace']['uid'],
        'runtimeClass':config['runtimeClass'],'storageContracts':contracts,
        'requestedPlacement':{'supervisor':'confidential','workload':'confidential'},
        'claims':[{'workspace':identity['workspace'],'name':v['claimName'],'uid':v['claimUID']} for v in config['storage']['volumes']],
        'attestation':m.bind_placements(base,contracts),'workspaces':[{'name':identity['workspace'],'providers':[],
            'sandboxes':[{'name':identity['sandbox']}]}]}
    return {**body,'revision':a.digest(body)}


def test_plan_binds_full_template_to_owner_slot_runtime_and_claims(ready):
    plan=plan_for(ready)
    assert m.validate_plan(plan)==plan['storageContracts']
    encoded=plan['attestation']['placements']['default/notebook']['workload']['experimental_storage_json']
    assert json.loads(encoded)==m.driver_placement(ready)
    assert a.ANNOTATION not in json.loads(encoded)['pod_template']['metadata']['annotations']


@pytest.mark.parametrize('change',['schema','subject','owner','namespace','runtime','claim','slot','placement','lifecycle'])
def test_plan_rejects_a_storage_or_identity_mismatch(ready,change):
    plan=plan_for(ready)
    if change=='schema':plan['schemaVersion']=2
    elif change=='subject':plan['ownerSubject']='foreign'
    elif change=='owner':plan['ownerID']='foreign'
    elif change=='namespace':plan['namespaceUID']='foreign'
    elif change=='runtime':plan['runtimeClass']={**plan['runtimeClass'],'uid':'foreign'}
    elif change=='claim':plan['claims'][0]['uid']='foreign'
    elif change=='slot':plan['workspaces'][0]['sandboxes'][0]['name']='foreign'
    elif change=='placement':plan['attestation']['placements']['default/notebook']['workload']['experimental_storage_json']='{}'
    else:del plan['storageContracts']['default/notebook']['lifecycle']
    with pytest.raises(m.StorageContractError,match='^ConfidentialStoragePlanRejected$'):m.validate_plan(plan)


def test_schema3_reaches_the_real_gate_before_any_rpc(ready,tmp_path):
    from saw_kubernetes import Reconciler,ContractError
    plan=plan_for(ready);checks=[]
    class RPC:
        def call(self,*args):pytest.fail('no RPC before live approval checks pass')
    def gate(candidate):
        checks.append(candidate['schemaVersion'])
        raise ContractError('initialization not complete',safe_reason='ConfidentialInitializationRequired')
    reconciler=Reconciler(RPC(),tmp_path,lambda _:pytest.fail('initialization gate comes first'),verify_confidential=gate)
    with pytest.raises(ContractError) as error:reconciler.reconcile(plan,generation=1)
    assert error.value.safe_reason=='ConfidentialInitializationRequired'
    assert checks==[3]
    assert not (tmp_path/'state.json').exists()


def test_boundary_recomputes_the_exact_schema3_placement(ready):
    from saw_kubernetes.boundary import verify_confidential_plan,BoundaryError
    plan=plan_for(ready);identity=ready['identity']
    context={'settings':ready['attestation'],'owner':identity['owner'],'registration':identity['registration'],
        'installation':identity['installation'],'storageContracts':plan['storageContracts']}
    config={'workloadRuntimeClass':ready['runtimeClass']['name']}
    verify_confidential_plan(config,plan,context)
    plan['attestation']['placements']['default/notebook']['workload']['experimental_storage_json']='{}'
    with pytest.raises(BoundaryError,match='^AttestationPlanMismatch$'):verify_confidential_plan(config,plan,context)


def test_initializer_renderer_cannot_launch_or_retry_a_guest(ready):
    job=m.initializer_job(ready,'initialize-notebook')
    assert job['metadata']['namespace']==ready['namespace']['name']
    assert job['spec']['backoffLimit']==0 and job['spec']['completions']==job['spec']['parallelism']==1
    spec=job['spec']['template']['spec']
    assert spec['schedulingGates']==[{'name':a.MANUAL_LAUNCH_GATE}]
    assert spec['containers'][0]['name']=='initializer'
    assert spec['containers'][0]['securityContext']['runAsUser']==65534
    assert not any('secret' in volume for volume in spec['volumes'])
    assert 'ttlSecondsAfterFinished' not in job['spec']


def test_controller_requires_public_revocation_before_shutdown(ready):
    from saw_kubernetes.adapters import KubernetesResourceVerifier
    from saw_kubernetes.compiler import OWNER
    from saw_kubernetes import ContractError,launch_authority,launch_approval
    import base64,gzip
    plan=plan_for(ready);authority=ready['authority'];boundary=a.digest(ready)
    obj={'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':authority['configMap']['name'],'uid':authority['configMap']['uid'],
        'namespace':ready['namespace']['name'],'resourceVersion':'1'},'data':{}}
    obj['data']=launch_authority.initialize_patch(obj,authority,boundary)[-1]['value']
    namespace={'metadata':{'uid':plan['namespaceUID'],'labels':{OWNER:plan['ownerID']}}}
    verifier=KubernetesResourceVerifier(lambda *args:namespace,lambda _:None,read_public=lambda _:obj)
    verifier.verify_shutdown(plan)
    encoded=base64.b64encode(gzip.compress(b'public-review')).decode()
    entry={'role':'supervisor','podName':'supervisor','slot':authority['slot'],'registration':authority['registration'],
        'boundarySHA256':boundary,'podSHA256':'a'*64,'initdata':encoded,'initdataSHA256':launch_approval.initdata_sha256(encoded),
        'requestSHA256':'b'*64,'reviewSHA256':'c'*64}
    obj['data'].update({'pod.00000000-0000-4000-8000-000000000999.'+k:v for k,v in entry.items()})
    with pytest.raises(ContractError) as error:verifier.verify_shutdown(plan)
    assert error.value.safe_reason=='ConfidentialInstanceRevocationRequired'


def test_site_gate_uses_the_same_closed_contract(ready):
    site={'attestation':copy.deepcopy(ready['attestation']),'confidentialStorageContracts':{'default/notebook':ready}}
    assert m.validate_site(site,'kata')==site['confidentialStorageContracts']
    assert m.validate_site({},'container') is None
    assert m.validate_site({},'vm') is None


@pytest.mark.parametrize('change',['mode','empty','settings','slot','unknown'])
def test_entry_point_gate_rejects_storage_before_api_reads(ready,change):
    from saw_kubernetes import preflight
    site={'attestation':copy.deepcopy(ready['attestation']),'confidentialStorageContracts':{'default/notebook':ready}}
    mode='kata'
    if change=='mode':mode='container'
    elif change=='empty':site['confidentialStorageContracts']={}
    elif change=='settings':site['attestation']['references']['resourcePolicy']['sha256']='f'*64
    elif change=='slot':site['confidentialStorageContracts']={'other/notebook':ready}
    else:ready['unapproved']='PRIVATE_INPUT'
    reads=[]
    with pytest.raises(preflight.PreflightError) as error:
        preflight.verify_attestation(site,mode,lambda path:reads.append(path))
    assert error.value.reason=='ConfidentialStoragePlanRejected'
    assert reads==[]
    assert 'PRIVATE_INPUT' not in str(error.value)


def test_packaged_entry_gate_stops_without_the_canonical_runtime(ready,monkeypatch):
    import importlib
    from saw_kubernetes import preflight
    original=importlib.import_module
    def unavailable(name,*args,**kwargs):
        if name=='saw_kubernetes.storage_contract':raise ImportError('PRIVATE_INPUT')
        return original(name,*args,**kwargs)
    monkeypatch.setattr(importlib,'import_module',unavailable)
    reads=[]
    site={'attestation':ready['attestation'],'confidentialStorageContracts':{'default/notebook':ready}}
    with pytest.raises(preflight.PreflightError) as error:
        preflight.verify_attestation(site,'kata',lambda path:reads.append(path))
    assert error.value.reason=='ConfidentialStorageRuntimePackageUnavailable'
    assert reads==[]
    assert 'PRIVATE_INPUT' not in str(error.value)


@pytest.fixture
def prepared_portal(ready):
    site = {'subject': ready['identity']['subject'],
            'attestation': copy.deepcopy(ready['attestation']),
            'confidentialStorageContracts': {'default/notebook': ready}}
    namespace = {'metadata': {'name': 'saw-alice', 'uid': ready['namespace']['uid'],
        'annotations': {'saw.redhat.com/prepared-registration': ready['identity']['registration']},
        'labels': {'saw.redhat.com/runtime-owner': ready['identity']['installation']}},
        'status': {'phase': 'Active'}}
    return site, namespace


def test_prepared_registration_uses_closed_contract_and_live_namespace(prepared_portal):
    site, namespace = prepared_portal
    before = copy.deepcopy(site)
    reads = []
    def read(path):
        reads.append(path)
        return namespace
    actual = m.registration_identity(site, 'kata', 'alice', ['default/notebook'], read)
    assert actual == site['confidentialStorageContracts']['default/notebook']['identity']
    assert reads == ['/api/v1/namespaces/saw-alice']
    assert site == before
    actual['registration'] = 'changed'
    assert site == before
    assert m.registration_identity(site, 'kata', 'alice', ['default/notebook'], read,
        current=before['confidentialStorageContracts']['default/notebook']['identity']['registration']) == before['confidentialStorageContracts']['default/notebook']['identity']


@pytest.mark.parametrize('change', ['owner', 'subject', 'profile', 'current', 'legacy-current',
    'namespace-uid', 'deleting', 'inactive', 'missing-marker', 'foreign-marker',
    'foreign-installation', 'missing-namespace', 'read-denied', 'invalid-contract'])
def test_prepared_registration_fails_closed_without_private_input(prepared_portal, change):
    site, namespace = prepared_portal
    owner, slots, current = 'alice', ['default/notebook'], None
    if change == 'owner': owner = 'foreign'
    elif change == 'subject': site['subject'] = '00000000-0000-4000-8000-000000000999'
    elif change == 'profile': slots = ['foreign/notebook']
    elif change == 'current': current = '0000000000000999'
    elif change == 'legacy-current': current = ''
    elif change == 'namespace-uid': namespace['metadata']['uid'] = '00000000-0000-4000-8000-000000000999'
    elif change == 'deleting': namespace['metadata']['deletionTimestamp'] = '2026-01-01T00:00:00Z'
    elif change == 'inactive': namespace['status']['phase'] = 'Terminating'
    elif change == 'missing-marker': namespace['metadata']['annotations'].clear()
    elif change == 'foreign-marker': namespace['metadata']['annotations']['saw.redhat.com/prepared-registration'] = 'PRIVATE_INPUT'
    elif change == 'foreign-installation': namespace['metadata']['labels']['saw.redhat.com/runtime-owner'] = 'PRIVATE_INPUT'
    elif change == 'invalid-contract': site['confidentialStorageContracts']['default/notebook']['unapproved'] = 'PRIVATE_INPUT'
    def read(path):
        if change == 'read-denied': raise PermissionError('PRIVATE_INPUT')
        if change == 'missing-namespace': return None
        return namespace
    with pytest.raises(m.StorageContractError) as error:
        m.registration_identity(site, 'kata', owner, slots, read, current)
    assert str(error.value) == 'ConfidentialStorageRegistrationRejected'
    assert 'PRIVATE_INPUT' not in str(error.value)


def test_ordinary_registration_has_no_storage_override_or_api_read():
    def unexpected(path):
        pytest.fail('ordinary mode must not read a storage reservation')
    assert m.registration_identity({}, 'container', 'alice', [], unexpected) is None
    assert m.registration_identity({}, 'vm', 'alice', [], unexpected) is None
