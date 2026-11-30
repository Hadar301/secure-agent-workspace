"""Schema-3 compilation uses the real profile and measured-policy validators."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

from saw_kubernetes import attestation as a,storage_contract,compile_profile_files
from .test_storage_driver import ready,enrolled,setup,bound_setup,bound

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location('shared_confidential_test_inputs',ROOT/'tests/installer/test_confidential_contract.py')
INPUTS=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(INPUTS)


@pytest.fixture
def compilable(ready):
    cfg=copy.deepcopy(ready);identity=cfg['identity']
    files,config=INPUTS.confidential_agent.__wrapped__(INPUTS.approved.__wrapped__())
    for key,value in list(files.items()):
        if key.endswith('sandbox.yaml'):
            doc=yaml.safe_load(value);doc['spec']['sandboxes'][0].update(name='notebook',image=cfg['pods']['workload']['spec']['containers'][0]['image'])
            files[key]=yaml.safe_dump(doc)
    names={'work':'workspace-notebook','gate':'saw-gate-notebook','audit':'saw-audit-notebook'}
    old={v['claimName']:names[v['role']] for v in cfg['storage']['volumes']}
    for volume in cfg['storage']['volumes']:volume['claimName']=names[volume['role']]
    cfg['storage']['workspaceBinding']['claims']=[names[role] for role in ('work','gate','audit')]
    for role,pod in cfg['pods'].items():
        for volume in pod['spec']['volumes']:
            if 'persistentVolumeClaim' in volume:volume['persistentVolumeClaim']['claimName']=old[volume['persistentVolumeClaim']['claimName']]
        pod['spec']['initContainers'][:2]=storage_contract.helper_containers(cfg,role)
        for helper in pod['spec']['initContainers'][:2]:helper['resources']={}
    config.update(ownerID=identity['installation'],ownerSubject=identity['subject'],namespaceUID=cfg['namespace']['uid'],
        workloadRuntimeClassUID=cfg['runtimeClass']['uid'],workloadRuntimeClassDigest=cfg['runtimeClass']['sha256'])
    binding=config['bindings'].pop('default/toolbox');config['bindings']={'default/notebook':binding}
    gate=binding['toolGate'];gate.pop('receiptKey');gate['localAudit']=True
    binding['workspace'].update(claimName=names['work'],uid=cfg['storage']['volumes'][0]['claimUID'])
    for role,key in (('gate','trusted'),('audit','audit')):
        gate[key].update(claimName=names[role],uid=next(v['claimUID'] for v in cfg['storage']['volumes'] if v['role']==role))
    ctx=config['confidentialAttestation'];ctx.update(owner=identity['owner'],registration=identity['registration'],installation=identity['installation'])
    # The existing legacy fixture obtains the actual whole-volume command.
    # Then compile it with the real schema-2 measured launch validator below.
    legacy=compile_profile_files(files,config)
    spec=legacy['workspaces'][0]['sandboxes'][0]['spec']
    supervisor=cfg['attestation']['launchPolicies']['default/notebook']['supervisor']
    entry={'name':'OPENSHELL_MAIN_PROCESS_SPEC','value':a.canonical({'version':1,'command':spec['command'],
        'tty':spec['tty'],'await_main_process_attachment':False})}
    supervisor['pod']['spec']['containers'][0].setdefault('env',[]).append(entry)
    rules,encoded=supervisor['template'].split('\n\npolicy_data := ',1)
    data=json.loads(encoded.replace(a.IDENTITY_MARKER,'null'));data.pop('saw_identity')
    data['containers'][1]['OCI']['Process']['Env'].append(entry['name']+'='+entry['value'])
    supervisor['template']=a.compile_launch_policy(supervisor['pod'],rules+'\n\npolicy_data := '+json.dumps(data))
    cfg['attestation']['policyDigest']=a.digest(cfg['attestation']['launchPolicies'])
    ctx['settings']=cfg['attestation'];ctx['storageContracts']={'default/notebook':cfg}
    return files,config


def test_real_compiler_produces_a_closed_gated_schema3_plan(compilable):
    plan=compile_profile_files(*compilable)
    assert plan['schemaVersion']==3
    assert storage_contract.validate_plan(plan)==compilable[1]['confidentialAttestation']['storageContracts']
    placement=plan['attestation']['placements']['default/notebook']['workload']
    assert placement['manual_launch_review'] is True
    assert json.loads(placement['experimental_storage_json'])['schema_version']==3
    sandbox=plan['workspaces'][0]['sandboxes'][0]
    assert a.ANNOTATION not in sandbox['spec']['template']['platform_config']['annotations']
    assert compile_profile_files(*compilable)==plan


@pytest.mark.parametrize('change',['subject','namespace','claims','configuration','runtime','slot'])
def test_real_compiler_rejects_changed_administrator_identity(compilable,change):
    files,config=compilable
    if change=='subject':config['ownerSubject']='foreign'
    elif change=='namespace':config['namespaceUID']='foreign'
    elif change=='claims':config['bindings']['default/notebook']['workspace']['uid']='foreign'
    elif change=='configuration':config['confidentialAttestation']['storageContracts']['default/notebook']['unapproved']='PRIVATE_INPUT'
    elif change=='runtime':config['workloadRuntimeClassUID']='foreign'
    else:config['confidentialAttestation']['storageContracts']['other/notebook']=config['confidentialAttestation']['storageContracts'].pop('default/notebook')
    from saw_kubernetes import ContractError
    with pytest.raises(ContractError) as error:compile_profile_files(files,config)
    assert 'PRIVATE_INPUT' not in str(error.value)


def test_gateway_chart_preserves_the_exact_storage_payload(compilable,tmp_path):
    import shutil,subprocess,tomllib
    helm=shutil.which('helm')
    if not helm:pytest.skip('Helm is required')
    files,config=compilable;plan=compile_profile_files(files,config)
    cfg=config['confidentialAttestation']['storageContracts']['default/notebook']
    placements=plan['attestation']['placements']['default/notebook']
    values=yaml.safe_load((ROOT/'tests/fixtures/saw-kubernetes-values.yaml').read_text())
    values['deployment']['mode']='kata';k=values['kubernetes']
    k['workload']['runtimeClassName']='kata-remote'
    k['confidential']={'enabled':True,'supervisors':{'default/notebook':{key:placements['supervisor'][key]
        for key in ('runtime_class_name','init_data','manual_launch_review')}},'workloads':{'default/notebook':{key:placements['workload'][key]
        for key in ('runtime_class_name','init_data','manual_launch_review','experimental_storage_json')}}}
    k['confidential']['supervisors']['default/notebook']['bootstrap_json']=cfg['attestation']['launchPolicies']['default/notebook']['supervisor']['pod']['spec']['containers'][0]['env'][0]['value']
    path=tmp_path/'public-values.yaml';path.write_text(yaml.safe_dump(values))
    result=subprocess.run([helm,'template','saw-test',str(ROOT/'charts/openshell-saw-kubernetes'),'-n','saw-alice','-f',str(path),
        '--api-versions','agents.x-k8s.io/v1beta1/Sandbox','--api-versions','policy.networking.k8s.io/v1alpha1/AdminNetworkPolicy'],capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
    docs=[v for v in yaml.safe_load_all(result.stdout) if v]
    cm=next(v for v in docs if v['kind']=='ConfigMap' and 'gateway.toml' in v.get('data',{}))
    driver=tomllib.loads(cm['data']['gateway.toml'])['openshell']['drivers']['kubernetes']
    assert driver['confidential_workloads']['default/notebook']['experimental_storage_json']==placements['workload']['experimental_storage_json']
    gateway=next(v for v in docs if v['kind']=='StatefulSet')
    assert 'runtimeClassName' not in gateway['spec']['template']['spec']


def test_controller_storage_access_stays_named_and_read_only(compilable,tmp_path):
    import shutil,subprocess
    helm=shutil.which('helm')
    if not helm:pytest.skip('Helm is required')
    _,config=compilable;context=copy.deepcopy(config['confidentialAttestation'])
    values=yaml.safe_load((ROOT/'tests/fixtures/saw-kubernetes-controller-values.yaml').read_text())
    values['configuration'].update(mode='kata',workloadRuntimeClass='kata-remote',confidentialAttestation=context)
    path=tmp_path/'controller-values.yaml';path.write_text(yaml.safe_dump(values))
    result=subprocess.run([helm,'template','alice',str(ROOT/'charts/saw-kubernetes-controller'),'-n','saw-ci-trusted','-f',str(path)],capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
    docs=[v for v in yaml.safe_load_all(result.stdout) if v]
    roles=[v for v in docs if v['kind'] in ('Role','ClusterRole') and v['metadata']['name'].endswith('-storage')]
    assert len(roles)==2
    assert all(rule['verbs']==['get'] and rule.get('resourceNames') and 'secrets' not in rule['resources'] for role in roles for rule in role['rules'])
    cluster=next(v for v in roles if v['kind']=='ClusterRole')
    assert cluster['rules'][0]['resourceNames']==['saw-saw-alice-storage-v3','saw-saw-alice-bootstrap-v3','saw-saw-alice-runtime-launch-writer']


def test_parent_stack_uses_the_same_storage_authority(compilable,tmp_path):
    spec=importlib.util.spec_from_file_location('portal_storage_chart_inputs',ROOT/'tests/charts/test_portal_container.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    files,config=compilable;plan=compile_profile_files(files,config)
    cfg=config['confidentialAttestation']['storageContracts']['default/notebook']
    site=copy.deepcopy(module.SITE)
    site['attestation']={'references':module.confidential_references()}
    site=module.confidential_site(site,structural=True)
    site['kataRuntimeClass']=cfg['runtimeClass']
    site['credentialReferences']={'inference':'secret/data/hub/saw-alice/credentials/inference',
        'web-search':'secret/data/hub/saw-alice/credentials/web-search'}
    site['attestation']['enabled']=True
    site['automaticEnrollment']['reference']['sandboxPlacement']='a'*64
    site['automaticEnrollment']['reference']['sandboxPlacementBinding']='a'*64
    binding=site['enrollment']['intent']['bindings']['confidentialAttestation']
    binding['placements']=copy.deepcopy(plan['attestation']['placements'])
    binding['storageContracts']={'default/notebook':cfg}
    values={'site':site,'owner':'alice','ownerSubject':site['subject'],
        'registration':cfg['identity']['registration'],'installationID':cfg['identity']['installation'],
        'vaultPrefix':module.user()['vaultPrefix'],'global':module.GLOBAL}
    docs=module.render('saw-portal-container','alice','saw-alice',values,show_only='templates/stack.yaml')
    app=next(obj for obj in docs if obj['kind']=='Application' and obj['spec']['source'].get('path')=='charts/saw-runtime-policies')
    policy=app['spec']['source']['helm']['valuesObject']
    assert policy['confidentialStorage']=={'enabled':True,'serviceAccount':cfg['storage']['workspaceBinding']['serviceAccount']}
    assert policy['confidentialInstanceApproval']=={'enabled':True,'configMapName':cfg['authority']['configMap']['name'],
        'configMapUID':cfg['authority']['configMap']['uid'],'namespaceUID':cfg['namespace']['uid'],
        'registration':cfg['identity']['registration'],'slot':'default--notebook','boundarySHA256':a.digest(cfg)}
    assert policy['confidentialLaunchApprovalUsers']==cfg['authority']['approvalUsers']
    enrolled_site=copy.deepcopy(site)
    enrolled_site['enrollment'].update(registration=values['registration'],image='registry.example.test/controller@sha256:'+'b'*64,revision='c'*40)
    enrolled_bindings=enrolled_site['enrollment']['intent']['bindings']
    enrolled_site['enrollment']['intent']['profileRef']={'name':'saw-bom-profiles'}
    enrolled_bindings.update(copy.deepcopy(config))
    enrolled_bindings['confidentialAttestation']['placements']=copy.deepcopy(plan['attestation']['placements'])
    enrolled_site['targets']={'default/notebook':{'workspace':'default','sandbox':'notebook',
        'base':'notebook','relayID':'0123456789abcdef','ui':False}}
    runtime=module.render('saw-portal-container','alice','saw-alice',dict(values,site=enrolled_site,ownerSubject=config['ownerSubject']),
        show_only='templates/enrolled-runtime.yaml')
    assert not any(obj['kind']=='Job' for obj in runtime)
    assert not any(obj['kind']=='ServiceAccount' and obj['metadata']['name']=='saw-gate-preparation' for obj in runtime)
    controller=next(obj for obj in runtime if obj['kind']=='Application')
    assert controller['spec']['source']['helm']['valuesObject']['configuration']['credentialSecrets']==[]
    assert 'experimental_storage_json' not in policy['confidentialWorkloads']['default--notebook']
    user=module.user();user['values']['deployment']['mode']='kata'
    projected={'global':module.GLOBAL,'users':[user],'containerSites':{'alice':site},
        'projection':{'enabled':True,'egress':[{'ports':[{'protocol':'TCP','port':443}]}]}}
    site['confidentialStorageContracts']={'default/notebook':cfg}
    with pytest.raises(AssertionError,match='ConfidentialStorageProjectorImageRequired'):
        module.render('saw-users','workspaces','saw-installation',projected)
    projected['projection']['image']=site['automaticEnrollment']['image']
    module.render('saw-users','workspaces','saw-installation',projected)
    cfg['authority']['namespace']['name']='foreign'
    with pytest.raises(AssertionError,match='ConfidentialStorageAuthorityRejected'):
        module.render('saw-portal-container','alice','saw-alice',values,show_only='templates/stack.yaml')


@pytest.mark.parametrize('change',['gate','missing-model','unused-model'])
def test_initializer_publication_must_match_compiled_profile(compilable,change):
    from saw_kubernetes import ContractError,guest_initialize
    files,config=compilable
    cfg=config['confidentialAttestation']['storageContracts']['default/notebook']
    if change=='gate':
        cfg['bundle']['gateDigest']='sha256:'+'f'*64
    elif change=='missing-model':
        config['bindings']['default/notebook']['toolGate']['modelSelector']=True
    else:
        identity=cfg['identity']
        cfg['bundle']=guest_initialize.configuration(*(identity[k] for k in ('owner','subject','workspace','sandbox')),
            publication={'model':{'model':'other-model','generation':1}})
    for pod in cfg['pods'].values():
        for container in pod['spec']['containers']+pod['spec'].get('initContainers',[]):
            if container['name'] in ('initializer','saw-volume-readiness'):
                container['env']=[{'name':guest_initialize.ENVIRONMENT,'value':a.canonical(cfg['bundle'])}]
    with pytest.raises(ContractError,match='^ConfidentialInitializerPublicationMismatch$') as error:
        compile_profile_files(files,config)
    assert error.value.safe_reason=='ConfidentialInitializerPublicationMismatch'


def test_browser_requires_an_enrolled_workload_resource(compilable):
    from saw_kubernetes import ContractError
    files,config=compilable
    config['bindings']['default/notebook']['browser']={'origin':'https://ui.example.test','ownerLogin':'alice'}
    with pytest.raises(ContractError,match='^ConfidentialBrowserProofRequired$'):
        compile_profile_files(files,config)


def test_browser_startup_requires_a_new_measured_supervisor_command(compilable,monkeypatch):
    from saw_kubernetes import ContractError,browser_proof
    files,config=compilable
    cfg=config['confidentialAttestation']['storageContracts']['default/notebook']
    cfg['browserProof']=browser_proof.configuration(cfg['identity'])
    config['bindings']['default/notebook']['browser']={'origin':'https://ui.example.test','ownerLogin':'alice'}
    captured=[];real=a.verify_launch_spec
    def observe(settings,key,spec):
        captured.append(copy.deepcopy(spec))
        return real(settings,key,spec)
    monkeypatch.setattr(a,'verify_launch_spec',observe)
    with pytest.raises(ContractError,match='^AttestationLaunchSpecMismatch$'):
        compile_profile_files(files,config)
    command=captured[-1]['command'][2]
    assert 'browser-proof-exec' in command
    assert 'readFileSync(\'/sandbox/.saw/gate-volume/bundle/relay-proof' not in command
    assert " + '.' + proof" not in command
    supervisor=cfg['attestation']['launchPolicies']['default/notebook']['supervisor']
    entry=next(item for item in supervisor['pod']['spec']['containers'][0]['env'] if item['name']=='OPENSHELL_MAIN_PROCESS_SPEC')
    before=entry['value']
    entry['value']=a.canonical({'version':1,'command':captured[-1]['command'],
        'tty':False,'await_main_process_attachment':False})
    rules,encoded=supervisor['template'].split('\n\npolicy_data := ',1)
    data=json.loads(encoded.replace(a.IDENTITY_MARKER,'null'));data.pop('saw_identity')
    env=data['containers'][1]['OCI']['Process']['Env']
    env[env.index(entry['name']+'='+before)]=entry['name']+'='+entry['value']
    supervisor['template']=a.compile_launch_policy(supervisor['pod'],rules+'\n\npolicy_data := '+json.dumps(data))
    cfg['attestation']['policyDigest']=a.digest(cfg['attestation']['launchPolicies'])
    config['confidentialAttestation']['settings']=cfg['attestation']
    monkeypatch.setattr(a,'verify_launch_spec',real)
    plan=compile_profile_files(files,config)
    assert plan['schemaVersion']==3
    assert plan['workspaces'][0]['sandboxes'][0]['spec']['command']==captured[-1]['command']


def test_unused_browser_authority_is_not_enrolled(compilable):
    from saw_kubernetes import ContractError,browser_proof
    files,config=compilable
    cfg=config['confidentialAttestation']['storageContracts']['default/notebook']
    cfg['browserProof']=browser_proof.configuration(cfg['identity'])
    with pytest.raises(ContractError,match='^ConfidentialBrowserProofBindingRejected$'):
        compile_profile_files(files,config)
