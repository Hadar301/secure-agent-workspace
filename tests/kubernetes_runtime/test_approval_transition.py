"""Approval refresh changes observations only; it never grants a Pod launch."""
import base64
import copy
import importlib.util
import json
from pathlib import Path

import pytest

from saw_kubernetes import attestation as a,launch_authority,storage_admission,storage_contract,storage_lifecycle as m
from .test_storage_lifecycle import initialized,NOW
from .test_bootstrap_binding import bound
from .test_storage_contract import enrolled,setup,bound_setup,ready_policy,uid,observed
from .test_storage_compiler import INPUTS

ROOT=Path(__file__).resolve().parents[2]


def platform_snapshot(config,objects,changed=False):
    site,seeds=INPUTS.approved.__wrapped__()
    settings=config['attestation']
    values={key:copy.deepcopy(seeds[ref['path']]) for key,ref in site['attestation']['references'].items()}
    values['trustee']['status']['readyReplicas']=1
    references=json.loads(values['referenceValues']['data']['reference_value'])
    if changed:
        entry=json.loads(base64.b64decode(references['snp_pcr08']))
        entry['value'].append(('e' if changed=='second' else 'f')*64)
        references['snp_pcr08']=base64.b64encode(a.canonical(entry).encode()).decode()
        values['referenceValues']['data']['reference_value']=a.canonical(references)
        values['resourcePolicy']['data']['resource-policy.rego']+='\n# reviewed measurement snapshot '+str(changed)+'\n'
    settings['referenceSet']=a.digest(references)
    values['qualification']['data'].update(tee=settings['tee'],gatewayImage=settings['driver']['gatewayImage'],
        supervisorImage=settings['driver']['supervisorImage'],referenceSet=settings['referenceSet'],
        policyDigest=settings['policyDigest'],imagePolicyDigest=a.digest(settings['imagePolicy']),
        attestationPolicyDigest=a.digest(values['attestationPolicy']['data']),resourcePolicyDigest=a.digest(values['resourcePolicy']['data']))
    for key,obj in values.items():
        expected=settings['references'][key];obj['metadata']['uid']=expected['uid']
        field='spec' if key in ('trustee','trusteeConfig') else 'data'
        digest=a.trustee_deployment_digest if key=='trustee' else a.trustee_config_digest if key=='trusteeConfig' else a.digest
        expected['sha256']=digest(obj[field]);objects[expected['path']]=obj
    assert a.verify_platform({'attestation':settings},objects.__getitem__)==a.digest(settings)


def install_policies(config,objects):
    for obj in storage_admission.all_resources(config):
        policy=obj['kind']=='ValidatingAdmissionPolicy';name=obj['metadata']['name']
        number=(801 if policy else 802) if name.endswith('-bootstrap-v3') else (700 if policy else 701)
        obj['metadata']['uid']=uid(number);ready_policy(obj)
        objects['/apis/admissionregistration.k8s.io/v1/'+('validatingadmissionpolicies' if policy else 'validatingadmissionpolicybindings')+'/'+name]=obj


@pytest.fixture(params=['qualified','empty','omitted'])
def transitioning(bound,request):
    _,config,objects,_,_=bound
    platform_snapshot(config,objects)
    _,previous,objects,obj,cleanup=initialized.__wrapped__(bound)
    obj['data']=m.approve_patch(obj,previous,cleanup,a.digest(cleanup),objects.__getitem__,now=NOW)[-1]['value']
    next_config=copy.deepcopy(previous);platform_snapshot(next_config,objects,changed=True)
    install_policies(next_config,objects)
    record=m.receipt(obj['data'],previous['authority'],a.digest(previous))
    proof={'schemaVersion':1,'previousBoundarySHA256':a.digest(previous),'nextBoundarySHA256':a.digest(next_config),
        'launchInputsSHA256':storage_contract.launch_inputs_digest(previous),'initializationSHA256':a.digest(record),
        'checkedAt':'2030-01-01T00:00:00Z','expiresAt':'2030-01-01T00:05:00Z',
        'checks':{k:True for k in ('immutableInputsReviewed','allWorkspaceVMsRemoved','cloudInventoryComplete','trusteeLoadedHashesMatch')},
        'cloud':{'removedVMs':[cleanup['cloud']['vm']],**{k:cleanup['cloud'][k] for k in ('virtualMachines','disks')}}}
    if request.param!='qualified':
        reference=next_config['attestation']['references']['qualification']
        if request.param=='omitted':objects[reference['path']].pop('data',None)
        else:objects[reference['path']]['data']={}
        reference['sha256']=a.digest({})
        proof['nextBoundarySHA256']=a.digest(next_config)
        install_policies(next_config,objects)
    return previous,next_config,objects,obj,proof


def transition(case):
    previous,next_config,objects,obj,proof=case
    return m.transition_patch(obj,previous,next_config,proof,a.digest(proof),objects.__getitem__,now=NOW)


def test_transition_preserves_origin_and_conflict_checks(transitioning):
    previous,next_config,objects,obj,proof=transitioning;before=copy.deepcopy(transitioning)
    assert a.digest(previous)!=a.digest(next_config)
    assert storage_contract.launch_inputs_digest(previous)==storage_contract.launch_inputs_digest(next_config)
    old=m.receipt(obj['data'],previous['authority'],a.digest(previous))
    patch=transition(transitioning)
    assert transitioning==before
    assert patch[:2]==[{'op':'test','path':'/metadata/uid','value':obj['metadata']['uid']},
        {'op':'test','path':'/metadata/resourceVersion','value':obj['metadata']['resourceVersion']}]
    candidate={**obj,'data':patch[-1]['value']}
    assert launch_authority._entries(candidate,next_config['authority'],a.digest(next_config))=={}
    record=m.receipt(candidate['data'],next_config['authority'],a.digest(next_config))
    assert record=={**old,'boundarySHA256':a.digest(next_config)}
    path='/api/v1/namespaces/saw-alice/configmaps/'+next_config['authority']['configMap']['name']
    objects[path]=candidate
    assert m.verify(next_config,objects.__getitem__)==a.digest(record)
    with pytest.raises(ValueError):launch_authority._entries(candidate,previous['authority'],a.digest(previous))


@pytest.mark.parametrize('change',['identity','ca','runtime','images','command','reviewer','bundle','policy','source','authority','storage','node'])
def test_changed_immutable_inputs_cannot_refresh(transitioning,change):
    _,cfg,_,obj,proof=transitioning
    if change=='identity':cfg['identity']['subject']=uid(910)
    elif change=='ca':cfg['attestation']['kbsCA']='PRIVATE_INPUT'
    elif change=='runtime':cfg['runtimeClass']['uid']=uid(910)
    elif change=='images':cfg['helperImage']='registry.example.test/helper@sha256:'+'d'*64
    elif change=='command':cfg['pods']['workload']['spec']['containers'][-1]['command']=['PRIVATE_INPUT']
    elif change=='reviewer':cfg['authority']['approvalUsers']=['other@example.test']
    elif change=='bundle':cfg['bundle']['unapproved']='PRIVATE_INPUT'
    elif change=='policy':cfg['attestation']['references']['attestationPolicy']['sha256']='d'*64
    elif change=='source':cfg['bootstrapBinding']['sourceSHA256']='d'*64
    elif change=='authority':cfg['authority']['configMap']['uid']=uid(910)
    elif change=='storage':cfg['storage']['volumes'][0]['claimUID']=uid(910)
    else:cfg['transportNode']['uid']=uid(910)
    proof['nextBoundarySHA256']=a.digest(cfg);before=copy.deepcopy(obj)
    with pytest.raises(m.LifecycleError) as error:transition(transitioning)
    assert 'PRIVATE_INPUT' not in str(error.value)
    assert obj==before


@pytest.mark.parametrize('change',['pod-active','pod-assigned','pod-staged','pod-gate','pod-deleting','pod-namespace','pod-list','job','job-list',
    'attachment','record','namespace','header','authority-uid','rv','receipt','receipt-origin','receipt-inputs','proof-inputs','proof-old','proof-next',
    'proof-record','expired','future','long','check','extra','vm','vm-alias','disk','cloud-page','native-policy','native-status','bootstrap-policy','reference','trustee','rvps'])
def test_transition_rejects_incomplete_or_changed_authority(transitioning,change):
    previous,cfg,objects,obj,proof=transitioning
    if change.startswith('pod-') and change!='pod-list':
        pod=observed((cfg,objects));pod['metadata']['uid']=uid(920)
        pod['metadata']['annotations'].pop(a.ANNOTATION)
        if change=='pod-active':pod['status']={'phase':'Running'}
        elif change=='pod-assigned':pod['spec']['nodeName']='worker-canary'
        elif change=='pod-staged':pod['metadata']['annotations'][a.ANNOTATION]='PRIVATE_INPUT'
        elif change=='pod-gate':pod['spec']['schedulingGates']=[]
        elif change=='pod-deleting':pod['metadata']['deletionTimestamp']='2030-01-01T00:00:00Z'
        else:pod['metadata']['namespace']='foreign'
        objects['/api/v1/namespaces/saw-alice/pods']['items']=[pod]
    elif change in ('pod-list','job-list'):
        path='/api/v1/namespaces/saw-alice/pods' if change=='pod-list' else '/apis/batch/v1/namespaces/saw-alice/jobs'
        objects[path]['metadata']={'continue':'page2'}
    elif change=='job':objects['/apis/batch/v1/namespaces/saw-alice/jobs']['items']=[{'spec':{'template':cfg['pods']['initializer']}}]
    elif change=='attachment':objects['/apis/storage.k8s.io/v1/volumeattachments']['items']=[{'spec':{'source':{'persistentVolumeName':cfg['storage']['volumes'][0]['pvName']}}}]
    elif change=='record':
        v=cfg['storage']['volumes'][0];objects['/apis/confidentialcontainers.org/v1alpha1/namespaces/'+cfg['storage']['transport']['namespace']+'/peerpodvolumes/'+v['recordName']]['spec']['vmID']='PRIVATE_INPUT'
    elif change=='namespace':objects['/api/v1/namespaces/saw-alice']['metadata']['uid']=uid(920)
    elif change=='header':obj['data']['boundarySHA256']='d'*64
    elif change=='authority-uid':obj['metadata']['uid']=uid(920)
    elif change=='rv':obj['metadata']['resourceVersion']=''
    elif change=='receipt':obj['data'][m.PREFIX+'bundleSHA256']='d'*64
    elif change=='receipt-origin':obj['data'][m.PREFIX+'originBoundarySHA256']='PRIVATE_INPUT'
    elif change=='receipt-inputs':obj['data'][m.PREFIX+'launchInputsSHA256']='d'*64;proof['initializationSHA256']=a.digest(m.receipt(obj['data'],previous['authority'],a.digest(previous)))
    elif change in ('proof-inputs','proof-old','proof-next','proof-record'):
        proof[{'proof-inputs':'launchInputsSHA256','proof-old':'previousBoundarySHA256','proof-next':'nextBoundarySHA256','proof-record':'initializationSHA256'}[change]]='d'*64
    elif change=='expired':proof['expiresAt']='2030-01-01T00:00:00Z'
    elif change=='future':proof['checkedAt']='2030-01-01T00:01:00Z'
    elif change=='long':proof['expiresAt']='2030-01-01T00:30:00Z'
    elif change=='check':proof['checks']['cloudInventoryComplete']=False
    elif change=='extra':proof['unapproved']='PRIVATE_INPUT'
    elif change in ('vm','vm-alias'):
        value=proof['cloud']['removedVMs'][0]
        proof['cloud']['virtualMachines']['items']=[value if change=='vm' else {**value,'id':'renamed'}]
    elif change=='disk':proof['cloud']['disks'][0]['managedBy']='PRIVATE_INPUT'
    elif change=='cloud-page':proof['cloud']['virtualMachines']['continue']='page2'
    elif change.startswith('native-'):
        key='/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/saw-saw-alice-storage-v3'
        if change=='native-status':objects[key]['status']['observedGeneration']=0
        else:objects[key]['spec']['failurePolicy']='Ignore'
    elif change=='bootstrap-policy':objects['/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/saw-saw-alice-bootstrap-v3']['metadata']['uid']=uid(920)
    elif change=='reference':objects[cfg['attestation']['references']['resourcePolicy']['path']]['data']['unapproved']='PRIVATE_INPUT'
    elif change=='trustee':objects[cfg['attestation']['references']['trustee']['path']]['status']['availableReplicas']=0
    else:objects[cfg['attestation']['references']['referenceValues']['path']]['data']['reference_value']='PRIVATE_INPUT'
    before=copy.deepcopy(obj)
    with pytest.raises(m.LifecycleError) as error:transition(transitioning)
    assert 'PRIVATE_INPUT' not in str(error.value)
    assert obj==before


def test_inert_reservation_and_default_runtime_gateway_do_not_block(transitioning):
    _,cfg,objects,_,_=transitioning
    pod=observed((cfg,objects));pod['metadata']['uid']=uid(921);pod['metadata']['annotations'].pop(a.ANNOTATION)
    gateway={'metadata':{'namespace':'saw-alice','uid':uid(922)},'spec':{'containers':[]}}
    objects['/api/v1/namespaces/saw-alice/pods']['items']=[pod,gateway]
    transition(transitioning)


def test_legacy_initialization_is_upgraded_only_with_its_exact_previous_boundary(transitioning):
    previous,next_config,_,obj,proof=transitioning
    for key in ('launchInputsSHA256','originBoundarySHA256'):obj['data'].pop(m.PREFIX+key)
    obj['data'][m.PREFIX+'version']='1'
    old=m.receipt(obj['data'],previous['authority'],a.digest(previous));proof['initializationSHA256']=a.digest(old)
    data=transition(transitioning)[-1]['value']
    record=m.receipt(data,next_config['authority'],a.digest(next_config))
    assert record=={**old,'version':'2','boundarySHA256':a.digest(next_config),
        'originBoundarySHA256':a.digest(previous),'launchInputsSHA256':storage_contract.launch_inputs_digest(previous)}


def test_transition_never_invents_initialization(transitioning):
    _,cfg,objects,obj,proof=transitioning
    obj['data']={k:v for k,v in obj['data'].items() if not k.startswith(m.PREFIX)}
    proof['initializationSHA256']=a.digest(None)
    data=transition(transitioning)[-1]['value']
    assert not any(k.startswith(m.PREFIX) for k in data)
    obj['data']=data
    with pytest.raises(m.LifecycleError,match='^ConfidentialInitializationRequired$'):m.verify(cfg,objects.__getitem__)


def test_any_outstanding_pod_approval_stops_transition(transitioning):
    import gzip
    from saw_kubernetes import launch_approval
    previous,_,_,obj,_=transitioning
    encoded=base64.b64encode(gzip.compress(b'public-reviewed-initdata')).decode()
    entry={'role':'supervisor','podName':'supervisor','slot':previous['authority']['slot'],
        'registration':previous['authority']['registration'],'boundarySHA256':a.digest(previous),
        'podSHA256':'a'*64,'initdata':encoded,'initdataSHA256':launch_approval.initdata_sha256(encoded),
        'requestSHA256':'b'*64,'reviewSHA256':'c'*64}
    obj['data'].update({'pod.'+uid(930)+'.'+k:v for k,v in entry.items()})
    assert launch_authority._entries(obj,previous['authority'],a.digest(previous))
    with pytest.raises(m.LifecycleError,match='^ConfidentialPreviousInstanceApprovalPresent$'):transition(transitioning)


def test_empty_header_is_not_a_transition_authority(transitioning):
    transitioning[3]['data']={}
    with pytest.raises(m.LifecycleError,match='^ConfidentialApprovalTransitionRejected$'):transition(transitioning)


@pytest.mark.parametrize('mutation',[None,'reviewer','reference','authority','namespace','entry','write','stale-rv','stale-uid'])
def test_cli_rechecks_all_inputs_after_server_preview(transitioning,tmp_path,mutation):
    from datetime import datetime,timedelta,timezone
    previous,cfg,objects,obj,proof=transitioning
    now=datetime.now(timezone.utc).replace(microsecond=0)
    proof['checkedAt']=now.isoformat().replace('+00:00','Z')
    proof['expiresAt']=(now+timedelta(minutes=5)).isoformat().replace('+00:00','Z')
    objects['/api/v1/namespaces/saw-alice']['kind']='Namespace'
    objects['/api/v1/namespaces/saw-alice']['metadata']['name']='saw-alice'
    spec=importlib.util.spec_from_file_location('approval_transition_cli',ROOT/'scripts/saw-confidential-launch.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    paths={name:tmp_path/(name+'.json') for name in ('previous','next','review')}
    for name,value in (('previous',previous),('next',cfg),('review',proof)):paths[name].write_text(a.canonical(value))
    args=module.parser().parse_args(['transition-approval','--context','test-context','--namespace','saw-alice',
        '--boundary-sha256',a.digest(cfg),'--storage-approval',str(paths['next']),
        '--previous-storage-approval',str(paths['previous']),'--previous-boundary-sha256',a.digest(previous),
        '--approval',str(paths['review']),'--approved-sha256',a.digest(proof)])
    calls=[];read_paths=[];before=copy.deepcopy(obj)
    class Client:
        def username(self):return 'other@example.test' if calls and mutation=='reviewer' else 'admin@example.test'
        def read(self,path):
            assert '/secrets/' not in path
            read_paths.append(path)
            return copy.deepcopy(objects[path])
        def command(self,arguments,value):
            calls.append(arguments)
            assert arguments[:2]==['patch','configmap']
            if '--dry-run=server' not in arguments:
                if mutation=='stale-rv':obj['metadata']['resourceVersion']='changed'
                elif mutation=='stale-uid':obj['metadata']['uid']=uid(950)
            candidate=copy.deepcopy(obj)
            for operation in json.loads(value):
                parts=operation['path'].strip('/').split('/');parent=candidate
                for key in parts[:-1]:parent=parent[key]
                if operation['op']=='test':
                    if parent[parts[-1]]!=operation['value']:raise module.launch.LaunchError('ConfidentialLaunchApiRejected')
                else:parent[parts[-1]]=operation['value']
            if '--dry-run=server' in arguments:
                if mutation=='reference':objects[cfg['attestation']['references']['resourcePolicy']['path']]['data']['changed']='PRIVATE_INPUT'
                elif mutation=='authority':obj['metadata']['uid']=uid(940)
                elif mutation=='namespace':objects['/api/v1/namespaces/saw-alice']['metadata']['uid']=uid(940)
                elif mutation=='entry':obj['data']['pod.invalid.role']='supervisor'
                elif mutation=='write':candidate['data']={}
            else:obj.clear();obj.update(candidate)
            return candidate
    if mutation is None:
        result=module.execute(args,Client())
        assert result['reason']=='ConfidentialApprovalTransitioned'
        assert len(calls)==2 and '--dry-run=server' in calls[0] and '--dry-run=server' not in calls[1]
        assert obj['data']['boundarySHA256']==a.digest(cfg)
        assert m.verify(cfg,objects.__getitem__)
    else:
        with pytest.raises(ValueError) as error:module.execute(args,Client())
        assert 'PRIVATE_INPUT' not in str(error.value)
        assert len(calls)==(2 if mutation in ('stale-rv','stale-uid') else 1) and '--dry-run=server' in calls[0]
        assert obj['data']['boundarySHA256']==before['data']['boundarySHA256']
    for key in ('trustee','resourcePolicy','referenceValues'):
        assert cfg['attestation']['references'][key]['path'] in read_paths or mutation in ('reviewer','authority','namespace','entry','write')


def test_second_refresh_keeps_the_original_initialization_provenance(transitioning):
    previous,first,objects,obj,proof=transitioning
    original=m.receipt(obj['data'],previous['authority'],a.digest(previous))
    obj['data']=transition(transitioning)[-1]['value'];obj['metadata']['resourceVersion']='2'
    second=copy.deepcopy(first);platform_snapshot(second,objects,changed='second');install_policies(second,objects)
    current=m.receipt(obj['data'],first['authority'],a.digest(first))
    review={**proof,'previousBoundarySHA256':a.digest(first),'nextBoundarySHA256':a.digest(second),
        'initializationSHA256':a.digest(current)}
    patch=m.transition_patch(obj,first,second,review,a.digest(review),objects.__getitem__,now=NOW)
    obj['data']=patch[-1]['value']
    result=m.receipt(obj['data'],second['authority'],a.digest(second))
    assert result=={**original,'boundarySHA256':a.digest(second)}
    assert result['originBoundarySHA256']==a.digest(previous)
    assert m.verify(second,objects.__getitem__)==a.digest(result)


@pytest.mark.parametrize('qualification',[{}, {'partial':'PRIVATE_INPUT'}, [], None, '', False])
def test_inert_transition_accepts_only_an_exact_empty_or_valid_publication(transitioning,qualification):
    previous,next_config,objects,authority,proof=transitioning
    reference=next_config['attestation']['references']['qualification']
    objects[reference['path']]['data']=copy.deepcopy(qualification)
    reference['sha256']=a.digest(qualification)
    proof['nextBoundarySHA256']=a.digest(next_config)
    install_policies(next_config,objects)
    before=copy.deepcopy(transitioning)
    if type(qualification) is dict and not qualification:
        result=transition(transitioning)
        candidate={**authority,'data':result[-1]['value']}
        assert not launch_authority._entries(candidate,next_config['authority'],a.digest(next_config))
        assert a.verify_inert_platform({'attestation':next_config['attestation']},objects.__getitem__)=={
            'platformSHA256':a.digest(next_config['attestation']),'qualified':False,'launchApprovalGranted':False}
        with pytest.raises(a.AttestationError,match='^AttestationQualificationMissing$'):
            a.verify_platform({'attestation':next_config['attestation']},objects.__getitem__)
    else:
        with pytest.raises(m.LifecycleError,match='^ConfidentialApprovalTransitionRejected$') as error:
            transition(transitioning)
        assert 'PRIVATE_INPUT' not in str(error.value)
    assert transitioning==before


def test_inert_helper_still_checks_a_published_qualification(transitioning):
    _,cfg,objects,_,_=transitioning
    ref=cfg['attestation']['references']['qualification']
    if not objects[ref['path']].get('data',{}):
        platform_snapshot(cfg,objects)
    result=a.verify_inert_platform({'attestation':cfg['attestation']},objects.__getitem__)
    assert result['qualified'] is True and result['launchApprovalGranted'] is False
    objects[ref['path']]['data']['negativeTests']='pending'
    ref['sha256']=a.digest(objects[ref['path']]['data'])
    with pytest.raises(a.AttestationError,match='^AttestationQualificationMissing$'):
        a.verify_inert_platform({'attestation':cfg['attestation']},objects.__getitem__)


def test_inert_helper_rejects_an_unconfigured_platform():
    with pytest.raises(a.AttestationError,match='^AttestationQualificationMissing$'):
        a.verify_inert_platform({},lambda path:pytest.fail('unexpected API read'))


@pytest.mark.parametrize('binary_data',[{'unsupported':'PRIVATE_INPUT'},None,[]])
def test_inert_transition_rejects_unapproved_binary_qualification(transitioning,binary_data):
    _,config,objects,_,_=transitioning
    reference=config['attestation']['references']['qualification']
    objects[reference['path']]['binaryData']=binary_data
    before=copy.deepcopy(transitioning)
    with pytest.raises(m.LifecycleError,match='^ConfidentialApprovalTransitionRejected$') as error:
        transition(transitioning)
    assert 'PRIVATE_INPUT' not in str(error.value)
    assert transitioning==before


def test_inert_platform_requires_an_attestation_configuration():
    with pytest.raises(a.AttestationError,match='^AttestationQualificationMissing$'):
        a.verify_inert_platform({},lambda path:pytest.fail('unconfigured platform reached API'))


@pytest.mark.parametrize('binary',[{'public':'PRIVATE_INPUT'},None,[]])
def test_inert_transition_rejects_binary_qualification_payload(transitioning,binary):
    _,next_config,objects,_,_=transitioning
    reference=next_config['attestation']['references']['qualification']
    objects[reference['path']]['binaryData']=binary
    with pytest.raises(m.LifecycleError,match='^ConfidentialApprovalTransitionRejected$'):
        transition(transitioning)


def test_inert_platform_requires_confidential_settings():
    with pytest.raises(a.AttestationError,match='^AttestationQualificationMissing$'):
        a.verify_inert_platform({},lambda path:pytest.fail('disabled settings reached API'))
