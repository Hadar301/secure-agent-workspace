"""Sequential initialization uses public synthetic identities, not a cluster."""
import copy
from datetime import datetime,timedelta,timezone
import json

import pytest

from saw_kubernetes import attestation as a,storage_contract,storage_admission,launch_approval,launch_authority
from saw_kubernetes import storage_lifecycle as m
from .test_storage_contract import enrolled,setup,bound_setup,observed,ready_policy,uid
from .test_bootstrap_binding import bound

NOW=datetime(2030,1,1,tzinfo=timezone.utc)


@pytest.fixture
def initialized(bound):
    _,config,objects,_,_=bound
    config['lifecycle']={'mode':'administrator-sequential'}
    for resource in storage_admission.all_resources(config):
        name=resource['metadata']['name'];is_policy=resource['kind']=='ValidatingAdmissionPolicy'
        kind='validatingadmissionpolicies' if is_policy else 'validatingadmissionpolicybindings'
        identity=(801 if is_policy else 802) if name.endswith('-bootstrap-v3') else (700 if is_policy else 701)
        resource['metadata']['uid']=uid(identity);ready_policy(resource)
        objects['/apis/admissionregistration.k8s.io/v1/'+kind+'/'+name]=resource
    cfg=config['authority'];boundary=a.digest(config)
    obj={'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':cfg['configMap']['name'],'namespace':cfg['namespace']['name'],
        'uid':cfg['configMap']['uid'],'resourceVersion':'1'},'data':{}}
    obj['data']=launch_authority.initialize_patch(obj,cfg,boundary)[-1]['value']
    path='/api/v1/namespaces/saw-alice/configmaps/'+cfg['configMap']['name'];objects[path]=obj
    pod=observed((config,objects),'initializer')
    request=launch_approval.capture(pod,objects['/api/v1/namespaces/saw-alice'],
        objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'],boundary,storage=config,read=objects.__getitem__,authority=cfg)
    obj['data']=launch_authority.publish_patch(obj,cfg,boundary,request,pod['metadata']['annotations'][a.ANNOTATION],'initializer','a'*64)[-1]['value']
    pod['spec']['schedulingGates']=[];pod['spec']['nodeName']=config['transportNode']['name']
    pod['status']={'phase':'Succeeded','containerStatuses':[{'name':'initializer','state':{'terminated':{'exitCode':0,'finishedAt':'2029-12-31T23:59:00Z'}}}]}
    owner=pod['metadata']['ownerReferences'][0]
    job={'metadata':{'uid':owner['uid']},'status':{'conditions':[{'type':'Complete','status':'True'}]}}
    objects['/apis/batch/v1/namespaces/saw-alice/jobs/'+owner['name']]=job
    completion=m.capture(pod,config,objects.__getitem__)
    obj['data']=launch_authority.revoke_patch(obj,cfg,boundary,pod['metadata']['uid'],
        a.digest(launch_authority._entries(obj,cfg,boundary)[pod['metadata']['uid']]))[-1]['value']
    objects['/api/v1/namespaces/saw-alice/pods']={'items':[]}
    objects['/apis/batch/v1/namespaces/saw-alice/jobs']={'items':[]}
    group=config['storage']['volumes'][0]['volumeID'].rsplit('/providers/',1)[0]
    evidence={'schemaVersion':1,'completion':completion,'checkedAt':'2030-01-01T00:00:00Z','expiresAt':'2030-01-01T00:05:00Z',
        'checks':{k:True for k in ('attestedInitializer','successfulCompletion','cloudVMRemoved','cloudDisksDetached','previousInstanceRevoked')},
        'cloud':{'vm':{'id':group+'/providers/Microsoft.Compute/virtualMachines/initializer','vmId':uid(999)},
                 'virtualMachines':{'items':[]},'disks':[{'id':v['volumeID'],'managedBy':None,'managedByExtended':[],'diskState':'Unattached'} for v in config['storage']['volumes']]}}
    return pod,config,objects,obj,evidence


def test_completion_and_cleanup_create_only_a_conflict_protected_public_patch(initialized):
    _,config,objects,obj,evidence=initialized
    before=copy.deepcopy(initialized)
    patch=m.approve_patch(obj,config,evidence,a.digest(evidence),objects.__getitem__,now=NOW)
    assert initialized==before
    assert patch[0]=={'op':'test','path':'/metadata/uid','value':obj['metadata']['uid']}
    assert patch[1]=={'op':'test','path':'/metadata/resourceVersion','value':'1'}
    obj['data']=patch[-1]['value']
    value=m.receipt(obj['data'],config['authority'],a.digest(config))
    assert value['bundleSHA256']==a.digest(config['bundle'])
    assert value['initializerPodUID']==evidence['completion']['initializerPodUID']
    assert m.verify(config,objects.__getitem__)==a.digest(value)
    assert m.approve_patch(obj,config,evidence,a.digest(evidence),objects.__getitem__,now=NOW)==[]


@pytest.mark.parametrize('change',['missing','hash','expired','future','long','check','bundle','boundary','vm','vm-id','disk','foreign-disk','paging','pod','job','record','metadata','extra'])
def test_cleanup_or_authority_gaps_block_publication(initialized,change):
    pod,config,objects,obj,evidence=initialized
    if change=='missing': del evidence['checks']['cloudVMRemoved']
    elif change=='expired': evidence['expiresAt']='2030-01-01T00:00:00Z'
    elif change=='future': evidence['checkedAt']='2030-01-01T00:01:00Z'
    elif change=='long': evidence['expiresAt']='2030-01-01T00:30:00Z'
    elif change=='check': evidence['checks']['attestedInitializer']=False
    elif change=='bundle': evidence['completion']['bundleSHA256']='b'*64
    elif change=='boundary': evidence['completion']['boundarySHA256']='b'*64
    elif change=='vm': evidence['cloud']['virtualMachines']['items']=[evidence['cloud']['vm']]
    elif change=='vm-id': evidence['cloud']['virtualMachines']['items']=[{**evidence['cloud']['vm'],'id':'another-name'}]
    elif change=='disk': evidence['cloud']['disks'][0]['managedBy']='PRIVATE_INPUT'
    elif change=='foreign-disk': evidence['cloud']['disks'][0]['id']='PRIVATE_INPUT'
    elif change=='paging': objects['/api/v1/namespaces/saw-alice/pods']['metadata']={'continue':'page2'}
    elif change=='pod': objects['/api/v1/namespaces/saw-alice/pods']['items']=[pod]
    elif change=='job': objects['/apis/batch/v1/namespaces/saw-alice/jobs']['items']=[{'metadata':{'uid':evidence['completion']['jobUID']}}]
    elif change=='record':
        volume=config['storage']['volumes'][0];control=config['storage']['transport']['namespace']
        objects['/apis/confidentialcontainers.org/v1alpha1/namespaces/'+control+'/peerpodvolumes/'+volume['recordName']]['spec']['vmID']='PRIVATE_INPUT'
    elif change=='metadata': obj['metadata']['uid']=uid(9999)
    elif change=='extra': evidence['unapproved']='PRIVATE_INPUT'
    before=copy.deepcopy(obj)
    with pytest.raises(m.LifecycleError) as error:
        m.approve_patch(obj,config,evidence,'0'*64 if change=='hash' else a.digest(evidence),objects.__getitem__,now=NOW)
    assert obj==before
    assert 'PRIVATE_INPUT' not in str(error.value)


def test_workload_cannot_prepare_without_completed_initialization(initialized):
    _,config,objects,_,_=initialized
    pod=observed((config,objects))
    with pytest.raises(storage_contract.StorageContractError,match='^ConfidentialInitializationRequired$'):
        storage_contract.verify(pod,config,objects.__getitem__)


@pytest.mark.parametrize('change',['exit','running','spec','job','uid'])
def test_capture_rejects_unverified_initializer_result(initialized,change):
    pod,config,objects,obj,evidence=initialized
    # Restore the exact previously reviewed entry before testing capture.
    restored=copy.deepcopy(pod);restored.pop('status');restored['spec'].pop('nodeName');restored['spec']['schedulingGates']=config['pods']['initializer']['spec']['schedulingGates']
    request=launch_approval.capture(restored,objects['/api/v1/namespaces/saw-alice'],objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'],
        a.digest(config),storage=config,read=objects.__getitem__,authority=config['authority'])
    obj['data']=launch_authority.publish_patch(obj,config['authority'],a.digest(config),request,
        restored['metadata']['annotations'][a.ANNOTATION],'initializer','a'*64)[-1]['value']
    if change=='exit': pod['status']['containerStatuses'][0]['state']['terminated']['exitCode']=1
    elif change=='running': pod['status']['phase']='Running'
    elif change=='spec': pod['spec']['containers'][0]['command']=['PRIVATE_INPUT']
    elif change=='job':
        owner=pod['metadata']['ownerReferences'][0];objects['/apis/batch/v1/namespaces/saw-alice/jobs/'+owner['name']]['status']['conditions']=[]
    else: pod['metadata']['uid']=uid(888)
    with pytest.raises(m.LifecycleError,match='^ConfidentialInitializerCompletionRejected$'):m.capture(pod,config,objects.__getitem__)


def test_native_admission_requires_initialization_before_workload_stage(initialized,tmp_path):
    import shutil
    if not shutil.which('saw-admission-eval'):pytest.skip('Build the pinned CEL evaluator')
    from .test_storage_admission_decisions import decisions
    from .test_bootstrap_admission import evaluate
    _,config,objects,_,evidence=initialized
    policy,cases=decisions(config,(config,objects))
    for case in cases:
        data=case['input']['params']['data'];obj=case['input']['object']
        key='pod.'+obj['metadata'].get('uid','')+'.'
        if data.get(key+'role')=='workload':
            data.update({key+'bootstrapSecretName':next(v['secret']['secretName'] for v in obj['spec']['volumes'] if v['name']=='openshell-sandbox-bootstrap'),
                         key+'bootstrapSecretUID':uid(803),key+'bootstrapSHA256':'a'*64})
        if obj['metadata'].get('labels',{}).get('openshell.ai/boundary-role')=='workload' and a.ANNOTATION in obj['metadata'].get('annotations',{}):
            case['allowed']=False
    sample=copy.deepcopy(next(v for v in cases if v['name']=='workload-admin-stages-approved-policy'))
    sample['name']='initialization-unlocks-reviewed-workload';sample['allowed']=True
    values={'version':'2',**evidence['completion'],'evidenceSHA256':a.digest(evidence)}
    sample['input']['params']['data'].update({m.PREFIX+k:v for k,v in values.items()})
    cases.append(sample)
    missing=copy.deepcopy(sample);missing['name']='changed-bundle-remains-blocked';missing['allowed']=False
    missing['input']['params']['data'][m.PREFIX+'bundleSHA256']='c'*64;cases.append(missing)
    carried=copy.deepcopy(sample);carried['name']='carried-origin-is-provenance';carried['input']['params']['data'][m.PREFIX+'originBoundarySHA256']='b'*64;cases.append(carried)
    wrong_inputs=copy.deepcopy(sample);wrong_inputs['name']='changed-initialization-inputs-denied';wrong_inputs['allowed']=False
    wrong_inputs['input']['params']['data'][m.PREFIX+'launchInputsSHA256']='d'*64;cases.append(wrong_inputs)
    bad_origin=copy.deepcopy(sample);bad_origin['name']='malformed-initialization-origin-denied';bad_origin['allowed']=False
    bad_origin['input']['params']['data'][m.PREFIX+'originBoundarySHA256']='not-a-digest';cases.append(bad_origin)
    legacy=copy.deepcopy(sample);legacy['name']='legacy-receipt-pins-exact-current-boundary'
    legacy['input']['params']['data'][m.PREFIX+'version']='1'
    for field in ('launchInputsSHA256','originBoundarySHA256'):legacy['input']['params']['data'].pop(m.PREFIX+field)
    cases.append(legacy)
    evaluate(tmp_path,policy,cases)


def revocable(initialized):
    pod,config,objects,obj,_=initialized
    restored=copy.deepcopy(pod);restored.pop('status');restored['spec'].pop('nodeName');restored['spec']['schedulingGates']=config['pods']['initializer']['spec']['schedulingGates']
    request=launch_approval.capture(restored,objects['/api/v1/namespaces/saw-alice'],objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'],
        a.digest(config),storage=config,read=objects.__getitem__,authority=config['authority'])
    obj['data']=launch_authority.publish_patch(obj,config['authority'],a.digest(config),request,
        restored['metadata']['annotations'][a.ANNOTATION],'initializer','a'*64)[-1]['value']
    entry=launch_authority._entries(obj,config['authority'],a.digest(config))[pod['metadata']['uid']]
    references={}
    for key in ('trustee','resourcePolicy','referenceValues'):
        expected=config['attestation']['references'][key]
        value={'metadata':{'uid':expected['uid'],'generation':1},'spec':{'replicas':1},
            'status':{'observedGeneration':1,'readyReplicas':1,'availableReplicas':1,'updatedReplicas':1}} if key=='trustee' else {
                'metadata':{'uid':expected['uid']},'data':{'revocation':'public-reviewed-snapshot'}}
        objects[expected['path']]=value
        references[key]={'path':expected['path'],'uid':expected['uid'],'sha256':a.digest(value['spec' if key=='trustee' else 'data'])}
    proof={'schemaVersion':1,'boundarySHA256':a.digest(config),'podUID':pod['metadata']['uid'],'entrySHA256':a.digest(entry),
        'checkedAt':'2030-01-01T00:00:00Z','expiresAt':'2030-01-01T00:05:00Z',
        'checks':{'trusteeAccessRevoked':True,'trusteeLoadedHashesMatch':True},'references':references}
    return config,objects,obj,proof


def test_public_removal_requires_a_loaded_revocation_review(initialized):
    config,objects,_,proof=revocable(initialized)
    assert m.verify_revocation(config,proof['podUID'],proof['entrySHA256'],proof,a.digest(proof),objects.__getitem__,now=NOW)==a.digest(proof)
    with pytest.raises(m.LifecycleError,match='^ConfidentialInstanceRevocationRequired$'):m.verify_retirement(config,objects.__getitem__)


@pytest.mark.parametrize('change',['expiry','claim','uid','object','role','rollout','digest'])
def test_revocation_review_rejects_a_changed_or_unverified_snapshot(initialized,change):
    config,objects,_,proof=revocable(initialized)
    if change=='expiry':proof['expiresAt']='2030-01-01T00:00:00Z'
    elif change=='claim':proof['checks']['trusteeAccessRevoked']=False
    elif change=='uid':proof['podUID']=uid(777)
    elif change=='object':objects[proof['references']['resourcePolicy']['path']]['data']['revocation']='PRIVATE_INPUT'
    elif change=='role':proof['references']['resourcePolicy']['path']='/api/v1/namespaces/foreign/configmaps/foreign'
    elif change=='rollout':objects[proof['references']['trustee']['path']]['status']['readyReplicas']=0
    else:proof['entrySHA256']='b'*64
    with pytest.raises(m.LifecycleError,match='^ConfidentialInstanceRevocationReviewRejected$'):
        m.verify_revocation(config,proof['podUID'],proof['entrySHA256'],proof,a.digest(proof),objects.__getitem__,now=NOW)


RUNTIME_NETWORK_STATUS = {
    'k8s.ovn.org/pod-networks':'{"default":{"ips":["192.0.2.5/24"]}}',
    'k8s.v1.cni.cncf.io/network-status':'[{"name":"default","ips":["192.0.2.5"]}]',
}


def _review_completion(initialized, *, foreign_finalizers=(), annotations=None, tracking_index=None):
    """Review before execution, then return the completed controller view."""
    pod,config,objects,authority,_=initialized
    reserved=copy.deepcopy(pod)
    reserved.pop('status')
    reserved['spec'].pop('nodeName')
    reserved['spec']['schedulingGates']=copy.deepcopy(config['pods']['initializer']['spec']['schedulingGates'])
    reserved['metadata']['finalizers']=list(foreign_finalizers)
    reserved['metadata']['finalizers'].insert(len(foreign_finalizers) if tracking_index is None else tracking_index,
        'batch.kubernetes.io/job-tracking')
    reserved['metadata']['annotations'].update(annotations or {})
    request=launch_approval.capture(reserved,objects['/api/v1/namespaces/saw-alice'],
        objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'],a.digest(config),
        storage=config,read=objects.__getitem__,authority=config['authority'])
    authority['data']=launch_authority.publish_patch(authority,config['authority'],a.digest(config),request,
        reserved['metadata']['annotations'][a.ANNOTATION],'initializer','a'*64)[-1]['value']
    pod['metadata']=copy.deepcopy(reserved['metadata'])
    pod['metadata']['finalizers']=list(foreign_finalizers)
    return pod,config,objects,reserved,request


@pytest.mark.parametrize('finalizer_form',['empty','omitted','foreign'])
@pytest.mark.parametrize('network_status',[(),('k8s.ovn.org/pod-networks',),
    ('k8s.v1.cni.cncf.io/network-status',),tuple(RUNTIME_NETWORK_STATUS)])
def test_completion_recovers_exact_review_after_controller_bookkeeping(initialized,finalizer_form,network_status):
    foreign=['example.test/keep-one','example.test/keep-two'] if finalizer_form=='foreign' else []
    pod,config,objects,approved,request=_review_completion(initialized,foreign_finalizers=foreign)
    if finalizer_form=='omitted':pod['metadata'].pop('finalizers')
    pod['metadata']['annotations'].update({key:RUNTIME_NETWORK_STATUS[key] for key in network_status})
    before=copy.deepcopy((pod,config,objects))
    result=m.capture(pod,config,objects.__getitem__)
    assert result['initializerPodUID']==approved['metadata']['uid']
    assert result['jobUID']==approved['metadata']['ownerReferences'][0]['uid']
    assert result['requestSHA256']==a.digest(request)
    assert result['initdataSHA256']==launch_approval.initdata_sha256(approved['metadata']['annotations'][a.ANNOTATION])
    assert (pod,config,objects)==before
    # The same metadata still changes the launch digest. No launch check was relaxed.
    staged=copy.deepcopy(pod);staged['spec']=copy.deepcopy(approved['spec'])
    assert launch_approval.pod_digest(staged)!=launch_approval.pod_digest(approved)


@pytest.mark.parametrize('change',['image','command','environment','initdata','label','annotation',
    'network-selection','owner','namespace','pod-uid','node','missing-node','gate','deleting',
    'foreign-finalizer-added','foreign-finalizer-removed','foreign-finalizer-reordered'])
def test_completion_never_recovers_changed_authority_or_execution_inputs(initialized,change):
    pod,config,objects,_,_=_review_completion(initialized,
        foreign_finalizers=['example.test/keep-one','example.test/keep-two'])
    pod['metadata']['annotations'].update(RUNTIME_NETWORK_STATUS)
    if change=='image':pod['spec']['containers'][0]['image']='registry.example.test/foreign:denied'
    elif change=='command':pod['spec']['containers'][0]['command']=['PRIVATE_INPUT']
    elif change=='environment':pod['spec']['containers'][0]['env']=[{'name':'PRIVATE_INPUT','value':'PRIVATE_INPUT'}]
    elif change=='initdata':pod['metadata']['annotations'][a.ANNOTATION]='PRIVATE_INPUT'
    elif change=='label':pod['metadata']['labels']['example.test/other']='PRIVATE_INPUT'
    elif change=='annotation':pod['metadata']['annotations']['example.test/other']='PRIVATE_INPUT'
    elif change=='network-selection':pod['metadata']['annotations']['k8s.v1.cni.cncf.io/networks']='PRIVATE_INPUT'
    elif change=='owner':pod['metadata']['ownerReferences'][0]['uid']=uid(9991)
    elif change=='namespace':pod['metadata']['namespace']='foreign'
    elif change=='pod-uid':pod['metadata']['uid']=uid(9992)
    elif change=='node':pod['spec']['nodeName']='foreign'
    elif change=='missing-node':pod['spec'].pop('nodeName')
    elif change=='gate':pod['spec']['schedulingGates']=copy.deepcopy(config['pods']['initializer']['spec']['schedulingGates'])
    elif change=='deleting':pod['metadata']['deletionTimestamp']='2030-01-01T00:00:00Z'
    elif change=='foreign-finalizer-added':pod['metadata']['finalizers'].append('example.test/added')
    elif change=='foreign-finalizer-removed':pod['metadata']['finalizers'].pop()
    else:pod['metadata']['finalizers'].reverse()
    before=copy.deepcopy((pod,objects))
    with pytest.raises(m.LifecycleError,match='^ConfidentialInitializerCompletionRejected$') as error:
        m.capture(pod,config,objects.__getitem__)
    assert 'PRIVATE_INPUT' not in str(error.value)
    assert (pod,objects)==before


@pytest.mark.parametrize('key',tuple(RUNTIME_NETWORK_STATUS))
@pytest.mark.parametrize('changed',[False,True])
def test_completion_keeps_a_network_status_value_that_was_already_approved(initialized,key,changed):
    pod,config,objects,_,_=_review_completion(initialized,annotations={key:'approved-original-status'})
    pod['metadata']['annotations'].update({k:v for k,v in RUNTIME_NETWORK_STATUS.items() if k!=key})
    if changed:
        pod['metadata']['annotations'][key]='PRIVATE_INPUT'
        with pytest.raises(m.LifecycleError,match='^ConfidentialInitializerCompletionRejected$'):
            m.capture(pod,config,objects.__getitem__)
    else:
        assert m.capture(pod,config,objects.__getitem__)['initializerPodUID']==pod['metadata']['uid']


def test_completion_search_is_bounded_for_large_metadata(initialized,monkeypatch):
    pod,config,objects,_,_=_review_completion(initialized,
        foreign_finalizers=['example.test/keep-'+str(i) for i in range(64)])
    pod['metadata']['annotations'].update(RUNTIME_NETWORK_STATUS)
    calls=[];original=launch_approval.pod_digest
    def count(value):
        calls.append(1)
        return original(value)
    monkeypatch.setattr(launch_approval,'pod_digest',count)
    with pytest.raises(m.LifecycleError,match='^ConfidentialInitializerCompletionRejected$'):
        m.capture(pod,config,objects.__getitem__)
    assert len(calls)<=m.MAX_COMPLETION_CANDIDATES+1


@pytest.mark.parametrize('index',[0,1,2])
def test_completion_restores_tracking_without_reordering_foreign_finalizers(initialized,index):
    pod,config,objects,_,_=_review_completion(initialized,
        foreign_finalizers=['example.test/keep-one','example.test/keep-two'],tracking_index=index)
    pod['metadata']['annotations'].update(RUNTIME_NETWORK_STATUS)
    assert m.capture(pod,config,objects.__getitem__)['initializerPodUID']==pod['metadata']['uid']
