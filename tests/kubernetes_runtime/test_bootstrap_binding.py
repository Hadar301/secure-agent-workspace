"""Exact bootstrap identity and protection, with public synthetic API objects."""
import base64
import copy
import gzip
import json

import pytest

from saw_kubernetes import attestation as a, bootstrap_binding as m, storage_admission, storage_contract, launch_approval, launch_authority
from .test_storage_contract import enrolled, observed, setup, bound_setup, uid, ready_policy


@pytest.fixture
def bound(enrolled):
    config, objects = enrolled
    config['bootstrapBinding']={'mode':'per-pod','gatewayServiceAccount':'alice-gateway',
        'gatewayServiceAccountUID':uid(800),'policyUID':uid(801),'bindingUID':uid(802),
        'writerPolicyUID':uid(804),'writerBindingUID':uid(805),'sourceSHA256':m.source_digest()}
    objects['/api/v1/namespaces/saw-alice/serviceaccounts/alice-gateway']={'metadata':{'uid':uid(800)}}
    for obj in storage_admission.all_resources(config):
        is_policy=obj['kind']=='ValidatingAdmissionPolicy'
        key='validatingadmissionpolicies' if is_policy else 'validatingadmissionpolicybindings'
        identity=(801 if is_policy else 802) if obj['metadata']['name'].endswith('-bootstrap-v3') else (700 if is_policy else 701)
        obj['metadata']['uid']=uid(identity)
        ready_policy(obj)
        objects['/apis/admissionregistration.k8s.io/v1/'+key+'/'+obj['metadata']['name']]=obj
    for obj, identity in zip(m.writer_resources(config),(804,805)):
        kind='validatingadmissionpolicies' if obj['kind']=='ValidatingAdmissionPolicy' else 'validatingadmissionpolicybindings'
        obj['metadata']['uid']=uid(identity)
        ready_policy(obj)
        objects['/apis/admissionregistration.k8s.io/v1/'+kind+'/'+obj['metadata']['name']]=obj
    pod=observed((config,objects))
    name=m.secret_name(pod); sandbox_id='01234567-89ab-4cde-8fab-0123456789ab'
    parent={'metadata':{'namespace':'saw-alice','name':'default--notebook','uid':uid(600),
        'annotations':{'openshell.ai/sandbox-id':sandbox_id,'openshell.ai/sandbox-runtime-generation':'abcdef012345'+'6'*52,
            'openshell.ai/sandbox-runtime-workload-uid':pod['metadata']['uid']}},
        'spec':{'podTemplate':{'spec':copy.deepcopy(pod['spec'])}}}
    secret={'apiVersion':'v1','kind':'SecretIdentity','type':'Opaque','immutable':True,'metadata':{
        'name':name,'namespace':'saw-alice','uid':uid(803),'resourceVersion':'1',
        'labels':{'openshell.ai/managed-by':'openshell','openshell.ai/sandbox-id':sandbox_id,'openshell.ai/component':'sandbox-bootstrap'},
        'ownerReferences':[{'apiVersion':'v1','kind':'Pod','name':pod['metadata']['name'],'uid':pod['metadata']['uid'],
            'controller':False,'blockOwnerDeletion':False}]}}
    objects['/apis/agents.x-k8s.io/v1beta1/namespaces/saw-alice/sandboxes/default--notebook']=parent
    objects['/api/v1/namespaces/saw-alice/secrets/'+name]=secret
    objects['/api/v1/namespaces/saw-alice']={'kind':'Namespace','metadata':config['namespace']}
    return pod,config,objects,secret,parent


def initdata():
    raw='version = "0.1.0"\nalgorithm = "sha256"\n[data]\n'+''.join(
        json.dumps(k)+' = '+json.dumps(v)+'\n' for k,v in sorted({'aa.toml':'public-aa','cdh.toml':'public-cdh',
            'policy.rego':'package agent_policy\ndefault ExecProcessRequest := false\n'}.items()))
    return base64.b64encode(gzip.compress(raw.encode(),mtime=0)).decode()


def test_reference_uses_exact_owner_and_actual_secret_uid(bound):
    pod,config,objects,secret,parent=bound
    ref=m.capture(pod,config,objects.__getitem__)
    assert ref['podUID']==pod['metadata']['uid'] and ref['secretUID']==secret['metadata']['uid']
    assert ref['sandboxUID']==parent['metadata']['uid'] and ref['generation']=='abcdef012345'+'6'*52
    assert m.verify_guard(config,objects.__getitem__) is None
    assert storage_contract.verify(pod,config,objects.__getitem__)['bootstrapReference']==ref


@pytest.mark.parametrize('change',['foreign-secret-owner','mutable','raw-secret','payload','extra-field','foreign-parent',
    'parent-deleting','foreign-generation','wrong-workload','wrong-template','secret-deleting','wrong-component'])
def test_changed_or_unfiltered_bootstrap_identity_is_rejected(bound,change):
    pod,config,objects,secret,parent=bound
    if change=='foreign-secret-owner':secret['metadata']['ownerReferences'][0]['uid']=uid(999)
    elif change=='mutable':secret['immutable']=False
    elif change=='raw-secret':secret['kind']='Secret'
    elif change=='payload':secret['data']={'private-input':'never-read'}
    elif change=='extra-field':secret['metadata']['annotations']={'private-input':'never-read'}
    elif change=='foreign-parent':parent['metadata']['uid']=uid(999)
    elif change=='parent-deleting':parent['metadata']['deletionTimestamp']='2026-01-01T00:00:00Z'
    elif change=='foreign-generation':parent['metadata']['annotations']['openshell.ai/sandbox-runtime-generation']='999999999999aaaa'
    elif change=='wrong-workload':parent['metadata']['annotations']['openshell.ai/sandbox-runtime-workload-uid']=uid(999)
    elif change=='wrong-template':next(v for v in parent['spec']['podTemplate']['spec']['volumes'] if v['name']==m.VOLUME)['secret']['secretName']='os-sandbox-foreign'
    elif change=='secret-deleting':secret['metadata']['deletionTimestamp']='2026-01-01T00:00:00Z'
    else:secret['metadata']['labels']['openshell.ai/component']='supervisor-bootstrap'
    with pytest.raises(m.BootstrapError) as error:m.capture(pod,config,objects.__getitem__)
    assert 'private-input' not in str(error.value)


def test_generation_race_is_rejected_after_secret_metadata_read(bound):
    pod,config,objects,secret,parent=bound
    def read(path):
        result=copy.deepcopy(objects[path])
        if '/secrets/' in path:parent['metadata']['annotations']['openshell.ai/sandbox-runtime-generation']='999999999999aaaa'
        return result
    with pytest.raises(m.BootstrapError,match='^ConfidentialBootstrapIdentityChanged$'):m.capture(pod,config,read)


def test_measured_reference_changes_initdata_and_has_no_allow_rules(bound):
    pod,config,objects,_,_=bound
    ref=m.capture(pod,config,objects.__getitem__)
    original=initdata(); result=m.bind_initdata(original,ref)
    assert result==m.bind_initdata(original,ref)
    assert result['annotation']!=original and result['bootstrapSHA256']==a.digest(ref)
    assert m.verify_initdata(result['annotation'],ref) is None
    before,after=m._initdata(original)['data'],m._initdata(result['annotation'])['data']
    assert before['aa.toml']==after['aa.toml'] and before['cdh.toml']==after['cdh.toml']
    assert after['policy.rego'].startswith(before['policy.rego'])
    assert after['policy.rego'].count('ExecProcessRequest')==1
    with pytest.raises(m.BootstrapError):m.bind_initdata(result['annotation'],ref)
    ref['secretUID']=uid(999)
    with pytest.raises(m.BootstrapError):m.verify_initdata(result['annotation'],ref)


def test_capture_requires_measured_reference_and_publishes_it(bound):
    pod,config,objects,_,_=bound
    ns=objects['/api/v1/namespaces/saw-alice'];rc=objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    with pytest.raises(launch_approval.LaunchError,match='^ConfidentialBootstrapMeasurementRejected$'):
        launch_approval.capture(pod,ns,rc,a.digest(config),storage=config,read=objects.__getitem__,authority=config['authority'])
    ref=m.capture(pod,config,objects.__getitem__)
    pod['metadata']['annotations'][a.ANNOTATION]=m.bind_initdata(initdata(),ref)['annotation']
    request=launch_approval.capture(pod,ns,rc,a.digest(config),storage=config,read=objects.__getitem__,authority=config['authority'])
    entry=launch_authority.entry_from_request(config['authority'],a.digest(config),request,
        pod['metadata']['annotations'][a.ANNOTATION],'workload','e'*64)
    assert entry['bootstrapSecretUID']==ref['secretUID'] and entry['bootstrapSecretName']==ref['secretName']
    assert entry['bootstrapSHA256']==a.digest(ref)


def test_secret_reader_uses_only_the_identity_template(monkeypatch):
    import importlib.util
    from pathlib import Path
    root=Path(__file__).resolve().parents[2]
    spec=importlib.util.spec_from_file_location('bootstrap_cli',root/'scripts/saw-confidential-launch.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    client=module.OcClient('test-context');calls=[]
    monkeypatch.setattr(client,'command',lambda args: calls.append(args) or {'kind':'SecretIdentity'})
    name='os-sandbox-01234567-89ab-4cde-8fab-0123456789ab-abcdef012345'
    assert client.read('/api/v1/namespaces/saw-alice/secrets/'+name)=={'kind':'SecretIdentity'}
    assert calls[0][:7]==['get','secret',name,'-n','saw-alice','-o','go-template']
    assert '--raw' not in calls[0] and calls[0][-1]=='--template='+m.SECRET_IDENTITY_TEMPLATE
    assert '.data' not in m.SECRET_IDENTITY_TEMPLATE and '.stringData' not in m.SECRET_IDENTITY_TEMPLATE
    assert '.annotations' not in m.SECRET_IDENTITY_TEMPLATE
    with pytest.raises(module.launch.LaunchError):client.read('/api/v1/namespaces/saw-alice/secrets/inference')
    assert len(calls)==1


def test_cli_binds_public_policy_without_writes_to_cluster(bound,tmp_path):
    import importlib.util
    from pathlib import Path
    pod,config,objects,_,_=bound
    del pod['metadata']['annotations'][a.ANNOTATION]
    root=Path(__file__).resolve().parents[2]
    spec=importlib.util.spec_from_file_location('binding_cli',root/'scripts/saw-confidential-launch.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    objects['/api/v1/namespaces/saw-alice/pods/notebook']=pod
    source,policy,output=tmp_path/'storage.json',tmp_path/'policy.txt',tmp_path/'bound.txt'
    source.write_text(json.dumps(config));policy.write_text(initdata())
    args=module.parser().parse_args(['bind-bootstrap-policy','--context','test-context','--namespace','saw-alice',
        '--pod','notebook','--boundary-sha256',a.digest(config),'--storage-approval',str(source),
        '--pod-uid',pod['metadata']['uid'],'--pod-sha256',launch_approval.pod_digest(pod),
        '--initdata-annotation',str(policy),'--output',str(output)])
    class Client:
        def read(self,path):return copy.deepcopy(objects[path])
        def command(self,*args):pytest.fail('read-only binding must not write to the cluster')
    result=module.execute(args,Client())
    assert result['reason']=='ConfidentialBootstrapPolicyBound'
    assert result['request']['initdataPending'] is True
    assert m.verify_initdata(output.read_text().strip(),result['request']['bootstrapReference']) is None
    assert output.stat().st_mode&0o777==0o600
    assert a.ANNOTATION not in pod['metadata']['annotations']
    with pytest.raises(FileExistsError):module.execute(args,Client())


@pytest.mark.parametrize('change',['none','secret-uid','parent-generation','missing-secret-guard','weak-writer-guard'])
def test_full_bootstrap_review_release_and_revocation(bound,change):
    from datetime import datetime,timezone
    pod,config,objects,secret,parent=bound
    refs={}
    for key in ('trustee','resourcePolicy','referenceValues'):
        ref=config['attestation']['references'][key]
        field='spec' if key=='trustee' else 'data'
        obj={'metadata':{'uid':ref['uid'],'generation':1},field:{'replicas':1} if key=='trustee' else {'public':key}}
        if key=='trustee':obj['status']={'observedGeneration':1,'readyReplicas':1,'updatedReplicas':1,'availableReplicas':1}
        ref['sha256']=a.trustee_deployment_digest(obj[field]) if key=='trustee' else a.digest(obj[field])
        refs[key]={'path':ref['path'],'uid':ref['uid'],'sha256':a.digest(obj[field])};objects[ref['path']]=obj
    for obj in storage_admission.all_resources(config):
        kind='validatingadmissionpolicies' if obj['kind']=='ValidatingAdmissionPolicy' else 'validatingadmissionpolicybindings'
        path='/apis/admissionregistration.k8s.io/v1/'+kind+'/'+obj['metadata']['name']
        obj['metadata']['uid']=objects[path]['metadata']['uid'];objects[path]=ready_policy(obj)
    ns=objects['/api/v1/namespaces/saw-alice'];rc=objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    identity=m.capture(pod,config,objects.__getitem__)
    encoded=m.bind_initdata(initdata(),identity)['annotation']
    pod['metadata']['annotations'].pop(a.ANNOTATION)
    before=copy.deepcopy(pod)
    patch,request=launch_approval.stage_patch(pod,ns,rc,a.digest(config),encoded,pod['metadata']['uid'],
        launch_approval.pod_digest(pod),storage=config,read=objects.__getitem__,authority=config['authority'])
    assert pod==before and all(op['op']!='remove' for op in patch)
    staged=copy.deepcopy(pod);staged['metadata']['annotations']=patch[-1]['value']
    now=datetime(2026,1,1,tzinfo=timezone.utc)
    receipt={'schemaVersion':1,'request':request,'checkedAt':'2026-01-01T00:00:00Z','expiresAt':'2026-01-01T00:05:00Z',
        'checks':{key:True for key in launch_approval.CHECKS},'references':refs,
        'azureUserDataBudget':launch_approval.azure_userdata_budget(staged['metadata']['annotations'][a.ANNOTATION])}
    review=a.digest(receipt)
    assert launch_approval.verify_review(staged,ns,rc,a.digest(config),receipt,review,objects.__getitem__,
        now=now,storage=config,authority=config['authority'],measurement_only=True)==request
    cm={'apiVersion':'v1','kind':'ConfigMap','metadata':{'namespace':'saw-alice','name':config['authority']['configMap']['name'],
        'uid':config['authority']['configMap']['uid'],'resourceVersion':'1'},'data':{}}
    cm['data']=launch_authority.publish_patch(cm,config['authority'],a.digest(config),request,encoded,'workload',review)[-1]['value']
    path='/api/v1/namespaces/saw-alice/configmaps/'+cm['metadata']['name'];objects[path]=cm
    final=copy.deepcopy(receipt)
    final['references']['instanceApproval']={'path':path,'uid':cm['metadata']['uid'],'sha256':a.digest(cm['data']),'reviewSHA256':review}
    if change=='secret-uid':secret['metadata']['uid']=uid(999)
    elif change=='parent-generation':parent['metadata']['annotations']['openshell.ai/sandbox-runtime-generation']='999999999999aaaa'
    elif change=='missing-secret-guard':del objects['/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/saw-saw-alice-bootstrap-v3']
    elif change=='weak-writer-guard':objects['/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/saw-saw-alice-runtime-launch-writer']['spec']['validations'][0]['expression']='true'
    if change!='none':
        with pytest.raises(launch_approval.LaunchError):
            launch_approval.release_patch(staged,ns,rc,a.digest(config),final,a.digest(final),objects.__getitem__,now=now,
                storage=config,authority=config['authority'])
        assert staged['spec']['schedulingGates']==[{'name':a.MANUAL_LAUNCH_GATE}]
        return
    release=launch_approval.release_patch(staged,ns,rc,a.digest(config),final,a.digest(final),objects.__getitem__,now=now,
        storage=config,authority=config['authority'])
    assert release[-1]=={'op':'remove','path':'/spec/schedulingGates/0'}
    entry=launch_authority.entry_from_request(config['authority'],a.digest(config),request,encoded,'workload',review)
    revoke=launch_authority.revoke_patch(cm,config['authority'],a.digest(config),pod['metadata']['uid'],a.digest(entry))
    assert not any(k.startswith('pod.') for k in revoke[-1]['value'])


@pytest.mark.ci_external
def test_canonical_identity_template_runs_with_native_go(tmp_path):
    import os
    from pathlib import Path
    import shutil
    import subprocess
    if shutil.which('go') is None:pytest.skip('Go is required for the native template test')
    path=tmp_path/'identity.template';path.write_text(m.SECRET_IDENTITY_TEMPLATE)
    env=dict(os.environ,SAW_SECRET_IDENTITY_TEMPLATE=str(path))
    root=Path(__file__).resolve().parents[2]
    result=subprocess.run(['go','test','-mod=readonly','-run','^TestSecretIdentityProjection$','-count=1','.'],
        cwd=root/'deploy/confidential/admission-test',env=env,capture_output=True,text=True,timeout=120)
    assert result.returncode==0,result.stderr+result.stdout


def test_measurement_binds_the_full_generation_not_only_the_name_suffix(bound):
    pod,config,objects,_,parent=bound
    first=m.capture(pod,config,objects.__getitem__)
    encoded=m.bind_initdata(initdata(),first)['annotation']
    parent['metadata']['annotations']['openshell.ai/sandbox-runtime-generation']='abcdef012345'+'9'*52
    second=m.capture(pod,config,objects.__getitem__)
    assert first['secretName']==second['secretName'] and first['secretUID']==second['secretUID']
    assert first['generation']!=second['generation'] and a.digest(first)!=a.digest(second)
    with pytest.raises(m.BootstrapError):m.verify_initdata(encoded,second)


@pytest.mark.ci_external
def test_binding_adds_only_a_rego_constant(bound,tmp_path):
    import shutil
    import subprocess
    opa=shutil.which('opa')
    if opa is None:pytest.skip('The pinned OPA binary is required')
    pod,config,objects,_,_=bound
    identity=m.capture(pod,config,objects.__getitem__)
    original=initdata();updated=m.bind_initdata(original,identity)['annotation']
    ast=[]
    for index,value in enumerate((original,updated)):
        path=tmp_path/('policy-'+str(index)+'.rego');path.write_text(m._initdata(value)['data']['policy.rego'])
        result=subprocess.run([opa,'parse','--format=json',str(path)],capture_output=True,text=True,timeout=30)
        assert result.returncode==0,result.stderr
        ast.append(json.loads(result.stdout))
    def stable(value):
        if isinstance(value,dict):return {k:stable(v) for k,v in value.items() if k!='location'}
        if isinstance(value,list):return [stable(v) for v in value]
        return value
    before,after=map(stable,ast)
    assert after['rules'][:-1]==before['rules']
    assert len(after['rules'])==len(before['rules'])+1
    assert after['rules'][-1]['head']['name']==m.CONSTANT


@pytest.mark.parametrize('change',['guard-missing','guard-uid','guard-warnings','writer-missing','writer-weakened','writer-users','gateway-uid','unchecked','stale-generation','writer-unchecked'])
def test_current_native_guards_and_gateway_identity_are_required(bound,change):
    _,config,objects,_,_=bound
    base='/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/'
    guard=base+'saw-saw-alice-bootstrap-v3';writer=base+'saw-saw-alice-runtime-launch-writer'
    if change=='guard-missing':del objects[guard]
    elif change=='guard-uid':objects[guard]['metadata']['uid']=uid(999)
    elif change=='guard-warnings':objects[guard]['status']={'typeChecking':{'expressionWarnings':[{'warning':'private-input'}]}}
    elif change=='writer-missing':del objects[writer]
    elif change=='writer-weakened':objects[writer]['spec']['failurePolicy']='Ignore'
    elif change=='writer-users':objects[writer]['spec']['validations'][0]['expression']+=' || true'
    elif change=='unchecked':objects[guard].pop('status')
    elif change=='stale-generation':objects[guard]['status']['observedGeneration']=0
    elif change=='writer-unchecked':objects[writer].pop('status')
    else:objects['/api/v1/namespaces/saw-alice/serviceaccounts/alice-gateway']['metadata']['uid']=uid(999)
    with pytest.raises(m.BootstrapError,match='^ConfidentialBootstrapGuardUnavailable$'):
        m.verify_guard(config,objects.__getitem__)


def test_pending_reservation_cannot_be_published_as_a_review(bound):
    pod,config,objects,_,_=bound
    del pod['metadata']['annotations'][a.ANNOTATION]
    request=launch_approval.reservation_request(pod,objects['/api/v1/namespaces/saw-alice'],
        objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote'],a.digest(config),
        storage=config,read=objects.__getitem__,authority=config['authority'])
    assert request['initdataPending'] is True and 'bootstrapReference' in request
    assert 'initdataSHA256' not in request
    with pytest.raises(launch_authority.AuthorityError):
        launch_authority.entry_from_request(config['authority'],a.digest(config),request,initdata(),'workload','f'*64)


def test_storage_account_cannot_become_the_bootstrap_creator(bound):
    _,config,_,_,_=bound
    config['bootstrapBinding']['gatewayServiceAccount']=config['storage']['workspaceBinding']['serviceAccount']
    with pytest.raises(storage_contract.StorageContractError):storage_contract.validate(config)


def test_checker_changes_require_a_new_enrolled_source_digest(bound):
    pod,config,_,_,_=bound
    config['bootstrapBinding']['sourceSHA256']='f'*64
    def no_reads(path):pytest.fail('stale enrolled source must fail before API reads')
    with pytest.raises(storage_contract.StorageContractError,match='^ConfidentialBootstrapSourceChanged$'):
        storage_contract.verify(pod,config,no_reads)


def test_new_generation_needs_revocation_and_its_own_exact_review(bound):
    pod,config,objects,secret,parent=bound
    namespace=objects['/api/v1/namespaces/saw-alice'];runtime=objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']
    boundary=a.digest(config)
    first=m.capture(pod,config,objects.__getitem__)
    old_encoded=m.bind_initdata(initdata(),first)['annotation'];pod['metadata']['annotations'][a.ANNOTATION]=old_encoded
    old_request=launch_approval.capture(pod,namespace,runtime,boundary,storage=config,read=objects.__getitem__,authority=config['authority'])
    cm={'apiVersion':'v1','kind':'ConfigMap','metadata':{'namespace':'saw-alice','name':config['authority']['configMap']['name'],
        'uid':config['authority']['configMap']['uid'],'resourceVersion':'1'},'data':{}}
    review='a'*64
    cm['data']=launch_authority.publish_patch(cm,config['authority'],boundary,old_request,old_encoded,'workload',review)[-1]['value']
    new_pod=copy.deepcopy(pod);new_pod['metadata']['uid']=uid(900)
    name='os-sandbox-'+first['sandboxID']+'-'+'9'*12
    next(v for v in new_pod['spec']['volumes'] if v['name']==m.VOLUME)['secret']['secretName']=name
    from saw_kubernetes import storage_approval
    new_pod['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]=storage_approval.target_paths(new_pod,config['storage'])
    parent['metadata']['annotations'].update({'openshell.ai/sandbox-runtime-workload-uid':uid(900),
        'openshell.ai/sandbox-runtime-generation':'9'*64})
    parent['spec']['podTemplate']['spec']=copy.deepcopy(new_pod['spec'])
    new_secret=copy.deepcopy(secret);new_secret['metadata'].update(name=name,uid=uid(901))
    new_secret['metadata']['ownerReferences'][0]['uid']=uid(900)
    objects['/api/v1/namespaces/saw-alice/secrets/'+name]=new_secret
    second=m.capture(new_pod,config,objects.__getitem__)
    new_encoded=m.bind_initdata(initdata(),second)['annotation'];new_pod['metadata']['annotations'][a.ANNOTATION]=new_encoded
    new_request=launch_approval.capture(new_pod,namespace,runtime,boundary,storage=config,read=objects.__getitem__,authority=config['authority'])
    assert a.digest(config)==boundary and new_request['boundarySHA256']==old_request['boundarySHA256']
    assert first['secretUID']!=second['secretUID'] and old_request['initdataSHA256']!=new_request['initdataSHA256']
    with pytest.raises(launch_authority.AuthorityError,match='^ConfidentialPreviousInstanceApprovalPresent$'):
        launch_authority.publish_patch(cm,config['authority'],boundary,new_request,new_encoded,'workload','b'*64)
    old_entry=launch_authority.entry_from_request(config['authority'],boundary,old_request,old_encoded,'workload',review)
    cm['data']=launch_authority.revoke_patch(cm,config['authority'],boundary,pod['metadata']['uid'],a.digest(old_entry))[-1]['value']
    cm['data']=launch_authority.publish_patch(cm,config['authority'],boundary,new_request,new_encoded,'workload','b'*64)[-1]['value']
    assert launch_authority.verify_entry(cm,config['authority'],boundary,new_request,new_encoded,'workload','b'*64)==a.digest(cm['data'])
    with pytest.raises(launch_authority.AuthorityError):
        launch_authority.verify_entry(cm,config['authority'],boundary,old_request,old_encoded,'workload',review)
