"""Offline real CEL decisions for bootstrap references; not live admission."""
import copy
import json
import shutil
import subprocess

import pytest

from saw_kubernetes import attestation as a, bootstrap_binding as m, storage_admission
from .test_bootstrap_binding import bound, enrolled, setup, bound_setup, uid
from .test_storage_admission_decisions import decisions

BINARY=shutil.which('saw-admission-eval')
pytestmark=[pytest.mark.ci_external,pytest.mark.skipif(not BINARY,reason='Build the pinned CEL evaluator')]


def evaluate(tmp_path,policy,cases):
    path=tmp_path/'policy.json';values=tmp_path/'cases.json'
    path.write_text(json.dumps(policy));values.write_text(json.dumps(cases))
    result=subprocess.run([BINARY,'--policy',str(path),'--cases',str(values)],capture_output=True,text=True,timeout=120)
    assert result.returncode==0,result.stderr
    assert str(len(cases))+' native CEL decisions passed' in result.stdout


def test_exact_pod_reference_controls_stage_and_release(bound,tmp_path):
    pod,config,objects,secret,parent=bound
    policy,cases=decisions(config,(config,objects))
    for case in cases:
        data=case['input']['params']['data']
        key='pod.'+pod['metadata']['uid']+'.'
        if data.get(key+'role')=='workload':
            data.update({key+'bootstrapSecretName':m.secret_name(pod),key+'bootstrapSecretUID':secret['metadata']['uid'],key+'bootstrapSHA256':'a'*64})
    def variant(source,name,change,allowed=False):
        case=copy.deepcopy(next(c for c in cases if c['name']==source));case['name']=name;case['allowed']=allowed
        change(case['input']);cases.append(case)
    key='pod.'+pod['metadata']['uid']+'.'
    def change_name(value):
        volume=next(v for v in value['object']['spec']['volumes'] if v['name']==m.VOLUME)
        volume['secret']['secretName']='os-sandbox-01234567-89ab-4cde-8fab-0123456789ab-999999999999'
    variant('workload-create-reserved','fresh-generation-reserves-with-gate',change_name,True)
    variant('workload-admin-stages-approved-policy','foreign-secret-name',change_name)
    def change_both(value):
        change_name(value)
        value['params']['data'][key+'bootstrapSecretName']='os-sandbox-01234567-89ab-4cde-8fab-0123456789ab-999999999999'
    variant('workload-admin-stages-approved-policy','immutable-reference-cannot-switch',change_both)
    variant('workload-admin-stages-approved-policy','missing-secret-uid',lambda v:v['params']['data'].pop(key+'bootstrapSecretUID'))
    variant('workload-admin-stages-approved-policy','missing-secret-hash',lambda v:v['params']['data'].pop(key+'bootstrapSHA256'))
    evaluate(tmp_path,policy,cases)


def test_active_approval_prevents_secret_mutation_deletion_and_recreation(bound,tmp_path):
    pod,config,objects,secret,parent=bound
    policy,_=m.guard_resources(config)
    value=copy.deepcopy(secret);value['kind']='Secret'
    value['data']={key:'eA==' for key in ('boundary.json','tls.crt','tls.key')}
    header={'metadata':{'uid':config['authority']['configMap']['uid']},'data':{
        'schemaVersion':'1','registration':config['identity']['registration'],'slot':config['authority']['slot'],
        'namespaceUID':config['namespace']['uid'],'boundarySHA256':a.digest(config)}}
    claimed=copy.deepcopy(header)
    claimed['data']['pod.'+pod['metadata']['uid']+'.bootstrapSecretName']=secret['metadata']['name']
    gateway='system:serviceaccount:saw-alice:alice-gateway'
    cases=[]
    def add(name,operation,obj,old,user,params,allowed):
        cases.append({'name':name,'allowed':allowed,'input':copy.deepcopy({'object':obj,'oldObject':old,'params':params,
            'request':{'operation':operation,'userInfo':{'username':user}}})})
    add('unclaimed-create','CREATE',value,None,gateway,header,True)
    add('foreign-creator','CREATE',value,None,'foreign@example.test',header,False)
    add('claimed-delete-by-driver','DELETE',None,value,gateway,claimed,False)
    add('claimed-delete-by-gc','DELETE',None,value,'system:serviceaccount:kube-system:generic-garbage-collector',claimed,False)
    add('claimed-update','UPDATE',value,value,gateway,claimed,False)
    add('claimed-recreate','CREATE',value,None,gateway,claimed,False)
    renamed=copy.deepcopy(value);renamed['metadata']['name']=renamed['metadata']['name'][:-12]+'999999999999'
    add('claimed-old-name-cannot-escape','UPDATE',renamed,value,gateway,claimed,False)
    replacement=copy.deepcopy(value);replacement['metadata']['uid']=uid(999)
    add('claimed-name-with-new-uid','CREATE',replacement,None,gateway,claimed,False)
    add('missing-authority','CREATE',value,None,gateway,None,False)
    add('revoked-allows-normal-delete','DELETE',None,value,gateway,header,True)
    for change in ('mutable','foreign-owner','extra-key','wrong-component'):
        bad=copy.deepcopy(value)
        if change=='mutable':bad['immutable']=False
        elif change=='foreign-owner':bad['metadata']['ownerReferences'][0]['kind']='Sandbox'
        elif change=='extra-key':bad['data']['private-input']='never-display'
        else:bad['metadata']['labels']['openshell.ai/component']='supervisor-bootstrap'
        add(change,'CREATE',bad,None,gateway,header,False)
    unrelated=copy.deepcopy(value);unrelated['metadata']['name']='unrelated-config'
    add('unrelated-secret-stays-outside-scope','CREATE',unrelated,None,'other-controller',None,True)
    evaluate(tmp_path,policy,cases)


def test_only_named_reviewers_can_change_the_public_authority(bound,tmp_path):
    _,config,_,_,_=bound
    policy,_=m.writer_resources(config)
    old={'metadata':{'name':config['authority']['configMap']['name'],'uid':config['authority']['configMap']['uid']},'data':{}}
    current=copy.deepcopy(old);current['data']['public']='new-reference'
    cases=[]
    for user,allowed in [('admin@example.test',True),('system:serviceaccount:saw-alice:alice-gateway',False),('foreign@example.test',False)]:
        cases.append({'name':'writer-'+str(len(cases)),'allowed':allowed,'input':{'object':current,'oldObject':old,'params':None,
            'request':{'operation':'UPDATE','userInfo':{'username':user}}}})
    evaluate(tmp_path,policy,cases)
