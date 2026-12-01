"""Real CEL decisions offline. This engine is not an API admission server."""
import copy
import json
import shutil
import subprocess

import pytest

from saw_kubernetes import attestation as a, storage_admission as m, storage_approval
from .test_storage_contract import enrolled, observed, bound_setup, setup

BINARY = shutil.which('saw-admission-eval')
pytestmark = [pytest.mark.ci_external, pytest.mark.skipif(not BINARY, reason='Build deploy/confidential/admission-test for native CEL decisions')]


def decisions(config, enrolled):
    cases = []
    policy, _ = m.resources(config)
    header = {'metadata':{'uid':config['authority']['configMap']['uid']},'data':{
        'schemaVersion':'1','registration':config['identity']['registration'],'slot':config['authority']['slot'],
        'namespaceUID':config['namespace']['uid'],'boundarySHA256':a.digest(config)}}
    def append(name, obj, old, user, allowed, params=None):
        cases.append({'name':name,'allowed':allowed,'input':copy.deepcopy({'object':obj,'oldObject':old,
            'request':{'operation':'CREATE' if old is None else 'UPDATE','userInfo':{'username':user}},
            'params':header if params is None else params})})
    for role in ('initializer','workload'):
        staged = observed(enrolled, role)
        reserved = copy.deepcopy(staged)
        del reserved['metadata']['annotations'][a.ANNOTATION]
        del reserved['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]
        creator = ('system:serviceaccount:kube-system:job-controller' if role=='initializer'
            else 'system:serviceaccount:agent-sandbox-system:agent-sandbox-controller')
        append(role+'-create-reserved', reserved, None, creator, True)
        append(role+'-foreign-creator', reserved, None, 'foreign@example.test', False)
        bad = copy.deepcopy(reserved); bad['spec']['schedulingGates'] = []
        append(role+'-create-without-gate', bad, None, creator, False)
        append(role+'-create-with-initdata', staged, None, creator, False)
        bad = copy.deepcopy(reserved); bad['spec']['nodeName'] = config['transportNode']['name']
        append(role+'-direct-node-create', bad, None, creator, False)
        bound = copy.deepcopy(reserved)
        bound['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION] = staged['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]
        append(role+'-admin-binds-targets', bound, reserved, 'admin@example.test', True)
        append(role+'-controller-cannot-bind', bound, reserved, creator, False)
        approved = copy.deepcopy(header)
        entry = {'role':role,'podName':staged['metadata']['name'],'slot':config['authority']['slot'],
            'registration':config['identity']['registration'],'boundarySHA256':a.digest(config),
            'podSHA256':'a'*64,'initdata':staged['metadata']['annotations'][a.ANNOTATION],
            'initdataSHA256':'b'*64,'requestSHA256':'c'*64,'reviewSHA256':'d'*64}
        approved['data'].update({'pod.'+staged['metadata']['uid']+'.'+key:value for key,value in entry.items()})
        append(role+'-admin-stages-approved-policy', staged, bound, 'admin@example.test', True, approved)
        append(role+'-no-record-staging', staged, bound, 'admin@example.test', False)
        append(role+'-controller-cannot-stage', staged, bound, creator, False, approved)
        running = copy.deepcopy(staged); del running['spec']['schedulingGates']
        append(role+'-admin-releases-approved-pod', running, staged, 'admin@example.test', True, approved)
        append(role+'-controller-cannot-release', running, staged, creator, False, approved)
        append(role+'-no-record-release', running, staged, 'admin@example.test', False)
        for change in ('foreign-pod','changed-policy','foreign-target','extra-host-volume','extra-sidecar','app-root',
                       'wrapper-privilege','helper-command','secret-env','unknown-gate','role-escape','owner-change','service-account','role-account-escape','host-pid','host-network','kernel-params','token-mode','foreign-image','added-overhead','added-size-limit','numeric-size-limit'):
            bad = copy.deepcopy(staged)
            if change=='foreign-pod': bad['metadata']['uid']='99999999-9999-4999-8999-999999999999'
            elif change=='changed-policy': bad['metadata']['annotations'][a.ANNOTATION]='changed-public-policy'
            elif change=='foreign-target': bad['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]+='-foreign'
            elif change=='extra-host-volume': bad['spec']['volumes'].append({'name':'foreign','hostPath':{'path':'/'}})
            elif change=='extra-sidecar': bad['spec']['containers'].append(copy.deepcopy(bad['spec']['containers'][-1]))
            elif change=='app-root': bad['spec']['containers'][-1]['securityContext']['runAsUser']=0
            elif change=='wrapper-privilege': bad['spec']['initContainers'][1]['securityContext']['privileged']=True
            elif change=='helper-command': bad['spec']['initContainers'][0]['args']=['foreign-command']
            elif change=='secret-env': bad['spec']['containers'][-1]['env']=[{'name':'API_KEY','valueFrom':{'secretKeyRef':{'name':'foreign','key':'api_key'}}}]
            elif change=='unknown-gate': bad['spec']['schedulingGates']=[{'name':'foreign/gate'}]
            elif change=='role-escape': bad['metadata']['labels']['openshell.ai/boundary-role']='supervisor'
            elif change=='owner-change': bad['metadata']['ownerReferences'][0]['uid']='99999999-9999-4999-8999-999999999999'
            elif change=='service-account': bad['spec']['serviceAccountName']='default'
            elif change=='role-account-escape':
                bad['spec']['serviceAccountName']='normal-supervisor'; bad['metadata']['labels']['openshell.ai/boundary-role']='supervisor'
            elif change=='host-pid': bad['spec']['hostPID']=True
            elif change=='host-network': bad['spec']['hostNetwork']=True
            elif change=='kernel-params': bad['metadata']['annotations']['io.katacontainers.config.hypervisor.kernel_params']='foreign-value'
            elif change=='token-mode': next(v for v in bad['spec']['volumes'] if v['name']=='api-identity')['projected']['defaultMode']=420
            elif change=='added-overhead': bad['spec']['overhead']={'cpu':'250m'}
            elif change in {'added-size-limit','numeric-size-limit'}:
                next(v for v in bad['spec']['volumes'] if v['name']=='socket')['emptyDir']['sizeLimit'] = '16Mi' if change=='added-size-limit' else 16
            else: bad['spec']['containers'][-1]['image']='registry.example.test/foreign@sha256:'+'f'*64
            append(role+'-'+change,bad,staged,'admin@example.test',False,approved)
        bad_params=copy.deepcopy(approved); bad_params['metadata']['uid']='99999999-9999-4999-8999-999999999999'
        append(role+'-replacement-authority',running,staged,'admin@example.test',False,bad_params)
        bad_params=copy.deepcopy(approved); bad_params['data']['namespaceUID']='99999999-9999-4999-8999-999999999999'
        append(role+'-foreign-namespace',running,staged,'admin@example.test',False,bad_params)
        assigned=copy.deepcopy(running); assigned['spec']['nodeName']=config['transportNode']['name']
        append(role+'-assigned-metadata-update',assigned,assigned,creator,True,approved)
        append(role+'-cannot-bypass-binding',assigned,running,creator,False,approved)
        # Revocation must stop launches without blocking terminal Job tracking.
        terminal=copy.deepcopy(assigned)
        terminal['status']={'phase':'Failed'}
        terminal['metadata']['finalizers']=['batch.kubernetes.io/job-tracking']
        cleaned=copy.deepcopy(terminal);cleaned['metadata']['finalizers']=[]
        append(role+'-terminal-job-bookkeeping',cleaned,terminal,creator,role=='initializer')
        if role=='initializer':
            gc='system:serviceaccount:kube-system:generic-garbage-collector'
            deleting=copy.deepcopy(terminal)
            deleting['metadata']['deletionTimestamp']='2030-01-01T00:00:00Z'
            deleting['metadata']['finalizers']=['foregroundDeletion']
            for phase in ('Succeeded','Failed'):
                for omitted in (False,True):
                    old=copy.deepcopy(deleting);old['status']['phase']=phase
                    new=copy.deepcopy(old)
                    if omitted:new['metadata'].pop('finalizers')
                    else:new['metadata']['finalizers']=[]
                    append('gc-terminal-'+phase+'-'+str(omitted),new,old,gc,True)
            old=copy.deepcopy(deleting)
            old['metadata']['finalizers']=['example.test/keep-before','foregroundDeletion',
                'batch.kubernetes.io/job-tracking','example.test/keep-after']
            new=copy.deepcopy(old)
            new['metadata']['finalizers']=[f for f in old['metadata']['finalizers'] if f!='foregroundDeletion']
            append('gc-preserves-every-other-finalizer',new,old,gc,True)
            for change in ('administrator','job-controller','other-controller','not-deleting','pending','running',
                           'status','image','label','annotation','owner','uid','name','deletion','grace',
                           'removed-foreign-finalizer','removed-job-tracking','added-finalizer','duplicate-foreground',
                           'missing-foreground','unchanged-finalizers','reordered-finalizers','release-gate',
                           'replacement-authority','changed-authority-header','initdata'):
                old=copy.deepcopy(deleting);new=copy.deepcopy(old)
                new['metadata']['finalizers']=[]
                user=gc;params=copy.deepcopy(header)
                if change=='administrator':user='admin@example.test'
                elif change=='job-controller':user=creator
                elif change=='other-controller':user='system:serviceaccount:example:foreign'
                elif change=='not-deleting':
                    old['metadata'].pop('deletionTimestamp');new['metadata'].pop('deletionTimestamp')
                elif change in ('pending','running'):old['status']['phase']=new['status']['phase']=change.title()
                elif change=='status':new['status']['reason']='changed'
                elif change=='image':new['spec']['containers'][0]['image']='registry.example.test/changed:denied'
                elif change=='label':new['metadata']['labels']['example.test/change']='denied'
                elif change=='annotation':new['metadata']['annotations']['example.test/change']='denied'
                elif change=='owner':new['metadata']['ownerReferences'][0]['uid']='99999999-9999-4999-8999-999999999999'
                elif change=='uid':new['metadata']['uid']='99999999-9999-4999-8999-999999999999'
                elif change=='name':new['metadata']['name']='changed'
                elif change=='deletion':new['metadata']['deletionTimestamp']='2030-01-02T00:00:00Z'
                elif change=='grace':new['metadata']['deletionGracePeriodSeconds']=0
                elif change=='removed-foreign-finalizer':old['metadata']['finalizers'].append('example.test/keep')
                elif change=='removed-job-tracking':old['metadata']['finalizers'].append('batch.kubernetes.io/job-tracking')
                elif change=='added-finalizer':new['metadata']['finalizers']=['example.test/new']
                elif change=='duplicate-foreground':old['metadata']['finalizers']*=2
                elif change=='missing-foreground':old['metadata']['finalizers']=[]
                elif change=='unchanged-finalizers':new['metadata']['finalizers']=['foregroundDeletion']
                elif change=='reordered-finalizers':
                    old['metadata']['finalizers']=['example.test/one','foregroundDeletion','example.test/two']
                    new['metadata']['finalizers']=['example.test/two','example.test/one']
                elif change=='release-gate':old['spec']['schedulingGates']=copy.deepcopy(config['pods'][role]['spec']['schedulingGates'])
                elif change=='replacement-authority':params['metadata']['uid']='99999999-9999-4999-8999-999999999999'
                elif change=='changed-authority-header':params['data']['boundarySHA256']='f'*64
                elif change=='initdata':new['metadata']['annotations'][a.ANNOTATION]='changed-public-policy'
                append('gc-denies-'+change,new,old,user,False,params)
            for phase in ('Succeeded','Failed'):
                for controller in (creator,'system:kube-controller-manager'):
                    for omitted in (False,True):
                        old=copy.deepcopy(terminal);old['status']['phase']=phase
                        new=copy.deepcopy(old)
                        if omitted:new['metadata'].pop('finalizers')
                        else:new['metadata']['finalizers']=[]
                        append('terminal-'+phase+'-'+controller.rsplit(':',1)[-1]+'-'+str(omitted),new,old,controller,True)
            old=copy.deepcopy(terminal)
            old['metadata']['finalizers']=['example.test/keep-before','batch.kubernetes.io/job-tracking','example.test/keep-after']
            new=copy.deepcopy(old);new['metadata']['finalizers']=['example.test/keep-before','example.test/keep-after']
            append('terminal-preserves-foreign-finalizers',new,old,creator,True)
            for phase in ('Succeeded', 'Failed'):
                for omitted in (False, True):
                    old=copy.deepcopy(terminal);old['status']={'phase':phase}
                    old['metadata']['finalizers']=['batch.kubernetes.io/job-tracking']
                    old['metadata']['deletionTimestamp']='2030-01-01T00:00:00Z'
                    new=copy.deepcopy(old)
                    if omitted:del new['metadata']['finalizers']
                    else:new['metadata']['finalizers']=[]
                    append(role+'-revoked-'+phase+'-finalizer-'+str(omitted),new,old,creator,True)
            old=copy.deepcopy(terminal);old['status']={'phase':'Succeeded'}
            old['metadata']['finalizers']=['batch.kubernetes.io/job-tracking']
            new=copy.deepcopy(old);new['metadata'].pop('finalizers')
            append(role+'-succeeded-before-deletion',new,old,'system:kube-controller-manager',True)
            for change in ('admin','foreign-controller','pending','running','changed-status','changed-image',
                           'changed-label','changed-annotation','changed-owner','changed-uid','changed-name',
                           'added-deletion','changed-grace','changed-finalizer','added-finalizer','unchanged-finalizer',
                           'missing-tracking','duplicate-tracking','removed-foreign-finalizer','reordered-foreign-finalizers',
                           'changed-initdata','release-gate','replacement-authority','changed-authority-header'):
                old=copy.deepcopy(terminal);new=copy.deepcopy(cleaned);user=creator;params=copy.deepcopy(header)
                if change=='admin':user='admin@example.test'
                elif change=='foreign-controller':user='system:serviceaccount:example:foreign'
                elif change in ('pending','running'):old['status']['phase']=new['status']['phase']=change.title()
                elif change=='changed-status':new['status']['reason']='changed'
                elif change=='changed-image':new['spec']['containers'][0]['image']='registry.example.test/changed:denied'
                elif change=='changed-label':new['metadata']['labels']['example.test/change']='denied'
                elif change=='changed-annotation':new['metadata']['annotations']['example.test/change']='denied'
                elif change=='changed-owner':new['metadata']['ownerReferences'][0]['uid']='99999999-9999-4999-8999-999999999999'
                elif change=='changed-uid':new['metadata']['uid']='99999999-9999-4999-8999-999999999999'
                elif change=='changed-name':new['metadata']['name']='changed'
                elif change=='added-deletion':new['metadata']['deletionTimestamp']='2030-01-01T00:00:00Z'
                elif change=='changed-grace':new['metadata']['deletionGracePeriodSeconds']=0
                elif change=='changed-finalizer':new['metadata']['finalizers']=['example.test/replacement']
                elif change=='added-finalizer':new['metadata']['finalizers']=['batch.kubernetes.io/job-tracking','example.test/new']
                elif change=='unchanged-finalizer':new['metadata']['finalizers']=copy.deepcopy(old['metadata']['finalizers'])
                elif change=='missing-tracking':old['metadata']['finalizers']=[]
                elif change=='duplicate-tracking':old['metadata']['finalizers']*=2
                elif change=='removed-foreign-finalizer':old['metadata']['finalizers'].append('example.test/keep')
                elif change=='reordered-foreign-finalizers':
                    old['metadata']['finalizers']=['example.test/one','batch.kubernetes.io/job-tracking','example.test/two']
                    new['metadata']['finalizers']=['example.test/two','example.test/one']
                elif change=='changed-initdata':new['metadata']['annotations'][a.ANNOTATION]='changed-public-policy'
                elif change=='release-gate':old['spec']['schedulingGates']=copy.deepcopy(config['pods'][role]['spec']['schedulingGates'])
                elif change=='replacement-authority':params['metadata']['uid']='99999999-9999-4999-8999-999999999999'
                elif change=='changed-authority-header':params['data']['boundarySHA256']='f'*64
                append('terminal-denies-'+change,new,old,user,False,params)
    supervisor={'metadata':{'labels':{'openshell.ai/boundary-role':'supervisor'}},'spec':{'serviceAccountName':'normal-supervisor'}}
    append('ordinary-supervisor-stays-in-parent-policy',supervisor,None,'parent-controller',True)
    return policy,cases


def test_native_cel_authorization_decisions(enrolled,tmp_path):
    config,_=enrolled
    policy,cases=decisions(config,enrolled)
    policy_path=tmp_path/'policy.json'; cases_path=tmp_path/'cases.json'
    policy_path.write_text(json.dumps(policy)); cases_path.write_text(json.dumps(cases))
    result=subprocess.run([BINARY,'--policy',str(policy_path),'--cases',str(cases_path)],capture_output=True,text=True,timeout=120)
    assert result.returncode==0,result.stderr
    assert str(len(cases))+' native CEL decisions passed' in result.stdout


@pytest.mark.parametrize('kind', ['size-limit', 'overhead', 'resource-map'])
def test_quantity_values_and_membership_stay_exact(kind, tmp_path):
    fields=m.inventory()
    if kind=='size-limit':
        expected={'emptyDir':{'medium':'Memory','sizeLimit':'16Mi'}}
        rules=m._walk('object',expected,'k8s.io/api/core/v1.Volume',fields['types'])
        good=copy.deepcopy(expected);bad=copy.deepcopy(expected)
        bad['emptyDir']['sizeLimit']='32Mi'
    elif kind=='overhead':
        expected={'overhead':{'cpu':'250m','memory':'120Mi'}}
        rules=m._walk('object',expected,fields['root'],fields['types'])
        good=copy.deepcopy(expected);bad=copy.deepcopy(expected)
        bad['overhead']['memory']='240Mi'
    else:
        expected={'limits':{'memory':'128Mi'}}
        rules=m._walk('object',expected,'k8s.io/api/core/v1.ResourceRequirements',fields['types'])
        good=copy.deepcopy(expected);bad=copy.deepcopy(expected)
        bad['limits']['cpu']='1'
    missing=copy.deepcopy(expected)
    if kind=='size-limit': del missing['emptyDir']['sizeLimit']
    elif kind=='overhead': del missing['overhead']
    else: del missing['limits']
    definition={'spec':{'validations':[{'expression':' && '.join(rules)}]}}
    cases=[{'name':name,'allowed':allowed,'input':{'object':obj,'oldObject':None,'params':None,'request':{}}}
           for name,obj,allowed in [('exact',good,True),('changed',bad,False),('missing',missing,False)]]
    policy_path=tmp_path/'quantity-policy.json';case_path=tmp_path/'cases.json'
    policy_path.write_text(json.dumps(definition));case_path.write_text(json.dumps(cases))
    result=subprocess.run([BINARY,'--policy',str(policy_path),'--cases',str(case_path)],capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
