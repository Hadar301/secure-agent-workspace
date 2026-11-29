"""Exact public bootstrap identities for administrator-reviewed storage Pods.

Secret readers must return the explicit identity projection below, never Secret
payloads. This module does not grant access, publish approval or release a gate.
"""
import base64
import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tomllib
import uuid

from . import attestation as a

VOLUME = 'openshell-sandbox-bootstrap'
CONSTANT = 'saw_bootstrap_reference'
REFERENCE_FIELDS = {'schemaVersion','namespace','namespaceUID','podName','podUID',
                    'sandboxName','sandboxUID','sandboxID','generation','secretName','secretUID'}


class BootstrapError(ValueError):
    """Fixed public status only."""


def _uid(value):
    if (not isinstance(value,str) or str(uuid.UUID(value)) != value or uuid.UUID(value).int == 0):
        raise ValueError()


def source_digest():
    """Seal the checker source without a hash cycle through policy resources."""
    root=Path(__file__).parent
    return a.digest({name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in (
        'bootstrap_binding.py','storage_contract.py','storage_admission.py',
        'launch_approval.py','launch_authority.py','attestation.py','storage_policy.py',
        'storage_runtime_policy.py','crio_policy.py','policy_assets/rules.rego',
        'policy_assets/vendor-settings.json')})


def configuration(value):
    try:
        if (not isinstance(value,dict) or set(value) != {'mode','gatewayServiceAccount','gatewayServiceAccountUID','policyUID','bindingUID','writerPolicyUID','writerBindingUID','sourceSHA256'}
                or value['mode'] != 'per-pod'
                or not isinstance(value['gatewayServiceAccount'],str)
                or not a.LABEL.fullmatch(value['gatewayServiceAccount'])
                or len(value['gatewayServiceAccount']) > 63 or value['gatewayServiceAccount']=='default'):
            raise ValueError()
        if not isinstance(value['sourceSHA256'],str) or not a.SHA.fullmatch(value['sourceSHA256']):
            raise ValueError()
        if value['sourceSHA256']!=source_digest():
            raise BootstrapError('ConfidentialBootstrapSourceChanged')
        for key in ('gatewayServiceAccountUID','policyUID','bindingUID','writerPolicyUID','writerBindingUID'): _uid(value[key])
        if len({value[k] for k in ('gatewayServiceAccountUID','policyUID','bindingUID','writerPolicyUID','writerBindingUID')}) != 5:
            raise ValueError()
        return copy.deepcopy(value)
    except BootstrapError:
        raise
    except Exception:
        raise BootstrapError('ConfidentialBootstrapConfigurationRejected') from None


def reference(value):
    try:
        if not isinstance(value,dict) or set(value) != REFERENCE_FIELDS or type(value['schemaVersion']) is not int or value['schemaVersion'] != 1:
            raise ValueError()
        for key in ('namespaceUID','podUID','sandboxUID','sandboxID','secretUID'): _uid(value[key])
        for key in ('namespace','podName','sandboxName'):
            if not isinstance(value[key],str) or len(value[key])>63 or not a.LABEL.fullmatch(value[key]): raise ValueError()
        if (not isinstance(value['generation'],str) or not re.fullmatch('[a-f0-9]{64}',value['generation'])
                or value['secretName'] != 'os-sandbox-'+value['sandboxID']+'-'+value['generation'][:12]):
            raise ValueError()
        return copy.deepcopy(value)
    except Exception:
        raise BootstrapError('ConfidentialBootstrapReferenceRejected') from None


def secret_name(pod):
    try:
        volume, = [v for v in pod['spec']['volumes'] if v['name']==VOLUME]
        name = volume['secret']['secretName']
        if not isinstance(name,str) or not re.fullmatch(r'os-sandbox-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}-[a-f0-9]{12}',name):
            raise ValueError()
        return name
    except Exception:
        raise BootstrapError('ConfidentialBootstrapReferenceRejected') from None


def capture(pod, config, read):
    """Verify a fresh parent and filtered immutable Secret identity, never data."""
    try:
        namespace = config['namespace']
        meta = pod['metadata']; owner, = meta['ownerReferences']
        if (owner['kind']!='Sandbox' or owner['apiVersion']!='agents.x-k8s.io/v1beta1'
                or owner['name']!=config['authority']['slot'] or meta['namespace']!=namespace['name']):
            raise ValueError()
        parent_path='/apis/agents.x-k8s.io/v1beta1/namespaces/'+namespace['name']+'/sandboxes/'+owner['name']
        parent=read(parent_path); pm=parent['metadata']; annotations=pm['annotations']
        if (pm['uid']!=owner['uid'] or pm['name']!=owner['name'] or pm['namespace']!=namespace['name']
                or pm.get('deletionTimestamp') or annotations['openshell.ai/sandbox-runtime-workload-uid']!=meta['uid']):
            raise ValueError()
        sandbox_id=annotations['openshell.ai/sandbox-id']; _uid(sandbox_id)
        raw=annotations['openshell.ai/sandbox-runtime-generation']
        # OpenShell filters/truncates the random token in for_generation().
        if not isinstance(raw,str) or not re.fullmatch('[a-f0-9]{64}',raw):
            raise ValueError()
        generation=raw
        name=secret_name(pod)
        if name!='os-sandbox-'+sandbox_id+'-'+generation[:12]:
            raise ValueError()
        template=parent['spec']['podTemplate']['spec']
        if secret_name({'spec':template})!=name: raise ValueError()
        obj=read('/api/v1/namespaces/'+namespace['name']+'/secrets/'+name)
        # A raw Secret or an unexpected identity projection is never accepted.
        if (set(obj)!={'apiVersion','kind','metadata','immutable','type'} or obj['apiVersion']!='v1'
                or obj['kind']!='SecretIdentity' or obj['immutable'] is not True or obj['type']!='Opaque'):
            raise ValueError()
        sm=obj['metadata']
        if (set(sm)-{'name','namespace','uid','resourceVersion','deletionTimestamp','labels','ownerReferences'}
                or sm.get('deletionTimestamp') or sm['name']!=name or sm['namespace']!=namespace['name']
                or not isinstance(sm['resourceVersion'],str) or not sm['resourceVersion']):
            raise ValueError()
        expected_owner={'apiVersion':'v1','kind':'Pod','name':meta['name'],'uid':meta['uid'],
                        'controller':False,'blockOwnerDeletion':False}
        if (sm['ownerReferences']!=[expected_owner] or sm['labels']!={
                'openshell.ai/managed-by':'openshell','openshell.ai/sandbox-id':sandbox_id,
                'openshell.ai/component':'sandbox-bootstrap'}):
            raise ValueError()
        result=reference({'schemaVersion':1,'namespace':namespace['name'],'namespaceUID':namespace['uid'],
            'podName':meta['name'],'podUID':meta['uid'],'sandboxName':owner['name'],'sandboxUID':owner['uid'],
            'sandboxID':sandbox_id,'generation':generation,'secretName':name,'secretUID':sm['uid']})
        # Re-read the parent after the Secret query to detect a generation race.
        again=read(parent_path)
        if (again['metadata']['uid']!=pm['uid'] or again['metadata'].get('deletionTimestamp')
                or any(again['metadata']['annotations'].get(k)!=annotations[k] for k in (
                    'openshell.ai/sandbox-runtime-workload-uid','openshell.ai/sandbox-runtime-generation','openshell.ai/sandbox-id'))
                or secret_name({'spec':again['spec']['podTemplate']['spec']})!=name):
            raise ValueError()
        return result
    except BootstrapError:
        raise
    except Exception:
        raise BootstrapError('ConfidentialBootstrapIdentityChanged') from None


def _initdata(encoded):
    if not isinstance(encoded,str) or len(encoded)>200000: raise ValueError()
    with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded,validate=True))) as stream:
        raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024: raise ValueError()
    value=tomllib.loads(raw.decode())
    if (set(value)!={'version','algorithm','data'} or value['version']!='0.1.0' or value['algorithm']!='sha256'
            or set(value['data'])!={'aa.toml','cdh.toml','policy.rego'}
            or any(not isinstance(v,str) for v in value['data'].values())):
        raise ValueError()
    return value


def bind_initdata(encoded, identity):
    """Add a public constant to the measured policy. Add no allow rule or file."""
    try:
        identity=reference(identity); value=_initdata(encoded)
        policy=value['data']['policy.rego']
        if CONSTANT in policy: raise ValueError()
        value['data']['policy.rego']=policy.rstrip()+'\n\n'+CONSTANT+' := '+a.canonical(identity)+'\n'
        raw=('version = "0.1.0"\nalgorithm = "sha256"\n[data]\n'+''.join(
            json.dumps(k)+' = '+json.dumps(v,ensure_ascii=True)+'\n' for k,v in sorted(value['data'].items()))).encode()
        stream=io.BytesIO()
        with gzip.GzipFile(fileobj=stream,mode='wb',filename='',mtime=0) as zipped:
            zipped.write(raw)
        result=base64.b64encode(stream.getvalue()).decode()
        verify_initdata(result,identity)
        return {'annotation':result,'sha256':hashlib.sha256(raw).hexdigest(),'bootstrapSHA256':a.digest(identity)}
    except Exception:
        raise BootstrapError('ConfidentialBootstrapMeasurementRejected') from None


def verify_initdata(encoded, identity):
    try:
        identity=reference(identity); policy=_initdata(encoded)['data']['policy.rego']
        exact=CONSTANT+' := '+a.canonical(identity)
        if policy.count(CONSTANT)!=1 or policy.splitlines().count(exact)!=1: raise ValueError()
    except Exception:
        raise BootstrapError('ConfidentialBootstrapMeasurementRejected') from None


def guard_resources(config):
    """Render exact Secret protection. Never install or read a Secret."""
    cfg=configuration(config['bootstrapBinding']); ns=config['namespace']['name']
    authority=config['authority']; name='saw-'+ns+'-bootstrap-v3'
    header={'schemaVersion':'1','registration':config['identity']['registration'],'slot':authority['slot'],
            'namespaceUID':config['namespace']['uid'],'boundarySHA256':a.digest(config)}
    check_header=("params != null && params.metadata.uid == "+a.canonical(authority['configMap']['uid'])+
        " && !has(params.metadata.deletionTimestamp) && has(params.data) && "+' && '.join(
            'params.data['+a.canonical(k)+'] == '+a.canonical(v) for k,v in header.items()))
    rules=[{'expression':check_header,'message':'ConfidentialBootstrapAuthorityChanged','reason':'Forbidden'},
        {'expression':"!variables.claimed",'message':'ConfidentialBootstrapReferenceInUse','reason':'Forbidden'},
        {'expression':"request.operation == 'DELETE' || request.userInfo.username == "+
            a.canonical('system:serviceaccount:'+ns+':'+cfg['gatewayServiceAccount']),
         'message':'ConfidentialBootstrapCreatorRejected','reason':'Forbidden'},
        {'expression':"request.operation == 'DELETE' || (has(object.immutable) && object.immutable && object.type == 'Opaque' && "
            "has(object.metadata.labels) && object.metadata.labels['openshell.ai/managed-by'] == 'openshell' && "
            "object.metadata.labels['openshell.ai/component'] == 'sandbox-bootstrap' && "
            "object.metadata.labels['openshell.ai/sandbox-id'].matches('^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$') && "
            "object.metadata.name.matches('^os-sandbox-' + object.metadata.labels['openshell.ai/sandbox-id'] + '-[a-f0-9]{12}$') && "
            "has(object.metadata.ownerReferences) && object.metadata.ownerReferences.size() == 1 && "
            "object.metadata.ownerReferences[0].apiVersion == 'v1' && object.metadata.ownerReferences[0].kind == 'Pod' && "
            "object.metadata.ownerReferences[0].uid.matches('^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$') && "
            "has(object.metadata.ownerReferences[0].controller) && !object.metadata.ownerReferences[0].controller && "
            "has(object.metadata.ownerReferences[0].blockOwnerDeletion) && !object.metadata.ownerReferences[0].blockOwnerDeletion && "
            "has(object.data) && object.data.size() == 3 && ['boundary.json','tls.crt','tls.key'].all(k,k in object.data) && !has(object.stringData))",
         'message':'ConfidentialBootstrapShapeRejected','reason':'Forbidden'}]
    policy={'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingAdmissionPolicy','metadata':{'name':name},
        'spec':{'failurePolicy':'Fail','paramKind':{'apiVersion':'v1','kind':'ConfigMap'},
            'matchConstraints':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':ns}},
                'matchPolicy':'Equivalent','objectSelector':{},'resourceRules':[{'apiGroups':[''],'apiVersions':['v1'],
                    'resources':['secrets'],'operations':['CREATE','UPDATE','DELETE'],'scope':'*'}]},
            'matchConditions':[{'name':'bootstrap-reference','expression':
                "(object != null && object.metadata.name.startsWith('os-sandbox-')) || (oldObject != null && oldObject.metadata.name.startsWith('os-sandbox-'))"}],
            'variables':[{'name':'obj','expression':"request.operation == 'DELETE' ? oldObject : object"},
                {'name':'claimed','expression':"params != null && has(params.data) && params.data.exists(k, k.endsWith('.bootstrapSecretName') && (params.data[k] == variables.obj.metadata.name || (oldObject != null && params.data[k] == oldObject.metadata.name)))"}],
            'validations':rules}}
    binding={'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingAdmissionPolicyBinding','metadata':{'name':name},
        'spec':{'policyName':name,'validationActions':['Deny'],'paramRef':{'name':authority['configMap']['name'],
            'namespace':ns,'parameterNotFoundAction':'Deny'}}}
    return [policy,binding]


def writer_resources(config):
    """Expected existing Helm authority writer guard; no new write grant."""
    ns=config['namespace']['name']; authority=config['authority']; name='saw-'+ns+'-runtime-launch-writer'
    expression=("object.metadata.uid == "+a.canonical(authority['configMap']['uid'])+" && !has(object.binaryData) && "
        "((has(object.data) == has(oldObject.data) && (!has(object.data) || object.data == oldObject.data)) || "
        "request.userInfo.username in "+a.canonical(authority['approvalUsers'])+")")
    return [
        {'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingAdmissionPolicy','metadata':{'name':name},
            'spec':{'failurePolicy':'Fail','matchConstraints':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':ns}},
                'matchPolicy':'Equivalent','objectSelector':{},'resourceRules':[{'apiGroups':[''],'apiVersions':['v1'],
                    'operations':['UPDATE'],'resources':['configmaps'],'scope':'*'}]},
                'matchConditions':[{'name':'exact-authority','expression':"object.metadata.name == '"+authority['configMap']['name']+"'"}],
                'validations':[{'expression':expression,'message':'ConfidentialLaunchAuthorityWriterRejected','reason':'Forbidden'}]}},
        {'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingAdmissionPolicyBinding','metadata':{'name':name},
            'spec':{'policyName':name,'validationActions':['Deny']}}]


def verify_guard(config, read):
    from .storage_admission import typechecked
    try:
        cfg=configuration(config['bootstrapBinding']); ns=config['namespace']['name']
        sa=read('/api/v1/namespaces/'+ns+'/serviceaccounts/'+cfg['gatewayServiceAccount'])
        if sa['metadata']['uid']!=cfg['gatewayServiceAccountUID'] or sa['metadata'].get('deletionTimestamp'): raise ValueError()
        expected_objects=guard_resources(config)+writer_resources(config)
        for expected,kind,key in zip(expected_objects,
                ('validatingadmissionpolicies','validatingadmissionpolicybindings')*2,
                ('policyUID','bindingUID','writerPolicyUID','writerBindingUID')):
            actual=read('/apis/admissionregistration.k8s.io/v1/'+kind+'/'+expected['metadata']['name'])
            actual=copy.deepcopy(actual)
            if key=='writerPolicyUID':
                for entry in actual.get('spec',{}).get('validations',[]):
                    entry['expression']=' '.join(entry['expression'].split())
                for entry in expected['spec']['validations']:
                    entry['expression']=' '.join(entry['expression'].split())
            if (actual['metadata']['uid']!=cfg[key] or actual['metadata'].get('deletionTimestamp')
                    or actual['metadata'].get('name')!=expected['metadata']['name']
                    or a.canonical(actual['spec'])!=a.canonical(expected['spec'])
                    or (expected['kind']=='ValidatingAdmissionPolicy' and not typechecked(actual))):
                raise ValueError()
    except Exception:
        raise BootstrapError('ConfidentialBootstrapGuardUnavailable') from None

# oc renders only identity fields. Never request .data, .stringData or annotations.
SECRET_IDENTITY_TEMPLATE = r'''{"apiVersion":"v1","kind":"SecretIdentity","type":{{printf "%q" .type}},"immutable":{{if .immutable}}true{{else}}false{{end}},"metadata":{"name":{{printf "%q" .metadata.name}},"namespace":{{printf "%q" .metadata.namespace}},"uid":{{printf "%q" .metadata.uid}},"resourceVersion":{{printf "%q" .metadata.resourceVersion}},"deletionTimestamp":{{if .metadata.deletionTimestamp}}"present"{{else}}null{{end}},"labels":{"openshell.ai/managed-by":{{printf "%q" (index .metadata.labels "openshell.ai/managed-by")}},"openshell.ai/sandbox-id":{{printf "%q" (index .metadata.labels "openshell.ai/sandbox-id")}},"openshell.ai/component":{{printf "%q" (index .metadata.labels "openshell.ai/component")}}},"ownerReferences":[{{range $i,$o := .metadata.ownerReferences}}{{if $i}},{{end}}{"apiVersion":{{printf "%q" $o.apiVersion}},"kind":{{printf "%q" $o.kind}},"name":{{printf "%q" $o.name}},"uid":{{printf "%q" $o.uid}},"controller":{{if $o.controller}}true{{else}}false{{end}},"blockOwnerDeletion":{{if $o.blockOwnerDeletion}}true{{else}}false{{end}}}{{end}}]}}'''
