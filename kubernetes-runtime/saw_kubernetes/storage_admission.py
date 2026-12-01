"""Generate exact native admission for the reviewed storage contract.

The field inventory comes from k8s.io/api v0.35.2. Unknown or newly introduced
API fields require a new inventory and server type checking before activation.
"""
import hashlib
import json
from pathlib import Path
import re

from . import attestation, storage_contract

INVENTORY_SHA256 = 'd0cf289e52510b01108ec44f6f501d6397b39cc19742189a7073f5181816ec43'
ANNOTATION = attestation.ANNOTATION
TARGETS = 'io.confidentialcontainers.org.peerpodvolumes.target_path'


class AdmissionError(ValueError):
    """Fixed, safe errors for source generation."""


def scope(service_account):
    """One shared scope for the new policy and the parent-policy delegation."""
    value = attestation.canonical(service_account)
    return ("(has(object.metadata.labels) && 'openshell.ai/boundary-role' in object.metadata.labels && "
            "object.metadata.labels['openshell.ai/boundary-role'] in ['initializer','workload']) || "
            "(has(object.spec.serviceAccountName) && object.spec.serviceAccountName == " + value + ") || "
            "(oldObject != null && ((has(oldObject.metadata.labels) && 'openshell.ai/boundary-role' in oldObject.metadata.labels && "
            "oldObject.metadata.labels['openshell.ai/boundary-role'] in ['initializer','workload']) || "
            "(has(oldObject.spec.serviceAccountName) && oldObject.spec.serviceAccountName == " + value + ")))")


def inventory():
    raw = Path(__file__).with_name('pod_fields_v1_35.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != INVENTORY_SHA256:
        raise AdmissionError('ConfidentialStorageAdmissionSourceChanged')
    value = json.loads(raw)
    if value['source'] != 'k8s.io/api@v0.35.2' or value['schemaVersion'] != 1:
        raise AdmissionError('ConfidentialStorageAdmissionSourceChanged')
    return value


def _quantity_field(name, types):
    # Native schema checking can omit Quantity's string/number union. Admission
    # evaluates object dynamically. Cast only this known field's parent, so all
    # presence, map membership and exact string-value checks remain enforced.
    quantity = 'k8s.io/apimachinery/pkg/api/resource.Quantity'
    return name == quantity or (types[name]['kind'] == 'map' and types[name]['item'] == quantity)


def _walk(path, expected, name, types, *, skip=()):
    shape = types[name]
    kind = shape['kind']
    if kind == 'object':
        if not isinstance(expected, dict) or set(expected) - set(shape['fields']):
            raise ValueError()
        rules = []
        for key, child in sorted(shape['fields'].items()):
            if key in skip:
                continue
            if not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9]*', key):
                raise ValueError()
            parent = 'dyn(' + path + ')' if _quantity_field(child, types) else path
            field = parent + '.' + key
            if key not in expected:
                rules.append('!has(' + field + ')')
            else:
                rules += ['has(' + field + ')', *_walk(field, expected[key], child, types)]
        return rules
    if kind == 'map':
        if not isinstance(expected, dict) or any(not isinstance(k, str) for k in expected):
            raise ValueError()
        rules = [path + '.size() == ' + str(len(expected))]
        for key, value in sorted(expected.items()):
            literal = attestation.canonical(key)
            rules += [literal + ' in ' + path, *_walk(path + '[' + literal + ']', value, shape['item'], types)]
        return rules
    if kind == 'list':
        if not isinstance(expected, list):
            raise ValueError()
        rules = [path + '.size() == ' + str(len(expected))]
        for index, value in enumerate(expected):
            rules += _walk(path + '[' + str(index) + ']', value, shape['item'], types)
        return rules
    if ((kind == 'string' and not isinstance(expected, str))
            or (kind == 'integer' and type(expected) is not int)
            or (kind == 'boolean' and type(expected) is not bool)
            or (kind == 'int-or-string' and type(expected) not in (str, int))
            or kind not in {'string', 'integer', 'boolean', 'int-or-string'}):
        raise ValueError()
    return [path + ' == ' + attestation.canonical(expected)]


def spec_rules(spec):
    fields = inventory()
    return _walk('object.spec', spec, fields['root'], fields['types'], skip={'schedulingGates', 'nodeName'})


def _terminal_finalizer_cleanup(finalizer, identities, *, deleting):
    """Allow one controller's exact bookkeeping update after revocation."""
    same_metadata = " && ".join(
        "(has(object.metadata." + field + ") == has(oldObject.metadata." + field +
        ") && (!has(oldObject.metadata." + field + ") || object.metadata." + field +
        " == oldObject.metadata." + field + "))"
        for field in ('name', 'generateName', 'namespace', 'uid', 'labels',
                      'annotations', 'ownerReferences', 'creationTimestamp',
                      'deletionTimestamp', 'deletionGracePeriodSeconds'))
    wanted = attestation.canonical(finalizer)
    return (
        "oldObject != null && request.operation == 'UPDATE' && "
        "request.userInfo.username in " + attestation.canonical(identities) +
        " && variables.role == 'initializer' && "
        + ("has(oldObject.metadata.deletionTimestamp) && " if deleting else "") +
        "has(oldObject.status) && has(oldObject.status.phase) && "
        "oldObject.status.phase in ['Succeeded','Failed'] && has(object.status) && "
        "dyn(object.status) == dyn(oldObject.status) && " + same_metadata + " && "
        "dyn(object.spec) == dyn(oldObject.spec) && "
        "has(oldObject.metadata.finalizers) && "
        "oldObject.metadata.finalizers.filter(f, f == " + wanted + ").size() == 1 && "
        "(has(object.metadata.finalizers) ? object.metadata.finalizers : []) == "
        "oldObject.metadata.finalizers.filter(f, f != " + wanted + ")")


def terminal_job_finalizer_cleanup():
    """Permit terminal Job tracking without permitting any execution change."""
    return _terminal_finalizer_cleanup('batch.kubernetes.io/job-tracking', [
        'system:serviceaccount:kube-system:job-controller',
        'system:kube-controller-manager',
    ], deleting=False)


def terminal_garbage_collector_cleanup():
    """Permit only normal foreground cleanup of a deleting terminal initializer.

    Other finalizers, execution inputs, metadata and status stay exact. All
    remaining native admission checks still apply after approval revocation.
    """
    return _terminal_finalizer_cleanup('foregroundDeletion', [
        'system:serviceaccount:kube-system:generic-garbage-collector',
    ], deleting=True)


def resources(value):
    """Return definitions only. Never create a policy, binding or authority."""
    config = storage_contract.validate(value)
    try:
        namespace = config['namespace']['name']
        authority = config['authority']
        account = config['storage']['workspaceBinding']['serviceAccount']
        name = 'saw-' + namespace + '-storage-v3'
        digest = attestation.digest(config)
        users = attestation.canonical(authority['approvalUsers'])
        slot = attestation.canonical(authority['slot'])
        node = attestation.canonical(config['transportNode']['name'])
        variables = [
            {'name':'role', 'expression':"has(object.metadata.labels) && 'openshell.ai/boundary-role' in object.metadata.labels ? object.metadata.labels['openshell.ai/boundary-role'] : ''"},
            {'name':'owners', 'expression':'has(object.metadata.ownerReferences) ? object.metadata.ownerReferences : []'},
            {'name':'key', 'expression':"has(object.metadata.uid) ? 'pod.' + object.metadata.uid + '.' : 'missing.'"},
            {'name':'gated', 'expression':"has(object.spec.schedulingGates) && object.spec.schedulingGates.exists(g, g.name == '"+attestation.MANUAL_LAUNCH_GATE+"')"},
            {'name':'previousGated', 'expression':"oldObject != null && has(oldObject.spec.schedulingGates) && oldObject.spec.schedulingGates.exists(g, g.name == '"+attestation.MANUAL_LAUNCH_GATE+"')"},
            {'name':'hasInitdata', 'expression':"has(object.metadata.annotations) && '"+ANNOTATION+"' in object.metadata.annotations"},
            {'name':'initdata', 'expression':"has(object.metadata.annotations) && '"+ANNOTATION+"' in object.metadata.annotations ? object.metadata.annotations['"+ANNOTATION+"'] : ''"},
            {'name':'previousInitdata', 'expression':"oldObject != null && has(oldObject.metadata.annotations) && '"+ANNOTATION+"' in oldObject.metadata.annotations ? oldObject.metadata.annotations['"+ANNOTATION+"'] : ''"},
            {'name':'targets', 'expression':"has(object.metadata.annotations) && '"+TARGETS+"' in object.metadata.annotations ? object.metadata.annotations['"+TARGETS+"'] : ''"},
            {'name':'previousTargets', 'expression':"oldObject != null && has(oldObject.metadata.annotations) && '"+TARGETS+"' in oldObject.metadata.annotations ? oldObject.metadata.annotations['"+TARGETS+"'] : ''"},
        ]
        approved = (
            "['role','podName','slot','registration','boundarySHA256','podSHA256','initdata','initdataSHA256','requestSHA256','reviewSHA256'].all(f, variables.key + f in params.data) && "
            "params.data[variables.key+'role'] == variables.role && params.data[variables.key+'podName'] == object.metadata.name && "
            "params.data[variables.key+'slot'] == " + slot + " && "
            "params.data[variables.key+'registration'] == " + attestation.canonical(config['identity']['registration']) + " && "
            "params.data[variables.key+'boundarySHA256'] == " + attestation.canonical(digest) + " && "
            "variables.hasInitdata && variables.initdata != '' && params.data[variables.key+'initdata'] == variables.initdata && "
            "['podSHA256','initdataSHA256','requestSHA256','reviewSHA256'].all(f, params.data[variables.key+f].matches('^[a-f0-9]{64}$'))")
        dynamic_bootstrap = 'bootstrapBinding' in config
        if dynamic_bootstrap:
            index, = [i for i,v in enumerate(config['pods']['workload']['spec']['volumes']) if v['name']=='openshell-sandbox-bootstrap']
            variables.append({'name':'bootstrapName','expression':"variables.role == 'workload' ? object.spec.volumes["+str(index)+"].secret.secretName : ''"})
            approved += (" && (variables.role != 'workload' || "
                "(['bootstrapSecretName','bootstrapSecretUID','bootstrapSHA256'].all(f, variables.key+f in params.data) && "
                "params.data[variables.key+'bootstrapSecretName'] == variables.bootstrapName && "
                "params.data[variables.key+'bootstrapSecretUID'].matches('^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$') && "
                "params.data[variables.key+'bootstrapSHA256'].matches('^[a-f0-9]{64}$')))")
        variables.append({'name':'approved', 'expression':approved})
        variables.append({'name':'terminalJobCleanup', 'expression':terminal_job_finalizer_cleanup()})
        variables.append({'name':'terminalGarbageCollectorCleanup', 'expression':terminal_garbage_collector_cleanup()})
        rules = []
        def check(expression, reason):
            rules.append({'expression':expression, 'message':reason, 'reason':'Forbidden'})
        check("params != null && params.metadata.uid == " + attestation.canonical(authority['configMap']['uid']) +
              " && !has(params.metadata.deletionTimestamp) && has(params.data) && " +
              ' && '.join("params.data["+attestation.canonical(key)+"] == "+attestation.canonical(value) for key,value in {
                  'schemaVersion':'1','registration':config['identity']['registration'], 'slot':authority['slot'],
                  'namespaceUID':config['namespace']['uid'], 'boundarySHA256':digest}.items()), 'ConfidentialStorageAuthorityChanged')
        if 'lifecycle' in config:
            from . import storage_lifecycle
            expected_init={'boundarySHA256':digest,'bundleSHA256':attestation.digest(config['bundle']),
                'namespaceUID':config['namespace']['uid'],'registration':config['identity']['registration'],'slot':authority['slot']}
            initialized=" && ".join("params.data["+attestation.canonical(storage_lifecycle.PREFIX+k)+"] == "+attestation.canonical(v) for k,v in expected_init.items())
            present=attestation.canonical(sorted(storage_lifecycle.PREFIX+k for k in storage_lifecycle.LEGACY_FIELDS))+".all(k,k in params.data)"
            key=lambda field:attestation.canonical(storage_lifecycle.PREFIX+field)
            legacy="params.data["+key('version')+"] == '1' && !("+key('launchInputsSHA256')+" in params.data) && !("+key('originBoundarySHA256')+" in params.data)"
            current=("params.data["+key('version')+"] == '2' && "+key('launchInputsSHA256')+" in params.data && "+key('originBoundarySHA256')+" in params.data && "
                "params.data["+key('launchInputsSHA256')+"] == "+attestation.canonical(storage_contract.launch_inputs_digest(config))+" && "
                "params.data["+key('originBoundarySHA256')+"].matches('^[a-f0-9]{64}$')")
            initialized=present+" && "+initialized+" && (("+legacy+") || ("+current+"))"
            check("variables.role != 'workload' || (variables.gated && !variables.hasInitdata) || ("+initialized+")",'ConfidentialInitializationRequired')
            check("variables.role != 'initializer' || (variables.gated && !variables.hasInitdata) || !("+
                  attestation.canonical(storage_lifecycle.PREFIX+'version')+" in params.data)",'ConfidentialInitializationAlreadyComplete')
        check("variables.role in ['initializer','workload'] && variables.owners.size() == 1 && "
              "has(variables.owners[0].controller) && variables.owners[0].controller && "
              "has(variables.owners[0].blockOwnerDeletion) && variables.owners[0].blockOwnerDeletion && "
              "((variables.role == 'workload' && variables.owners[0].kind == 'Sandbox' && "
              "variables.owners[0].apiVersion == 'agents.x-k8s.io/v1beta1' && variables.owners[0].name == "+slot+") || "
              "(variables.role == 'initializer' && variables.owners[0].kind == 'Job' && variables.owners[0].apiVersion == 'batch/v1' && "
              "'saw.redhat.com/slot' in object.metadata.labels && object.metadata.labels['saw.redhat.com/slot'] == "+slot+" && "
              "'batch.kubernetes.io/job-name' in object.metadata.labels && object.metadata.labels['batch.kubernetes.io/job-name'] == variables.owners[0].name))",
              'ConfidentialStorageIdentityChanged')
        check("oldObject == null || (object.metadata.ownerReferences == oldObject.metadata.ownerReferences && "
              "has(oldObject.metadata.labels) && 'openshell.ai/boundary-role' in oldObject.metadata.labels && "
              "oldObject.metadata.labels['openshell.ai/boundary-role'] == variables.role)", 'ConfidentialStorageIdentityChanged')
        check("request.operation != 'CREATE' || ((variables.role == 'workload' && "
              "request.userInfo.username == 'system:serviceaccount:agent-sandbox-system:agent-sandbox-controller') || "
              "(variables.role == 'initializer' && request.userInfo.username in "
              "['system:serviceaccount:kube-system:job-controller','system:kube-controller-manager']))",
              'ConfidentialStorageCreatorRejected')
        check("request.operation != 'CREATE' || (variables.gated && !variables.hasInitdata && variables.targets == '' && !has(object.spec.nodeName))",
              'ConfidentialStorageReservationRequired')
        check("!has(object.spec.nodeName) || (request.operation == 'UPDATE' && has(oldObject.spec.nodeName) && "
              "object.spec.nodeName == oldObject.spec.nodeName && object.spec.nodeName == "+node+")", 'ConfidentialStorageNodeChanged')
        check("(!has(object.spec.schedulingGates) || (object.spec.schedulingGates.size() <= 2 && "
              "object.spec.schedulingGates.all(g, g.name in ['openshell.ai/bootstrap','"+attestation.MANUAL_LAUNCH_GATE+"']) && "
              "object.spec.schedulingGates.filter(g, g.name == 'openshell.ai/bootstrap').size() <= 1 && "
              "object.spec.schedulingGates.filter(g, g.name == '"+attestation.MANUAL_LAUNCH_GATE+"').size() <= 1)) && "
              "(!variables.previousGated || variables.gated || request.userInfo.username in "+users+")",
              'ConfidentialStorageGateRejected')
        check("oldObject == null || ((variables.initdata == variables.previousInitdata && variables.targets == variables.previousTargets) || "
              "request.userInfo.username in "+users+")", 'ConfidentialStorageStagingRequiresAdministrator')
        check("variables.terminalJobCleanup || variables.terminalGarbageCollectorCleanup || (variables.gated && !variables.hasInitdata && variables.previousInitdata == '') || variables.approved",
              'ConfidentialStorageApprovalMissing')
        target = " + ',' + ".join("'/var/lib/kubelet/pods/' + object.metadata.uid + "+attestation.canonical('/volumes/kubernetes.io~csi/'+v['pvName']+'/mount') for v in config['storage']['volumes'])
        check("(variables.targets == '' && variables.gated && !variables.hasInitdata) || "
              "(has(object.metadata.uid) && variables.targets == ("+target+"))", 'ConfidentialStorageTargetRejected')
        if dynamic_bootstrap:
            check("variables.role != 'workload' || oldObject == null || "
                  "oldObject.spec.volumes["+str(index)+"].secret.secretName == variables.bootstrapName",
                  'ConfidentialBootstrapReferenceChanged')
        for role in storage_contract.ROLES:
            prefix = 'variables.role != '+attestation.canonical(role)+' || '
            locked = spec_rules(config['pods'][role]['spec'])
            if dynamic_bootstrap and role == 'workload':
                field = 'object.spec.volumes['+str(index)+'].secret.secretName'
                prototype = config['pods'][role]['spec']['volumes'][index]['secret']['secretName']
                exact = field+' == '+attestation.canonical(prototype)
                if locked.count(exact) != 1:
                    raise ValueError()
                locked[locked.index(exact)] = (
                    "((variables.gated && !variables.hasInitdata && variables.previousInitdata == '' && "+field+
                    ".matches('^os-sandbox-[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}-[a-f0-9]{12}$')) || "
                    "(variables.approved && "+field+" == params.data[variables.key+'bootstrapSecretName']))")
            for offset in range(0, len(locked), 32):
                check(prefix+'('+' && '.join(locked[offset:offset+32])+')', 'ConfidentialStoragePodChanged')
            annotations = config['pods'][role]['metadata']['annotations']
            for key,value in annotations.items():
                check(prefix+"(has(object.metadata.annotations) && "+attestation.canonical(key)+" in object.metadata.annotations && "
                      "object.metadata.annotations["+attestation.canonical(key)+"] == "+attestation.canonical(value)+")", 'ConfidentialStorageAnnotationChanged')
            required_scc = annotations['openshift.io/required-scc']
            check(prefix+"(!has(object.metadata.annotations) || !('openshift.io/scc' in object.metadata.annotations) || object.metadata.annotations['openshift.io/scc'] == "+attestation.canonical(required_scc)+")", 'ConfidentialStorageAnnotationChanged')
            allowed = attestation.canonical(list(annotations)+[ANNOTATION])
            check(prefix+"(!has(object.metadata.annotations) || object.metadata.annotations.all(k, "
                  "!k.startsWith('io.katacontainers.config.') || k in "+allowed+"))", 'ConfidentialStorageAnnotationChanged')
        policy = {'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingAdmissionPolicy','metadata':{'name':name},
            'spec':{'failurePolicy':'Fail','paramKind':{'apiVersion':'v1','kind':'ConfigMap'},
                'matchConstraints':{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':namespace}},
                    'matchPolicy':'Equivalent','objectSelector':{},
                    'resourceRules':[{'apiGroups':[''],'apiVersions':['v1'],'operations':['CREATE','UPDATE'],'resources':['pods'],'scope':'*'}]},
                'matchConditions':[{'name':'storage-contract','expression':scope(account)}],
                'variables':variables,'validations':rules}}
        binding = {'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingAdmissionPolicyBinding','metadata':{'name':name},
            'spec':{'policyName':name,'validationActions':['Deny'],'paramRef':{'name':authority['configMap']['name'],
                'namespace':namespace,'parameterNotFoundAction':'Deny'}}}
        return [policy,binding]
    except AdmissionError:
        raise
    except (ValueError,KeyError,TypeError,AttributeError,OSError):
        raise AdmissionError('ConfidentialStorageAdmissionRejected') from None


def typechecked(obj):
    """Require completed asynchronous checking for this exact generation."""
    meta=obj.get('metadata',{});status=obj.get('status',{})
    generation=meta.get('generation')
    # ApplyStatus can omit an empty typeChecking object after warnings clear.
    # The controller's matching observedGeneration is still required.
    checking=status.get('typeChecking',{})
    warnings=checking.get('expressionWarnings') if isinstance(checking,dict) else None
    return (type(generation) is int and generation>0
        and type(status.get('observedGeneration')) is int and status['observedGeneration']==generation
        and isinstance(checking,dict)
        and (warnings is None or isinstance(warnings,list) and not warnings))


def verify(config, read):
    """Check installed native enforcement before any helper launch mutation."""
    expected_policy, expected_binding = resources(config)
    base = '/apis/admissionregistration.k8s.io/v1/'
    references = [('validatingadmissionpolicies', expected_policy, 'policyUID'),
                  ('validatingadmissionpolicybindings', expected_binding, 'bindingUID')]
    def current(path):
        try:
            return read(path)
        except Exception:
            raise AdmissionError('ConfidentialStorageAdmissionUnavailable') from None
    try:
        for resource, expected, uid_field in references:
            actual = current(base + resource + '/' + expected['metadata']['name'])
            if expected['kind']=='ValidatingAdmissionPolicy' and not typechecked(actual):
                raise AdmissionError('ConfidentialStorageAdmissionUnqualified')
            if (actual['metadata'].get('name') != expected['metadata']['name']
                    or actual['metadata']['uid'] != config['admission'][uid_field] or actual['metadata'].get('deletionTimestamp')
                    or not storage_contract._equal(actual['spec'], expected['spec'])):
                raise ValueError()
        parent_name = 'saw-' + config['namespace']['name'] + '-runtime'
        parent = current(base + 'validatingadmissionpolicies/' + parent_name)
        binding = current(base + 'validatingadmissionpolicybindings/' + parent_name)
        if not typechecked(parent):
            raise AdmissionError('ConfidentialStorageAdmissionUnqualified')
        if (parent['metadata']['uid'] != config['admission']['parentPolicyUID'] or parent['metadata'].get('deletionTimestamp')
                or binding['metadata']['uid'] != config['admission']['parentBindingUID'] or binding['metadata'].get('deletionTimestamp')
                or attestation.digest(parent['spec']) != config['admission']['parentPolicySHA256']
                or attestation.digest(binding['spec']) != config['admission']['parentBindingSHA256']):
            raise ValueError()
        condition, = [v for v in parent['spec']['matchConditions'] if v['name'] == 'confidential-storage-contract']
        wanted = '!(' + scope(config['storage']['workspaceBinding']['serviceAccount']) + ')'
        if ' '.join(condition['expression'].split()) != ' '.join(wanted.split()):
            raise ValueError()
        selector = {'matchLabels':{'kubernetes.io/metadata.name':config['namespace']['name']}}
        if (parent['spec']['matchConstraints']['namespaceSelector'] != selector
                or parent['spec']['matchConstraints'].get('objectSelector',{}) != {}
                or binding['spec']['matchResources']['namespaceSelector'] != selector):
            raise ValueError()
        if (parent['spec']['failurePolicy'] != 'Fail' or binding['spec']['policyName'] != parent_name
                or binding['spec']['validationActions'] != ['Deny']):
            raise ValueError()
    except AdmissionError:
        raise
    except Exception:
        raise AdmissionError('ConfidentialStorageAdmissionChanged') from None
    return True


def all_resources(value):
    """Include Secret protection when the per-Pod bootstrap protocol is enabled."""
    config = storage_contract.validate(value)
    result = resources(config)
    if 'bootstrapBinding' in config:
        from . import bootstrap_binding
        result += bootstrap_binding.guard_resources(config)
    return result
