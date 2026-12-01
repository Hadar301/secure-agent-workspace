"""Administrator-reviewed sequential storage initialization. No API writes.

The cloud snapshot is an explicit administrator assertion, not an automatic
Azure query or hardware-attestation proof. The command checks its exact scope,
freshness and digest, then rechecks API cleanup before making a public patch.
"""
import copy
from datetime import datetime, timezone
import re
import uuid

from . import attestation as a

PREFIX='initialized.'
LEGACY_FIELDS={'version','boundarySHA256','bundleSHA256','initializerPodUID','jobUID',
        'initdataSHA256','requestSHA256','reviewSHA256','evidenceSHA256','completedAt',
        'namespaceUID','registration','slot'}
FIELDS=LEGACY_FIELDS|{'launchInputsSHA256','originBoundarySHA256'}
CAPTURE_FIELDS=FIELDS-{'evidenceSHA256','version'}
JOB_TRACKING_FINALIZER = 'batch.kubernetes.io/job-tracking'
COMPLETION_STATUS_ANNOTATIONS = (
    'k8s.ovn.org/pod-networks',
    'k8s.v1.cni.cncf.io/network-status',
)
MAX_COMPLETION_CANDIDATES = 64


class LifecycleError(ValueError):
    """Fixed public reasons only."""


def _uid(value):
    if not isinstance(value,str) or str(uuid.UUID(value))!=value or uuid.UUID(value).int==0: raise ValueError()


def _time(value):
    return datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def receipt(data,authority,boundary):
    """Validate the optional flat record inside the existing public authority."""
    try:
        values={key[len(PREFIX):]:value for key,value in data.items() if key.startswith(PREFIX)}
        if not values:return None
        expected=LEGACY_FIELDS if values.get('version')=='1' else FIELDS if values.get('version')=='2' else set()
        if not expected or set(values)!=expected or any(not isinstance(v,str) for v in values.values()):raise ValueError()
        if (values['boundarySHA256']!=boundary
                or any(values[k]!=authority[k] for k in ('registration','slot'))
                or values['namespaceUID']!=authority['namespace']['uid']):raise ValueError()
        for key in ('namespaceUID','initializerPodUID','jobUID'):_uid(values[key])
        for key in {'boundarySHA256','bundleSHA256','initdataSHA256','requestSHA256','reviewSHA256','evidenceSHA256','launchInputsSHA256','originBoundarySHA256'} & set(values):
            if not a.SHA.fullmatch(values[key]):raise ValueError()
        _time(values['completedAt'])
        return values
    except Exception:
        raise LifecycleError('ConfidentialInitializationReceiptRejected') from None


def _completion_matches_approval(pod, expected_sha256):
    """Recover the exact launch hash after bounded terminal bookkeeping.

    Only completion capture calls this function. Launch hashes and their
    staging/release checks keep every annotation and finalizer unchanged.
    """
    from . import launch_approval
    if launch_approval.pod_digest(pod) == expected_sha256:
        return True
    metadata = pod['metadata']
    finalizers = metadata.get('finalizers', [])
    if (not isinstance(finalizers, list)
            or any(not isinstance(value, str) for value in finalizers)
            or len(finalizers) != len(set(finalizers))):
        return False
    annotations = metadata.get('annotations', {})
    keys = [key for key in COMPLETION_STATUS_ANNOTATIONS if key in annotations]
    variants = 1 if JOB_TRACKING_FINALIZER in finalizers else len(finalizers) + 2
    if variants * (1 << len(keys)) > MAX_COMPLETION_CANDIDATES:
        return False
    finalizer_variants = [None]
    if JOB_TRACKING_FINALIZER not in finalizers:
        finalizer_variants += [finalizers[:index] + [JOB_TRACKING_FINALIZER] + finalizers[index:]
                               for index in range(len(finalizers) + 1)]
    for mask in range(1 << len(keys)):
        for finalizer_list in finalizer_variants:
            candidate = {**pod, 'metadata': copy.deepcopy(metadata)}
            if finalizer_list is not None:
                candidate['metadata']['finalizers'] = finalizer_list
            for index, key in enumerate(keys):
                if mask & (1 << index):
                    del candidate['metadata']['annotations'][key]
            if launch_approval.pod_digest(candidate) == expected_sha256:
                return True
    return False


def capture(pod,config,read):
    """Capture a completed, previously approved initializer before cleanup."""
    from . import storage_contract,launch_authority
    config=storage_contract.validate(config)
    try:
        if config.get('lifecycle')!={'mode':'administrator-sequential'}:raise ValueError()
        authority=config['authority'];boundary=a.digest(config);meta=pod['metadata'];uid=meta['uid']
        obj=read('/api/v1/namespaces/'+config['namespace']['name']+'/configmaps/'+authority['configMap']['name'])
        entries=launch_authority._entries(obj,authority,boundary)
        entry=entries[uid]
        if (entry['role']!='initializer' or entry['podName']!=meta['name'] or meta.get('deletionTimestamp')
                or pod['status']['phase']!='Succeeded' or meta['namespace']!=config['namespace']['name']
                or pod['spec'].get('nodeName')!=config['transportNode']['name']
                or pod['spec'].get('schedulingGates') not in (None,[])):raise ValueError()
        status,=pod['status']['containerStatuses']
        ended=status['state']['terminated']
        if status['name']!='initializer' or type(ended['exitCode']) is not int or ended['exitCode']!=0:raise ValueError()
        completed=ended['finishedAt'];_time(completed)
        owner,=meta['ownerReferences']
        if owner['kind']!='Job' or owner['apiVersion']!='batch/v1':raise ValueError()
        job=read('/apis/batch/v1/namespaces/'+meta['namespace']+'/jobs/'+owner['name'])
        if (job['metadata']['uid']!=owner['uid'] or job['metadata'].get('deletionTimestamp')
                or not any(c.get('type')=='Complete' and c.get('status')=='True' for c in job['status']['conditions'])):raise ValueError()
        restored=copy.deepcopy(pod);restored['spec'].pop('nodeName',None)
        restored['spec']['schedulingGates']=copy.deepcopy(config['pods']['initializer']['spec']['schedulingGates'])
        if not _completion_matches_approval(restored,entry['podSHA256']):raise ValueError()
        return {'boundarySHA256':boundary,'originBoundarySHA256':boundary,
            'launchInputsSHA256':storage_contract.launch_inputs_digest(config),'bundleSHA256':a.digest(config['bundle']),
            'initializerPodUID':uid,'jobUID':owner['uid'],'completedAt':completed,
            'namespaceUID':config['namespace']['uid'],'registration':authority['registration'],'slot':authority['slot'],
            **{key:entry[key] for key in ('initdataSHA256','requestSHA256','reviewSHA256')}}
    except Exception:
        raise LifecycleError('ConfidentialInitializerCompletionRejected') from None


def _inventory(read,path):
    result=read(path)
    if result.get('metadata',{}).get('continue') or not isinstance(result.get('items'),list):raise ValueError()
    return result['items']


def _verify_cloud_cleanup(config,cloud):
    """Check the named administrator's scoped, complete public cloud snapshot."""
    if set(cloud) not in ({'vm','virtualMachines','disks'},{'removedVMs','virtualMachines','disks'}):raise ValueError()
    removed=[cloud['vm']] if 'vm' in cloud else cloud['removedVMs']
    inventory=cloud['virtualMachines']
    if (not isinstance(removed,list) or len(removed)>1024 or set(inventory)!={'items'}
            or not isinstance(inventory['items'],list) or len(inventory['items'])>1024):raise ValueError()
    disk_ids={v['volumeID'] for v in config['storage']['volumes']}
    group=next(iter(disk_ids)).rsplit('/providers/',1)[0]
    seen_ids=set();seen_uids=set()
    for vm in removed:
        if set(vm)!={'id','vmId'}:raise ValueError()
        _uid(vm['vmId'])
        if (not isinstance(vm['id'],str)
                or not re.fullmatch(re.escape(group)+r'/providers/Microsoft\.Compute/virtualMachines/[A-Za-z0-9_.-]{1,64}',vm['id'])
                or vm['id'].casefold() in seen_ids or vm['vmId'] in seen_uids):raise ValueError()
        seen_ids.add(vm['id'].casefold());seen_uids.add(vm['vmId'])
    for actual in inventory['items']:
        if set(actual)!={'id','vmId'} or not all(isinstance(v,str) for v in actual.values()):raise ValueError()
        if actual['id'].casefold() in seen_ids or actual['vmId'] in seen_uids:
            raise LifecycleError('ConfidentialInitializerVMStillPresent')
    disks=cloud['disks']
    if not isinstance(disks,list) or len(disks)!=3 or {v['id'] for v in disks}!=disk_ids:raise ValueError()
    for disk in disks:
        if (set(disk)!={'id','managedBy','managedByExtended','diskState'} or disk['managedBy'] is not None
                or disk['managedByExtended']!=[] or disk['diskState']!='Unattached'):
            raise LifecycleError('ConfidentialStorageCloudAttachmentPresent')


def approve_patch(obj,config,evidence,approved_sha256,read,*,now=None):
    """Check a named administrator's fresh cleanup review and prepare a patch.

    Callers must check the administrator identity, server-preview this patch,
    repeat all checks, and use the returned UID/resourceVersion preconditions.
    """
    from . import storage_contract,storage_approval,storage_admission,bootstrap_binding,launch_authority
    config=storage_contract.validate(config)
    try:
        boundary=a.digest(config);authority=config['authority']
        if config.get('lifecycle')!={'mode':'administrator-sequential'}:raise ValueError()
        if (not isinstance(evidence,dict) or set(evidence)!={'schemaVersion','completion','cloud','checkedAt','expiresAt','checks'}
                or type(evidence['schemaVersion']) is not int or evidence['schemaVersion']!=1
                or not isinstance(approved_sha256,str) or not a.SHA.fullmatch(approved_sha256)
                or a.digest(evidence)!=approved_sha256):raise ValueError()
        checked,expires=_time(evidence['checkedAt']),_time(evidence['expiresAt'])
        current=now or datetime.now(timezone.utc)
        if not checked<=current<expires or (expires-checked).total_seconds()>600:raise ValueError()
        checks=evidence['checks']
        if (set(checks)!={'attestedInitializer','successfulCompletion','cloudVMRemoved','cloudDisksDetached','previousInstanceRevoked'}
                or any(value is not True for value in checks.values())):raise ValueError()
        completion=evidence['completion']
        values={'version':'2',**completion,'evidenceSHA256':approved_sha256}
        data={PREFIX+k:v for k,v in values.items()}
        if (set(completion)!=CAPTURE_FIELDS or receipt(data,authority,boundary)!=values
                or completion['bundleSHA256']!=a.digest(config['bundle'])
                or completion['originBoundarySHA256']!=boundary
                or completion['launchInputsSHA256']!=storage_contract.launch_inputs_digest(config)
                or _time(completion['completedAt'])>checked):raise ValueError()
        entries=launch_authority._entries(obj,authority,boundary)
        if any(v['role'] in {'initializer','workload'} for v in entries.values()):
            raise LifecycleError('ConfidentialPreviousInstanceApprovalPresent')
        old=receipt(obj.get('data',{}),authority,boundary)
        if old is not None:
            if old==values:return []
            raise LifecycleError('ConfidentialInitializationReceiptConflict')
        namespace=config['namespace']['name'];claims={v['claimName'] for v in config['storage']['volumes']}
        for pod in _inventory(read,'/api/v1/namespaces/'+namespace+'/pods'):
            uses=any(v.get('persistentVolumeClaim',{}).get('claimName') in claims for v in pod.get('spec',{}).get('volumes',[]))
            held=(not pod.get('spec',{}).get('nodeName') and {'name':a.MANUAL_LAUNCH_GATE} in pod.get('spec',{}).get('schedulingGates',[]))
            if pod['metadata']['uid']==completion['initializerPodUID'] or (uses and not held):
                raise LifecycleError('ConfidentialStorageStillInUse')
        if any(j['metadata']['uid']==completion['jobUID'] for j in _inventory(read,'/apis/batch/v1/namespaces/'+namespace+'/jobs')):
            raise LifecycleError('ConfidentialInitializerJobStillPresent')
        probe=copy.deepcopy(config['pods']['initializer']);probe['metadata']['uid']=completion['initializerPodUID']
        probe['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]=storage_approval.target_paths(probe,config['storage'])
        storage_approval.verify(probe,storage_contract.snapshot(config,'initializer'),read)
        storage_admission.verify(config,read)
        if 'bootstrapBinding' in config:bootstrap_binding.verify_guard(config,read)
        if set(evidence['cloud'])!={'vm','virtualMachines','disks'}:raise ValueError()
        _verify_cloud_cleanup(config,evidence['cloud'])
        if (now or datetime.now(timezone.utc))>=expires:raise ValueError()
        candidate={**obj,'data':{**obj.get('data',{}),**data}}
        launch_authority._entries(candidate,authority,boundary)
        return launch_authority._patch(obj,candidate['data'])
    except LifecycleError:raise
    except Exception:
        raise LifecycleError('ConfidentialInitializationApprovalRejected') from None


def verify(config,read):
    """Require the already reviewed record before a workload's launch checks."""
    from . import launch_authority,storage_contract
    try:
        authority=config['authority'];boundary=a.digest(config)
        obj=read('/api/v1/namespaces/'+config['namespace']['name']+'/configmaps/'+authority['configMap']['name'])
        launch_authority._entries(obj,authority,boundary)
        value=receipt(obj.get('data',{}),authority,boundary)
        if value is None:raise LifecycleError('ConfidentialInitializationRequired')
        if (value['bundleSHA256']!=a.digest(config['bundle'])
                or value['version']=='2' and value['launchInputsSHA256']!=storage_contract.launch_inputs_digest(config)):raise ValueError()
        return a.digest(value)
    except LifecycleError:raise
    except Exception:
        raise LifecycleError('ConfidentialInitializationReceiptRejected') from None


def verify_revocation(config,pod_uid,entry_sha256,evidence,approved_sha256,read,*,now=None):
    """Require a fresh review of loaded revocation before public removal.

    This checks a revocation-only snapshot. It cannot become a launch approval
    or replace the immutable enrollment snapshots used for create/start.
    """
    from . import storage_contract,launch_authority,launch_approval
    config=storage_contract.validate(config)
    try:
        if (set(evidence)!={'schemaVersion','boundarySHA256','podUID','entrySHA256','checkedAt','expiresAt','checks','references'}
                or type(evidence['schemaVersion']) is not int or evidence['schemaVersion']!=1
                or a.digest(evidence)!=approved_sha256 or not a.SHA.fullmatch(approved_sha256)
                or evidence['boundarySHA256']!=a.digest(config) or evidence['podUID']!=pod_uid
                or evidence['entrySHA256']!=entry_sha256):raise ValueError()
        checked,expires=_time(evidence['checkedAt']),_time(evidence['expiresAt'])
        if not checked<=(now or datetime.now(timezone.utc))<expires or (expires-checked).total_seconds()>600:raise ValueError()
        if (set(evidence['checks'])!={'trusteeAccessRevoked','trusteeLoadedHashesMatch'}
                or any(v is not True for v in evidence['checks'].values())):raise ValueError()
        authority=config['authority']
        obj=read('/api/v1/namespaces/'+config['namespace']['name']+'/configmaps/'+authority['configMap']['name'])
        entries=launch_authority._entries(obj,authority,a.digest(config))
        if pod_uid not in entries or a.digest(entries[pod_uid])!=entry_sha256:raise ValueError()
        for key,reference in evidence['references'].items():
            expected=config['attestation']['references'][key]
            if any(reference[field]!=expected[field] for field in ('path','uid')):raise ValueError()
        launch_approval._references(read,evidence['references'])
        if (now or datetime.now(timezone.utc))>=expires:raise ValueError()
        return approved_sha256
    except Exception:
        raise LifecycleError('ConfidentialInstanceRevocationReviewRejected') from None


def verify_retirement(config,read):
    """A controller can stop only after the administrator removes approvals."""
    from . import launch_authority
    try:
        authority=config['authority']
        obj=read('/api/v1/namespaces/'+config['namespace']['name']+'/configmaps/'+authority['configMap']['name'])
        if launch_authority._entries(obj,authority,a.digest(config)):
            raise LifecycleError('ConfidentialInstanceRevocationRequired')
    except LifecycleError:raise
    except Exception:
        raise LifecycleError('ConfidentialInitializationReceiptRejected') from None


def transition_patch(obj,previous,next_config,evidence,approved_sha256,read,*,now=None):
    """Prepare an administrator-only snapshot update; never approve a Pod.

    The CLI must preview on the server, repeat every read, then patch with the
    returned UID/resourceVersion tests. This function performs no API writes.
    """
    from . import storage_contract,launch_authority
    try:
        previous=storage_contract.validate(previous);next_config=storage_contract.validate(next_config)
        old_boundary=a.digest(previous);new_boundary=a.digest(next_config)
        launch_inputs=storage_contract.launch_inputs_digest(previous)
        if (old_boundary==new_boundary or launch_inputs!=storage_contract.launch_inputs_digest(next_config)
                or previous.get('lifecycle')!={'mode':'administrator-sequential'}):raise ValueError()
        authority=previous['authority']
        entries=launch_authority._entries(obj,authority,old_boundary)
        if any(obj.get('data',{}).get(k)!=v for k,v in launch_authority._headers(authority,old_boundary).items()):raise ValueError()
        if entries:raise LifecycleError('ConfidentialPreviousInstanceApprovalPresent')
        old_record=receipt(obj.get('data',{}),authority,old_boundary)
        if (not isinstance(evidence,dict) or set(evidence)!={'schemaVersion','previousBoundarySHA256','nextBoundarySHA256',
                'launchInputsSHA256','initializationSHA256','checkedAt','expiresAt','checks','cloud'}
                or type(evidence['schemaVersion']) is not int or evidence['schemaVersion']!=1
                or not isinstance(approved_sha256,str) or not a.SHA.fullmatch(approved_sha256)
                or a.digest(evidence)!=approved_sha256 or evidence['previousBoundarySHA256']!=old_boundary
                or evidence['nextBoundarySHA256']!=new_boundary or evidence['launchInputsSHA256']!=launch_inputs
                or evidence['initializationSHA256']!=a.digest(old_record)):raise ValueError()
        checked,expires=_time(evidence['checkedAt']),_time(evidence['expiresAt'])
        if not checked<=(now or datetime.now(timezone.utc))<expires or (expires-checked).total_seconds()>600:raise ValueError()
        checks=evidence['checks']
        if (set(checks)!={'immutableInputsReviewed','allWorkspaceVMsRemoved','cloudInventoryComplete','trusteeLoadedHashesMatch'}
                or any(v is not True for v in checks.values())):raise ValueError()
        namespace=next_config['namespace']['name'];claims={v['claimName'] for v in next_config['storage']['volumes']}
        def relevant(meta,spec):
            return (meta.get('labels',{}).get('openshell.ai/boundary-role') in launch_authority.ROLES
                or spec.get('runtimeClassName')==next_config['runtimeClass']['name']
                or spec.get('serviceAccountName')==next_config['storage']['workspaceBinding']['serviceAccount']
                or any(v.get('persistentVolumeClaim',{}).get('claimName') in claims for v in spec.get('volumes',[])))
        for pod in _inventory(read,'/api/v1/namespaces/'+namespace+'/pods'):
            meta=pod['metadata'];spec=pod['spec']
            if not relevant(meta,spec):continue
            _uid(meta['uid'])
            if (meta.get('namespace')!=namespace or meta.get('deletionTimestamp') or spec.get('nodeName')
                    or pod.get('status',{}).get('phase') not in (None,'Pending')
                    or a.ANNOTATION in meta.get('annotations',{})
                    or {'name':a.MANUAL_LAUNCH_GATE} not in spec.get('schedulingGates',[])):
                raise LifecycleError('ConfidentialTransitionPodNotInert')
        for job in _inventory(read,'/apis/batch/v1/namespaces/'+namespace+'/jobs'):
            template=job['spec']['template']
            if relevant(template.get('metadata',{}),template['spec']):
                raise LifecycleError('ConfidentialInitializerJobStillPresent')
        if set(evidence['cloud'])!={'removedVMs','virtualMachines','disks'}:raise ValueError()
        _verify_cloud_cleanup(next_config,evidence['cloud'])
        # A local preview identity checks the complete current runtime/storage
        # boundary. It grants no real Pod an approval or storage record.
        probe=copy.deepcopy(next_config['pods']['initializer'])
        probe['metadata']['uid']='00000000-0000-4000-8000-000000000001'
        from . import storage_approval
        probe['metadata']['annotations'][storage_approval.TARGET_PATH_ANNOTATION]=storage_approval.target_paths(probe,next_config['storage'])
        storage_contract.verify(probe,next_config,read)
        a.verify_inert_platform({'attestation':next_config['attestation']},read,'kata')
        data=launch_authority._headers(authority,new_boundary)
        if old_record is not None:
            if (old_record['bundleSHA256']!=a.digest(next_config['bundle'])
                    or old_record['version']=='2' and old_record['launchInputsSHA256']!=launch_inputs):raise ValueError()
            carried={**old_record,'version':'2','boundarySHA256':new_boundary,'launchInputsSHA256':launch_inputs,
                     'originBoundarySHA256':old_record.get('originBoundarySHA256',old_boundary)}
            data.update({PREFIX+k:v for k,v in carried.items()})
        candidate={**obj,'data':data}
        launch_authority._entries(candidate,authority,new_boundary)
        if (now or datetime.now(timezone.utc))>=expires:raise ValueError()
        return launch_authority._patch(obj,data)
    except LifecycleError:raise
    except Exception:
        raise LifecycleError('ConfidentialApprovalTransitionRejected') from None
