"""Prepare experimental storage policy only with the pinned vendor generator.

The runner mounts public input in a fresh directory. It mounts no kubeconfig,
registry credential or provider material. Preparation does not qualify a guest
or approve a measurement. Ordinary schema-2 compilation remains separate.
"""
import base64
import copy
import gzip
import io
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

import yaml

from . import attestation as a

GENERATOR_IMAGE = 'quay.io/openshift_sandboxed_containers/coco-tools@sha256:ad6e652427ca263faf7e1ab089871c35bf62f8822b817db6ffc5a19d2acfbefb'
RULES_SHA256 = '1a755a5cf6cc6433ee79093a9cb48aff74a03dcf6e907da0157ea2860e32754d'
SETTINGS_SHA256 = 'c542084030cab02298e56dff6f2e070827b519361cdfff1cdc0e5e0e52bdd887'


class PolicyError(ValueError):
    """Fixed reasons only. Never include a tool request or command stderr."""


def assets():
    """Load the exact vendor assets and apply the one reviewed lab setting."""
    try:
        directory=Path(__file__).with_name('policy_assets')
        rules=(directory/'rules.rego').read_bytes()
        settings=(directory/'vendor-settings.json').read_bytes()
        if hashlib.sha256(rules).hexdigest()!=RULES_SHA256 or hashlib.sha256(settings).hexdigest()!=SETTINGS_SHA256:
            raise ValueError()
        value=json.loads(settings)
        if value['request_defaults']['CloseStdinRequest'] is not False:
            raise ValueError()
        value['request_defaults']['CloseStdinRequest']=True
        return rules,a.canonical(value).encode()+b'\n'
    except Exception:
        raise PolicyError('ConfidentialStoragePolicyAssetsRejected') from None


def _output_document(path, document, policy):
    """Accept only the generator's policy annotation in its scratch YAML."""
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 2*1024*1024:
        raise ValueError()
    result=yaml.safe_load(path.read_bytes())
    annotations=result['metadata']['annotations']
    encoded=annotations.pop(a.ANNOTATION)
    if not isinstance(encoded,str) or len(encoded)>1024*1024:
        raise ValueError()
    compressed=base64.b64decode(encoded,validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024:
        raise ValueError()
    init=tomllib.loads(raw.decode())
    if (set(init)!={'version','algorithm','data'} or init['version']!='0.1.0'
            or init['algorithm']!='sha256' or init['data']!={'policy.rego':policy}):
        raise ValueError()
    if not annotations and 'annotations' not in document.get('metadata',{}):
        result['metadata'].pop('annotations')
    if a.canonical(result)!=a.canonical(document):
        raise ValueError()


def run_generator(document):
    """Run the pinned image; accept no externally supplied generated policy."""
    try:
        if a.ANNOTATION in document.get('metadata',{}).get('annotations',{}):
            raise PolicyError('ConfidentialStoragePolicyInputRejected')
        rules,settings=assets()
        with tempfile.TemporaryDirectory(prefix='saw-storage-policy-') as temporary:
            directory=Path(temporary)
            inputs={'pod.yaml':yaml.safe_dump(document,sort_keys=False).encode(),
                    'rules.rego':rules,'settings.json':settings}
            for name,value in inputs.items():(directory/name).write_bytes(value)
            command=['podman','run','--rm','--pull=never','--platform','linux/amd64',
                '--security-opt','label=disable','--security-opt','no-new-privileges',
                '--cap-drop=ALL','--read-only','--tmpfs','/tmp:rw,nosuid,nodev',
                '--entrypoint','genpolicy','--volume',str(directory)+':/work:rw','--workdir','/work',
                GENERATOR_IMAGE,'-y','pod.yaml','-p','rules.rego','-j','settings.json','--raw-out','--use-cached-files']
            result=subprocess.run(command,capture_output=True,text=True,timeout=240)
            if result.returncode:
                raise PolicyError('ConfidentialStoragePolicyGeneratorFailed')
            if not result.stdout or len(result.stdout.encode())>512*1024:
                raise PolicyError('ConfidentialStoragePolicyOutputRejected')
            try:
                for name in ('rules.rego','settings.json'):
                    path=directory/name
                    if path.is_symlink() or path.read_bytes()!=inputs[name]:
                        raise ValueError()
                _output_document(directory/'pod.yaml',document,result.stdout)
            except Exception:
                raise PolicyError('ConfidentialStoragePolicyInputChanged') from None
            return result.stdout
    except PolicyError:
        raise
    except subprocess.TimeoutExpired:
        raise PolicyError('ConfidentialStoragePolicyGeneratorTimedOut') from None
    except Exception:
        raise PolicyError('ConfidentialStoragePolicyGeneratorUnavailable') from None


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError()
        result[key]=value
    return result


# Public source used by OSC 1.13's deployed Azure user-data renderer.
AZURE_USERDATA_SOURCE = '1aec1b36f2fa5120376c78d4f53bb299152aa029'
AZURE_USERDATA_LIMIT = 64 * 1024
AZURE_PULL_AUTH_LIMIT = 12288
# Current ARO canary ceilings. These are explicit review inputs, not proof
# that every platform forwarder stays within these lengths.
AZURE_USERDATA_FORWARDER_MAX_BYTES = 3584
AZURE_USERDATA_FORWARDER_MAX_LINES = 64


def azure_userdata_budget(encoded, *, forwarder_bytes, forwarder_lines):
    """Bound the complete vendor payload without reading private values.

    The caller must prove that the forwarder length bounds cover its pinned
    platform. This calculation does not verify those bounds or grant launch.
    Reserve the largest included, compact JSON auth file and the optional
    scratch marker. Assume no content ends in a newline, the larger form.
    """
    try:
        from . import launch_approval
        digest=launch_approval.initdata_sha256(encoded)
        if (type(forwarder_bytes) is not int or type(forwarder_lines) is not int
                or not 1 <= forwarder_lines <= forwarder_bytes <= 1024*1024):
            raise ValueError()
        entries=[('/run/peerpod/apf.json',forwarder_bytes,forwarder_lines),
                 ('/run/peerpod/auth.json',AZURE_PULL_AUTH_LIMIT,1),
                 ('/run/peerpod/initdata',len(encoded.encode('ascii')),1),
                 ('/run/peerpod/scratch-space.marker',0,0)]
        total=len('#cloud-config\n\nwrite_files:')+1
        for path,size,lines in entries:
            total+=len('\n  - path: '+path)
            if size:
                total+=len('\n    content: |')+size+6*lines+1
        encoded_size=4*((total+2)//3)
        if encoded_size>AZURE_USERDATA_LIMIT:
            raise PolicyError('ConfidentialAzureUserDataTooLarge')
        return {'schemaVersion':1,'provider':'azure','sourceRevision':AZURE_USERDATA_SOURCE,
            'calculation':'conservative-upper-bound','initdataSHA256':digest,
            'initdataAnnotationBytes':len(encoded),'forwarderBytesMax':forwarder_bytes,
            'forwarderLinesMax':forwarder_lines,'pullAuthBytesMax':AZURE_PULL_AUTH_LIMIT,
            'cloudConfigBytesMax':total,'base64UserDataBytesMax':encoded_size,
            'limitBytes':AZURE_USERDATA_LIMIT,'platformBoundsVerified':False,
            'launchApprovalGranted':False}
    except PolicyError:raise
    except Exception:
        raise PolicyError('ConfidentialAzureUserDataBudgetRejected') from None

def _compact_policy_data(value):
    """Change only JSON key order to keep repeated OCI data near in gzip.

    Keep the full generator snapshot and every runtime field. This format is
    for the guest transport only; hashes still use the canonical JSON helper.
    """
    ordered=json.loads(a.canonical(value))
    source=ordered['saw_crio_source']
    source={'containers':source['containers'],**{k:v for k,v in source.items() if k!='containers'}}
    transport={'containers':ordered['containers'],'saw_crio_source':source}
    transport.update({k:v for k,v in ordered.items() if k not in transport})
    return json.dumps(transport,separators=(',',':'),ensure_ascii=True)


def _compile(pod, document, config, generated, runtime_profile):
    """Internal adapter. Only prepare() can obtain its trusted tool output."""
    from . import crio_policy, storage_runtime_policy as adapter, storage_contract
    try:
        if not isinstance(generated,str) or len(generated.encode())>512*1024 or a.IDENTITY_MARKER in generated:
            raise ValueError()
        matches=list(a.POLICY_DATA.finditer(generated))
        if len(matches)!=1: raise ValueError()
        prefix=generated[:matches[0].start()].rstrip()
        if hashlib.sha256(prefix.encode()).hexdigest()!=a.GENPOLICY_RULES_SHA256: raise ValueError()
        data=json.loads(generated[matches[0].end()-1:],object_pairs_hook=_unique)
        if (set(data)!=set(adapter.FIXED_DATA)|{'containers'}
                or any(a.digest(data[k])!=v for k,v in adapter.FIXED_DATA.items())): raise ValueError()
        declared={c['name']:c for c in document['spec']['containers']+document['spec']['initContainers']}
        actual={}; pauses=[]
        for container in data['containers']:
            if (set(container)!={'OCI','devices','exec_commands','runtime_anno_patterns','sandbox_pidns','storages'}
                    or container['devices'] or container['exec_commands'] or container['sandbox_pidns'] is not False): raise ValueError()
            oci=container['OCI']; annotations=oci['Annotations']
            if annotations['io.kubernetes.cri.container-type']=='sandbox': pauses.append(container); continue
            name=annotations['io.kubernetes.cri.container-name']
            if name in actual: raise ValueError()
            actual[name]=container
        if len(pauses)!=1 or data['containers'][0] is not pauses[0] or set(actual)!=set(declared): raise ValueError()
        roles={}
        defaults={'/proc','/dev','/dev/pts','/dev/shm','/dev/mqueue','/sys','/sys/fs/cgroup',
                  '/etc/hosts','/dev/termination-log','/etc/hostname','/etc/resolv.conf',
                  '/var/run/secrets/kubernetes.io/serviceaccount','/var/run/secrets/azure/tokens'}
        for name,spec in declared.items():
            oci=actual[name]['OCI']; process=oci['Process']; sc=spec['securityContext']
            privileged=sc['privileged']; uid=sc['runAsUser']; gid=sc['runAsGroup']
            groups=sorted({gid,document['spec']['securityContext']['fsGroup']})
            user=process['User']
            if (set(user)!={'UID','GID','AdditionalGids','Username'}
                    or type(user['UID']) is not int or user['UID']!=uid
                    or type(user['GID']) is not int or user['GID']!=gid or user['Username']!=''
                    or any(type(x) is not int for x in user['AdditionalGids'])
                    or user['AdditionalGids'] not in [groups,sorted(set(groups+[0]))]): raise ValueError()
            user['AdditionalGids']=groups
            caps={k:['$(privileged_caps)'] if privileged and k in {'Bounding','Effective','Permitted'} else []
                  for k in ('Ambient','Bounding','Effective','Inheritable','Permitted')}
            if (process['Args']!=spec['command']+spec.get('args',[])
                    or process['Capabilities']!=caps or process['Terminal'] is not False
                    or process['NoNewPrivileges'] is not (not privileged)
                    or oci['Root']!={'Path':'$(root_path)','Readonly':sc['readOnlyRootFilesystem']}
                    or oci['Annotations']['io.kubernetes.cri.image-name']!=spec['image']
                    or oci['Annotations']['io.kubernetes.cri.sandbox-namespace']!=pod['metadata']['namespace']
                    or oci['Linux']['Devices']): raise ValueError()
            env=process['Env']
            if len({v.split('=',1)[0] for v in env})!=len(env): raise ValueError()
            for entry in spec.get('env',[]):
                if env.count(entry['name']+'='+entry['value'])!=1: raise ValueError()
            mounts=oci['Mounts']; destinations=[v['destination'] for v in mounts]
            requested={v['mountPath'] for v in spec.get('volumeMounts',[])}
            allowed_defaults=defaults|({storage_contract.HELPER_TERMINATION_PATH}
                if name=='azure-disk-helper' else set())
            if (len(set(destinations))!=len(destinations) or not requested.issubset(destinations)
                    or set(destinations)-requested-allowed_defaults): raise ValueError()
            if name=='azure-disk-helper' and spec.get('terminationMessagePath')==storage_contract.HELPER_TERMINATION_PATH:
                termination,=[v for v in mounts if v['destination']==storage_contract.HELPER_TERMINATION_PATH]
                expected={'destination':storage_contract.HELPER_TERMINATION_PATH,
                    'source':'$(sfprefix)'+storage_contract.HELPER_TERMINATION_PATH.rsplit('/',1)[-1]+'$',
                    'type_':'bind','options':['rbind','rprivate','rw']}
                if termination!=expected: raise ValueError()
                # CRI-O adds this exact option to the runtime mount. Keep the
                # measured path fixed, but make the guest policy match OCI.
                termination['options']=['rbind','rprivate','rw','bind']
            if privileged and name!='azure-disk-helper': raise ValueError()
            roles[name]={'uid':uid,'noNewPrivileges':not privileged,
                'rootfsPropagation':'rshared' if name=='azure-disk-helper' else
                    'rslave' if any(m.get('mountPropagation')=='HostToContainer' for m in spec.get('volumeMounts',[])) else ''}
        # The trusted generator emits rw for PVCs. Tighten it to each checked
        # VolumeMount before adapting the known CRI-O representation.
        volumes={v['name']:v for v in document['spec']['volumes']}
        direct={}; claims={v['claimName']:v for v in config['storage']['volumes']}
        for name,spec in declared.items():
            for mount in spec.get('volumeMounts',[]):
                volume=volumes[mount['name']]
                if 'persistentVolumeClaim' not in volume: continue
                entry=claims[volume['persistentVolumeClaim']['claimName']]
                found,=[v for v in actual[name]['OCI']['Mounts'] if v['destination']==mount['mountPath']]
                if found!={'destination':mount['mountPath'],'source':'$(sfprefix)'+mount['mountPath'].rsplit('/',1)[-1]+'$',
                           'type_':'bind','options':['rbind','rprivate','rw']}: raise ValueError()
                mode='ro' if mount.get('readOnly',False) else 'rw'
                found['options']=['rbind','rprivate',mode]
                direct.setdefault(name,[]).append((mount['mountPath'],entry['pvName'],mode))
        data['saw_identity']=a.IDENTITY_MARKER
        template=prefix+'\n\npolicy_data := '+a.canonical(data).replace(json.dumps(a.IDENTITY_MARKER),a.IDENTITY_MARKER)+'\n'
        converted=crio_policy.compile_policy(pod,template,runtime_profile)
        rules,encoded=converted.split('\n\npolicy_data := ',1)
        rules=adapter.extend_rules(rules,'saw_storage')
        result=json.loads(encoded.replace(a.IDENTITY_MARKER,'null'),object_pairs_hook=_unique)
        result['saw_storage']={'podUID':pod['metadata']['uid'],'roles':roles,
                              'launchInputsSHA256':storage_contract.launch_inputs_digest(config),'directMounts':{}}
        mapped={c['OCI']['Annotations'].get('io.kubernetes.cri.container-name'):c for c in result['containers']}
        for name,entries in direct.items():
            targets=[]
            for destination,pv,mode in entries:
                mount,=[v for v in mapped[name]['OCI']['Mounts'] if v['destination']==destination]
                if mount['options']!=['rbind','rprivate',mode,'bind']: raise ValueError()
                mount['options']=['rbind','rslave',mode,'bind']
                mount['source']='/var/lib/kubelet/pods/'+pod['metadata']['uid']+'/volumes/kubernetes.io~csi/'+pv+'/mount'
                targets.append(copy.deepcopy(mount))
            result['saw_storage']['directMounts'][name]=targets
        root,=[v for v in mapped['azure-disk-helper']['OCI']['Mounts'] if v['destination']=='/var/lib/kubelet']
        if root['options']!=['rbind','rshared','rw','bind']: raise ValueError()
        root['source']='/var/lib/kubelet'
        result['saw_storage']['directMounts']['azure-disk-helper']=[copy.deepcopy(root)]
        adapter.adapt_local_volumes(result,document['spec']['securityContext']['fsGroup'],{
            'azure-disk-helper':{'/csi':'socket','/tmp':'tmp'},'volume-wrapper':{'/csi':'socket'}})
        result['saw_identity']=a.IDENTITY_MARKER
        return rules+'\n\npolicy_data := '+_compact_policy_data(result).replace(json.dumps(a.IDENTITY_MARKER),a.IDENTITY_MARKER)+'\n'
    except Exception:
        raise PolicyError('ConfidentialStoragePolicyOutputRejected') from None


def prepare(pod, config, read, runtime_profile):
    """Read only. Produce an unqualified policy for the exact reserved Pod."""
    from . import storage_contract, crio_policy
    config=storage_contract.validate(config)
    runtime_profile=crio_policy.profile(runtime_profile)
    document,request=storage_contract.generator_input(pod,config,read)
    generated=run_generator(document)
    # Generation can take minutes. Recheck the actual Pod and all dependencies.
    current=read('/api/v1/namespaces/'+pod['metadata']['namespace']+'/pods/'+pod['metadata']['name'])
    latest,receipt=storage_contract.generator_input(current,config,read)
    if a.canonical((latest,receipt))!=a.canonical((document,request)):
        raise PolicyError('ConfidentialStoragePolicyReservationChanged')
    policy=_compile(current,latest,config,generated,runtime_profile)
    return {'schemaVersion':1,'status':'prepared-unqualified','generatorImage':GENERATOR_IMAGE,
            'request':receipt,'generatorInputSHA256':a.digest(latest),
            'policySHA256':hashlib.sha256(policy.encode()).hexdigest(),'policy':policy}


def _guest_runtime_policy(policy):
    """Drop admin-only source provenance after the generated policy is checked."""
    try:
        prefix, encoded = policy.rsplit('\n\npolicy_data := ', 1)
        if 'saw_crio_source' in prefix:
            raise ValueError()
        data = json.loads(encoded, object_pairs_hook=_unique)
        source = data.pop('saw_crio_source')
        if not isinstance(data, dict) or not isinstance(source, dict) or not source:
            raise ValueError()
        return prefix + '\n\npolicy_data := ' + a.canonical(data) + '\n'
    except Exception:
        raise PolicyError('ConfidentialStoragePolicyProvenanceRejected') from None


def prepare_initdata(pod, config, read, runtime_profile):
    """Prepare a measured candidate. This never approves or releases it."""
    from . import storage_contract, bootstrap_binding
    config=storage_contract.validate(config)
    prepared=prepare(pod,config,read,runtime_profile)
    try:
        role=prepared['request']['instance']['role']
        if role not in storage_contract.ROLES or prepared['policy'].count(a.IDENTITY_MARKER)!=1: raise ValueError()
        original=config['identity']
        identity={key:original[key] for key in ('owner','registration','installation')}
        identity.update(slot=original['workspace']+'/'+original['sandbox'],role=role)
        source_policy=prepared['policy'].replace(a.IDENTITY_MARKER,a.canonical(identity))
        policy=_guest_runtime_policy(source_policy)
        components=a._guest_components(config['attestation'],original['owner'],original['registration'],policy)
        encoded=a.encode_initdata(components,compact=True)
        reference=prepared['request'].get('bootstrapReference')
        if reference is not None:
            if role!='workload': raise ValueError()
            encoded=bootstrap_binding.bind_initdata(encoded['annotation'],reference,compact=True)
        decoded=bootstrap_binding._initdata(encoded['annotation'])
        final_policy=decoded['data']['policy.rego']
        return {**prepared,'policy':final_policy,'policySHA256':hashlib.sha256(final_policy.encode()).hexdigest(),
                'sourcePolicySHA256':hashlib.sha256(source_policy.encode()).hexdigest(),
                'initdata':{**encoded,'identity':identity,'boundarySHA256':a.digest(config)}}
    except Exception:
        raise PolicyError('ConfidentialStorageInitdataRejected') from None
