"""Pinned tool preparation: no cluster, credentials or live qualification."""
import base64
import copy
import gzip
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest
import yaml

from saw_kubernetes import attestation as a, crio_policy, storage_policy as m


def annotation(policy):
    raw='version = "0.1.0"\nalgorithm = "sha256"\n[data]\n"policy.rego" = '+json.dumps(policy)+'\n'
    return base64.b64encode(gzip.compress(raw.encode(),mtime=0)).decode()


@pytest.fixture
def document():
    return {'apiVersion':'v1','kind':'Pod','metadata':{'name':'public-proof','namespace':'test-owner'},
            'spec':{'containers':[{'name':'app','image':'registry.example.test/app@sha256:'+'a'*64}]}}


def tool(monkeypatch, mutate=lambda folder,after:None, *, output='public policy\n', code=0):
    calls=[]
    def run(command,**kwargs):
        calls.append((command,kwargs))
        mount=command[command.index('--volume')+1]
        folder=Path(mount.removesuffix(':/work:rw'))
        after=yaml.safe_load((folder/'pod.yaml').read_text())
        after['metadata'].setdefault('annotations',{})[a.ANNOTATION]=annotation(output)
        mutate(folder,after)
        (folder/'pod.yaml').write_text(yaml.safe_dump(after))
        return SimpleNamespace(returncode=code,stdout=output,stderr='PRIVATE_TOOL_INPUT')
    monkeypatch.setattr(m.subprocess,'run',run)
    return calls


def test_vendor_assets_are_single_pinned_copy():
    rules,settings=m.assets()
    cfg=json.loads(settings)
    original=json.loads((Path(m.__file__).parent/'policy_assets/vendor-settings.json').read_text())
    assert original['request_defaults']['CloseStdinRequest'] is False
    original['request_defaults']['CloseStdinRequest']=True
    assert cfg==original
    fixture=Path(__file__).resolve().parents[2]/'tests/fixtures/confidential/osc-1.13-rules.rego'
    assert fixture.is_symlink() and fixture.read_bytes()==rules


@pytest.mark.parametrize('annotations',[None,{}, {'public.example.test/review':'approved'}])
def test_pinned_runner_accepts_only_expected_annotation(monkeypatch,document,annotations):
    if annotations is not None: document['metadata']['annotations']=annotations
    before=copy.deepcopy(document)
    calls=tool(monkeypatch)
    assert m.run_generator(document)=='public policy\n'
    assert document==before
    command,kwargs=calls[0]
    assert command[:4]==['podman','run','--rm','--pull=never']
    assert command.count('--volume')==1
    assert command[command.index('--entrypoint')+1]=='genpolicy'
    assert m.GENERATOR_IMAGE in command and '--use-cached-files' in command
    assert '--read-only' in command and '--cap-drop=ALL' in command
    assert kwargs=={'capture_output':True,'text':True,'timeout':240}
    assert not Path(command[command.index('--volume')+1].removesuffix(':/work:rw')).exists()
    assert not any(x in ' '.join(command) for x in ('kubeconfig','auth.json','.env'))


@pytest.mark.parametrize('change', ['pod','annotation','extra-component','rules','settings','symlink'])
def test_runner_rejects_unexpected_tool_changes(monkeypatch,document,change):
    def mutate(folder,after):
        if change=='pod': after['spec']['containers'][0]['image']='foreign:latest'
        elif change=='annotation': after['metadata']['annotations'][a.ANNOTATION]=annotation('changed policy')
        elif change=='extra-component':
            raw='version="0.1.0"\nalgorithm="sha256"\n[data]\n"policy.rego"="public policy\\n"\n"cdh.toml"="unapproved"\n'
            after['metadata']['annotations'][a.ANNOTATION]=base64.b64encode(gzip.compress(raw.encode())).decode()
        elif change in ('rules','settings'): (folder/('rules.rego' if change=='rules' else 'settings.json')).write_text('changed')
        elif change=='symlink':
            path=folder/'rules.rego'; path.rename(folder/'other.rego'); path.symlink_to(folder/'other.rego')
    tool(monkeypatch,mutate)
    with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicyInputChanged$'):
        m.run_generator(document)


@pytest.mark.parametrize('failure,reason',[
    ('exit','GeneratorFailed'),('empty','OutputRejected'),('large','OutputRejected'),
    ('timeout','GeneratorTimedOut'),('missing','GeneratorUnavailable')])
def test_tool_errors_are_safe(monkeypatch,document,failure,reason):
    if failure in {'timeout','missing'}:
        def fail(*args,**kwargs):
            if failure=='timeout': raise subprocess.TimeoutExpired(['PRIVATE_TOOL_INPUT'],240,stderr='PRIVATE_TOOL_INPUT')
            raise OSError('PRIVATE_TOOL_INPUT')
        monkeypatch.setattr(m.subprocess,'run',fail)
    else: tool(monkeypatch,output='' if failure=='empty' else 'x'*(512*1024+1) if failure=='large' else 'policy',code=1 if failure=='exit' else 0)
    with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicy'+reason+'$') as error: m.run_generator(document)
    assert 'PRIVATE' not in str(error.value)


def test_runner_rejects_preexisting_initdata(monkeypatch,document):
    document['metadata']['annotations']={a.ANNOTATION:annotation('already-bound')}
    def unexpected(*args,**kwargs): raise AssertionError('must not execute')
    monkeypatch.setattr(m.subprocess,'run',unexpected)
    with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicyInputRejected$'): m.run_generator(document)

# These fixtures contain only pinned-generator output from public UBI image
# inspections. They create no objects and do not represent accepted guests.
from .test_storage_contract import enrolled, observed, setup, bound_setup
from saw_kubernetes import storage_contract, storage_admission, launch_approval

ROOT=Path(__file__).resolve().parents[2]
PROFILE={'name':'crio-1.35-oci-1.3.0-v1','pauseImage':'registry.example.test/infra@sha256:'+'b'*64}


def fixture_generated(document,role):
    data=json.loads((ROOT/('tests/fixtures/confidential/storage-'+role+'-generator-data.json')).read_text())
    specs={c['name']:c for c in document['spec']['containers']+document['spec']['initContainers']}
    for container in data['containers']:
        annotations=container['OCI']['Annotations']
        name=annotations.get('io.kubernetes.cri.container-name')
        if name in specs:
            annotations['io.kubernetes.cri.image-name']=specs[name]['image']
            process = container['OCI']['Process']
            process['Args']=(specs[name].get('command',[])
                +specs[name].get('args',[]))
            # The static generator fixture has older public bootstrap JSON.
            # Model genpolicy copying the current Pod environment into OCI.
            for entry in specs[name].get('env',[]):
                variable = entry['name'] + '=' + entry['value']
                indexes = [i for i, value in enumerate(process['Env'])
                           if value.split('=', 1)[0] == entry['name']]
                if len(indexes) == 1:
                    process['Env'][indexes[0]] = variable
                elif not indexes:
                    process['Env'].append(variable)
            if name=='azure-disk-helper' and specs[name].get('terminationMessagePath')==storage_contract.HELPER_TERMINATION_PATH:
                container['OCI']['Mounts'].append({
                    'destination':storage_contract.HELPER_TERMINATION_PATH,
                    'source':'$(sfprefix)'+storage_contract.HELPER_TERMINATION_PATH.rsplit('/',1)[-1]+'$',
                    'type_':'bind','options':['rbind','rprivate','rw']})
    return data


def reserved(enrolled,role):
    config,objects=enrolled
    pod=observed(enrolled,role)
    del pod['metadata']['annotations'][a.ANNOTATION]
    objects['/api/v1/namespaces/saw-alice']={'kind':'Namespace','metadata':config['namespace']}
    objects['/api/v1/namespaces/saw-alice/pods/notebook']=pod
    return pod,config,objects


def fake_generated(monkeypatch,role,mutate=lambda data:None):
    def generated(document):
        data=fixture_generated(document,role); mutate(data)
        return m.assets()[0].decode().rstrip()+'\n\npolicy_data := '+json.dumps(data)
    monkeypatch.setattr(m,'run_generator',generated)


@pytest.mark.parametrize('role',storage_contract.ROLES)
def test_prepare_checks_both_complete_reserved_shapes(monkeypatch,enrolled,role):
    pod,config,objects=reserved(enrolled,role)
    original=copy.deepcopy((pod,config,objects))
    fake_generated(monkeypatch,role)
    calls=[]
    def read(path): calls.append(path); return copy.deepcopy(objects[path])
    result=m.prepare(pod,config,read,PROFILE)
    assert (pod,config,objects)==original
    assert result['status']=='prepared-unqualified'
    assert result['request']['initdataPending'] is True
    assert result['request']['storageBoundarySHA256']==a.digest(config)
    assert calls.count('/api/v1/namespaces/saw-alice/pods/notebook')==1
    assert all('/secrets/' not in path for path in calls)
    data=json.loads(result['policy'].split('\n\npolicy_data := ',1)[1].replace(a.IDENTITY_MARKER,'null'))
    assert data['saw_storage']['podUID']==pod['metadata']['uid']
    assert data['saw_storage']['launchInputsSHA256']==storage_contract.launch_inputs_digest(config)
    actual={c['OCI']['Annotations'].get('io.kubernetes.cri.container-name'):c for c in data['containers'][1:]}
    for name,container in actual.items():
        tokens=[x for x in container['OCI']['Mounts'] if x['destination']==storage_contract.TOKEN_PATH]
        assert bool(tokens)==(name=='volume-wrapper')
        for mount in data['saw_storage']['directMounts'].get(name,[]):
            if name=='azure-disk-helper': assert mount['source']=='/var/lib/kubelet'; continue
            assert '/pods/'+pod['metadata']['uid']+'/' in mount['source']
            assert 'rslave' in mount['options']
            assert ('ro' in mount['options'])==(role=='workload' and ('gate' in mount['destination']))
    if role=='workload':
        app=actual['agent']
        assert any(s['driver']=='ephemeral' and s['source']=='tmpfs' for s in app['storages'])
        assert actual['saw-volume-readiness']['OCI']['Process']['User']['UID']==65534


@pytest.mark.parametrize('change',['none','source','type','options','missing','duplicate'])
def test_helper_termination_mount_is_fixed(monkeypatch,enrolled,change):
    pod,config,objects=reserved(enrolled,'initializer')
    def mutate(data):
        helper=next(c for c in data['containers']
                    if c['OCI']['Annotations'].get('io.kubernetes.cri.container-name')=='azure-disk-helper')
        mount=next(m for m in helper['OCI']['Mounts']
                   if m['destination']==storage_contract.HELPER_TERMINATION_PATH)
        if change=='source': mount['source']='/foreign'
        elif change=='type': mount['type_']='tmpfs'
        elif change=='options': mount['options']=['rbind','rprivate','ro']
        elif change=='missing': helper['OCI']['Mounts'].remove(mount)
        elif change=='duplicate': helper['OCI']['Mounts'].append(copy.deepcopy(mount))
    fake_generated(monkeypatch,'initializer',mutate)
    if change=='none':
        result=m.prepare(pod,config,objects.__getitem__,PROFILE)
        assert result['status']=='prepared-unqualified'
        data=json.loads(result['policy'].rsplit('\n\npolicy_data := ',1)[1].replace(a.IDENTITY_MARKER,'null'))
        helper=next(c for c in data['containers']
                    if c['OCI']['Annotations'].get('io.kubernetes.cri.container-name')=='azure-disk-helper')
        mount,=[m for m in helper['OCI']['Mounts']
                if m['destination']==storage_contract.HELPER_TERMINATION_PATH]
        assert mount=={'destination':storage_contract.HELPER_TERMINATION_PATH,
            'source':'$(sfprefix)'+storage_contract.HELPER_TERMINATION_PATH.rsplit('/',1)[-1]+'$',
            'type_':'bind','options':['rbind','rprivate','rw','bind']}
    else:
        with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicyOutputRejected$'):
            m.prepare(pod,config,objects.__getitem__,PROFILE)


@pytest.mark.parametrize('change',['command','uid','groups','capabilities','image','extra-mount','foreign-role','exec','defaults','pvc'])
def test_compiler_rejects_generated_authority_changes(monkeypatch,enrolled,change):
    pod,config,objects=reserved(enrolled,'workload')
    def mutate(data):
        app=next(c for c in data['containers'] if c['OCI']['Annotations'].get('io.kubernetes.cri.container-name')=='agent')
        oci=app['OCI'];process=oci['Process']
        if change=='command': process['Args']=['/bin/sh','PRIVATE_INPUT']
        elif change=='uid': process['User']['UID']=0
        elif change=='groups': process['User']['AdditionalGids']=[1234]
        elif change=='capabilities': process['Capabilities']['Bounding']=['CAP_SYS_ADMIN']
        elif change=='image': oci['Annotations']['io.kubernetes.cri.image-name']='PRIVATE_INPUT'
        elif change=='extra-mount': oci['Mounts'].append({'destination':'/foreign','source':'/','type_':'bind','options':['rw']})
        elif change=='foreign-role': oci['Annotations']['io.kubernetes.cri.container-name']='foreign'
        elif change=='exec': app['exec_commands']=[['/bin/sh']]
        elif change=='defaults': data['request_defaults']['SetPolicyRequest']=True
        elif change=='pvc': next(x for x in oci['Mounts'] if x['destination']=='/sandbox/workspace')['source']='/foreign'
    fake_generated(monkeypatch,'workload',mutate)
    with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicyOutputRejected$'):
        m.prepare(pod,config,objects.__getitem__,PROFILE)


@pytest.mark.parametrize('name,expected_uid,expected_nnp',[
    ('azure-disk-helper',0,False),('volume-wrapper',0,True),
])
def test_generated_runtime_policy_separates_the_two_root_helper_roles(
        monkeypatch,enrolled,name,expected_uid,expected_nnp):
    pod,config,objects=reserved(enrolled,'workload')
    fake_generated(monkeypatch,'workload')
    policy=m.prepare(pod,config,objects.__getitem__,PROFILE)['policy']
    assert f'name == "{name}"' in policy
    data=json.loads(policy.rsplit('\n\npolicy_data := ',1)[1].replace(a.IDENTITY_MARKER,'null'))
    assert data['saw_crio']['runtimeHandler']=='kata-remote'
    helper=next(container for container in data['containers']
                if container['OCI']['Annotations'].get('io.kubernetes.cri.container-name')==name)
    assert helper['OCI']['Process']['User']['UID']==expected_uid
    assert helper['OCI']['Process']['NoNewPrivileges'] is expected_nnp


def test_prepare_rechecks_dependencies_after_generator(monkeypatch,enrolled):
    pod,config,objects=reserved(enrolled,'workload')
    def changed(document):
        # Mutate a public dependency during the tool's execution window.
        objects['/apis/node.k8s.io/v1/runtimeclasses/kata-remote']['metadata']['uid']='00000000-0000-4000-8000-000000009999'
        pytest_data=fixture_generated(document,'workload')
        return m.assets()[0].decode().rstrip()+'\n\npolicy_data := '+json.dumps(pytest_data)
    monkeypatch.setattr(m,'run_generator',changed)
    with pytest.raises((m.PolicyError,storage_contract.StorageContractError,launch_approval.LaunchError)):
        m.prepare(pod,config,objects.__getitem__,PROFILE)


@pytest.mark.parametrize('operation',['compile-storage-policy','compile-storage-initdata'])
@pytest.mark.parametrize('change',['none','stale-uid','existing-output'])
def test_compile_cli_writes_only_new_local_artifact(monkeypatch,enrolled,tmp_path,change,operation):
    import importlib.util
    pod,config,objects=reserved(enrolled,'workload')
    spec=importlib.util.spec_from_file_location('storage_compile_cli',ROOT/'scripts/saw-confidential-launch.py')
    cli=importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)
    fake_generated(monkeypatch,'workload')
    boundary,profile,output=tmp_path/'boundary.json',tmp_path/'profile.json',tmp_path/'review.json'
    boundary.write_text(json.dumps(config));profile.write_text(json.dumps(PROFILE))
    if change=='existing-output': output.write_text('retained')
    args=cli.parser().parse_args([operation,'--context','test-context','--namespace','saw-alice',
        '--pod','notebook','--boundary-sha256',a.digest(config),'--storage-approval',str(boundary),
        '--runtime-profile',str(profile),'--pod-uid',pod['metadata']['uid'] if change!='stale-uid' else 'foreign',
        '--pod-sha256',launch_approval.pod_digest(pod),'--output',str(output)])
    class Client:
        def read(self,path):
            assert '/secrets/' not in path
            return copy.deepcopy(objects[path])
        def command(self,*args): pytest.fail('compiler must not write to cluster')
    if change=='none':
        result=cli.execute(args,Client())
        assert result['reason']==('ConfidentialStoragePolicyPreparedUnqualified' if operation=='compile-storage-policy'
                                  else 'ConfidentialStorageInitdataPreparedUnqualified')
        if operation=='compile-storage-initdata':
            assert result['initdataSHA256']==json.loads(output.read_text())['initdata']['sha256']
        assert output.stat().st_mode & 0o777==0o600
        assert json.loads(output.read_text())['request']['initdataPending'] is True
    elif change=='stale-uid':
        with pytest.raises(launch_approval.LaunchError): cli.execute(args,Client())
        assert not output.exists()
    else:
        with pytest.raises(FileExistsError): cli.execute(args,Client())
        assert output.read_text()=='retained'


@pytest.mark.parametrize('role',storage_contract.ROLES)
def test_prepared_policy_passes_opa_and_keeps_debug_requests_denied(monkeypatch,enrolled,tmp_path,role):
    import shutil
    opa=shutil.which('opa')
    if not opa: pytest.skip('OPA is required for executable policy checks')
    pod,config,objects=reserved(enrolled,role)
    fake_generated(monkeypatch,role)
    candidates=[m.prepare(pod,config,objects.__getitem__,PROFILE)['policy'],
                m.prepare_initdata(pod,config,objects.__getitem__,PROFILE)['policy']]
    path=tmp_path/'policy.rego'
    for candidate in candidates:
        path.write_text(candidate.replace(a.IDENTITY_MARKER,a.canonical({'owner':'alice','role':role})))
        checked=subprocess.run([opa,'check',str(path)],capture_output=True,text=True,timeout=20)
        assert checked.returncode==0,'prepared storage policy must pass OPA check'
        for operation in ('SetPolicyRequest','ExecProcessRequest'):
            evaluated=subprocess.run([opa,'eval','--format=json','-d',str(path),'data.agent_policy.'+operation],
                capture_output=True,text=True,timeout=20)
            assert evaluated.returncode==0
            assert json.loads(evaluated.stdout)['result'][0]['expressions'][0]['value'] is False

from saw_kubernetes import bootstrap_binding
from .test_bootstrap_binding import bound


@pytest.mark.parametrize('role',storage_contract.ROLES)
def test_measured_storage_candidate_reuses_aa_cdh_and_binds_role(monkeypatch,enrolled,role):
    pod,config,objects=reserved(enrolled,role)
    fake_generated(monkeypatch,role)
    result=m.prepare_initdata(pod,config,objects.__getitem__,PROFILE)
    identity=result['initdata']['identity']
    assert identity=={'owner':'alice','registration':config['identity']['registration'],
        'installation':config['identity']['installation'],'slot':'default/notebook','role':role}
    decoded=bootstrap_binding._initdata(result['initdata']['annotation'])
    assert set(decoded['data'])=={'aa.toml','cdh.toml','policy.rego'}
    legacy=a.initdata({'attestation':config['attestation']},'alice',config['identity']['registration'],
        config['identity']['installation'],'default/notebook','workload')
    legacy_data=bootstrap_binding._initdata(legacy['annotation'])['data']
    for key in ('aa.toml','cdh.toml'): assert decoded['data'][key]==legacy_data[key]
    assert a.IDENTITY_MARKER not in result['policy']
    assert decoded['data']['policy.rego']==result['policy']
    assert 'saw_crio_source' not in result['policy']
    assert result['sourcePolicySHA256'] != result['policySHA256']
    assert '"role":"'+role+'"' in result['policy']
    assert result['request']['initdataPending'] is True
    assert result['status']=='prepared-unqualified'
    assert result==m.prepare_initdata(pod,config,objects.__getitem__,PROFILE)


def test_guest_runtime_policy_drops_only_validated_source_provenance():
    source={'cluster_config':{'debug':False},'containers':[{'OCI':{'Process':{'Args':['/app']}}}],
            'common':{'name':'source'}}
    runtime={'containers':copy.deepcopy(source['containers']),'saw_crio_source':source,
             'saw_identity':{'owner':'alice','registration':'0123456789abcdef'}}
    prefix='package agent_policy\n'
    policy=prefix+'\npolicy_data := '+a.canonical(runtime)+'\n'

    compact=m._guest_runtime_policy(policy)
    compact_data=json.loads(compact.split('\n\npolicy_data := ',1)[1])

    expected=copy.deepcopy(runtime)
    del expected['saw_crio_source']
    assert compact_data==expected
    assert compact.startswith(prefix)
    assert 'saw_crio_source' not in compact
    assert 'saw_crio_source' not in prefix


def test_guest_runtime_policy_rejects_unchecked_source_or_runtime_reference():
    missing='package agent_policy\n\npolicy_data := {}\n'
    referenced='package agent_policy\nallow if { policy_data.saw_crio_source != null }\n\npolicy_data := {}\n'
    with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicyProvenanceRejected$'):
        m._guest_runtime_policy(missing)
    with pytest.raises(m.PolicyError,match='^ConfidentialStoragePolicyProvenanceRejected$'):
        m._guest_runtime_policy(referenced)


def test_measured_workload_binds_full_bootstrap_reference(monkeypatch,bound):
    pod,config,objects,secret,parent=bound
    del pod['metadata']['annotations'][a.ANNOTATION]
    objects['/api/v1/namespaces/saw-alice/pods/notebook']=pod
    fake_generated(monkeypatch,'workload')
    result=m.prepare_initdata(pod,config,objects.__getitem__,PROFILE)
    reference=result['request']['bootstrapReference']
    assert reference['generation']==parent['metadata']['annotations']['openshell.ai/sandbox-runtime-generation']
    assert reference['secretUID']==secret['metadata']['uid']
    bootstrap_binding.verify_initdata(result['initdata']['annotation'],reference)
    assert result['initdata']['bootstrapSHA256']==a.digest(reference)
    changed=copy.deepcopy(reference);changed['secretUID']='00000000-0000-4000-8000-000000009999'
    with pytest.raises(bootstrap_binding.BootstrapError):
        bootstrap_binding.verify_initdata(result['initdata']['annotation'],changed)


def test_canonical_encoder_retains_legacy_bytes():
    import hashlib
    values={'aa.toml':'public-aa','cdh.toml':'public-cdh','policy.rego':'package agent_policy\n'}
    raw=('version = "0.1.0"\nalgorithm = "sha256"\n[data]\n'+''.join(
        json.dumps(k)+' = '+json.dumps(v,ensure_ascii=True)+'\n' for k,v in sorted(values.items()))).encode()
    result=a.encode_initdata(values)
    assert gzip.decompress(base64.b64decode(result['annotation']))==raw
    assert result['sha256']==hashlib.sha256(raw).hexdigest()
    assert result==a.encode_initdata(values)


@pytest.mark.parametrize('text', [
    '', '\nfirst\nlast\n', 'tab\tvalue', "ends'", "ends''",
    "contains" + "'" * 3 + "delimiter", 'double"quote\\path',
    'carriage\r\nreturn', 'control\x00\b\f', 'Unicode: \u03b1 \U0001f512',
    'fallback Unicode: \x00\U0001f512' + "'" * 3,
])
def test_compact_initdata_preserves_every_component_byte(text):
    import hashlib
    import tomllib
    values={'aa.toml':text, 'cdh.toml':'public-cdh\n', 'policy.rego':'package agent_policy\n'+text}
    compact=a.encode_initdata(values,compact=True)
    legacy=a.encode_initdata(values)
    raw=gzip.decompress(base64.b64decode(compact['annotation']))
    assert tomllib.loads(raw.decode())['data']==values
    legacy_raw=('version = "0.1.0"\nalgorithm = "sha256"\n[data]\n'+''.join(
        json.dumps(k)+' = '+json.dumps(v,ensure_ascii=True)+'\n' for k,v in sorted(values.items()))).encode()
    assert gzip.decompress(base64.b64decode(legacy['annotation']))==legacy_raw
    assert compact['sha256']==hashlib.sha256(raw).hexdigest()
    assert compact==a.encode_initdata(dict(reversed(list(values.items()))),compact=True)


def test_storage_transport_preserves_full_source_and_guest_policy_data():
    source={'cluster_config':{'debug':False},'containers':[{'OCI':{'Process':{'Args':['/app'],
        'Env':['PUBLIC_JSON={"route":"https://model.example.test/v1"}']}}}], 'common':{'name':'source'}}
    value={'containers':copy.deepcopy(source['containers']), 'saw_crio_source':source,
           'saw_identity':a.IDENTITY_MARKER, 'saw_storage':{'podUID':'public-synthetic-uid'}}
    before=copy.deepcopy(value)
    compact=m._compact_policy_data(value)
    assert json.loads(compact)==before
    assert value==before
    assert json.loads(compact)['saw_crio_source']==source
    assert a.digest(json.loads(compact))==a.digest(value)
    assert compact==m._compact_policy_data(dict(reversed(list(value.items()))))


def test_compact_bootstrap_binding_keeps_public_identity_and_components(bound):
    from saw_kubernetes import bootstrap_binding
    import tomllib
    values={'aa.toml':'public-aa\n', 'cdh.toml':'public-cdh\n', 'policy.rego':'package agent_policy\n'}
    initial=a.encode_initdata(values,compact=True)
    pod,config,objects,_,_=bound
    identity=bootstrap_binding.capture(pod,config,objects.__getitem__)
    result=bootstrap_binding.bind_initdata(initial['annotation'],identity,compact=True)
    decoded=tomllib.loads(gzip.decompress(base64.b64decode(result['annotation'])).decode())['data']
    assert decoded['aa.toml']==values['aa.toml']
    assert decoded['cdh.toml']==values['cdh.toml']
    assert decoded['policy.rego'].startswith(values['policy.rego'])
    assert result['bootstrapSHA256']==a.digest(identity)
    bootstrap_binding.verify_initdata(result['annotation'],identity)


@pytest.mark.parametrize('change',['extra-component','missing-component','not-text','oversize'])
def test_canonical_encoder_rejects_unsupported_input(change):
    values={'aa.toml':'public-aa','cdh.toml':'public-cdh','policy.rego':'public-policy'}
    if change=='extra-component': values['secret']='PRIVATE_INPUT'
    elif change=='missing-component': del values['aa.toml']
    elif change=='not-text': values['cdh.toml']={'private':'PRIVATE_INPUT'}
    else: values['policy.rego']='x'*(1024*1024+1)
    with pytest.raises(a.AttestationError,match='^AttestationInitdataRejected$'):a.encode_initdata(values)


def test_measurement_does_not_depend_on_the_snapshots_that_approve_it(enrolled):
    pod,config,objects=reserved(enrolled,'workload')
    document,_=storage_contract.generator_input(pod,config,objects.__getitem__)
    generated=m.assets()[0].decode().rstrip()+'\n\npolicy_data := '+json.dumps(fixture_generated(document,'workload'))
    first=m._compile(pod,document,config,generated,PROFILE)
    changed=copy.deepcopy(config)
    for key in ('resourcePolicy','referenceValues','qualification'):changed['attestation']['references'][key]['sha256']='f'*64
    changed['attestation']['referenceSet']='e'*64
    assert a.digest(changed)!=a.digest(config)
    assert storage_contract.launch_inputs_digest(changed)==storage_contract.launch_inputs_digest(config)
    assert m._compile(pod,document,changed,generated,PROFILE)==first
    # The full snapshot check still rejects a different live RVPS object.
    expected=config['attestation']['references']
    observations={'trustee':{'spec':{}},'resourcePolicy':{'data':{}},'referenceValues':{'data':{}}}
    with pytest.raises(storage_contract.StorageContractError,match='^ConfidentialStorageTrusteeApprovalChanged$'):
        storage_contract.verify_release_references(config,expected,observations)


@pytest.mark.parametrize('change',['kbs','tee','runtime','image-policy','object-uid','subject','bundle','platform','attestation-code','trustee'])
def test_measured_launch_inputs_keep_the_security_boundary(enrolled,change):
    config,_=enrolled;before=storage_contract.launch_inputs_digest(config)
    if change=='kbs':config['attestation']['kbsURL']='https://other.example.test'
    elif change=='tee':config['attestation']['tee']='tdx'
    elif change=='runtime':config['runtimeClass']['uid']='00000000-0000-4000-8000-000000009999'
    elif change=='image-policy':config['attestation']['imagePolicy']['transports']['docker']['registry.example.test'][0]['keyPath']='/public/other.pem'
    elif change=='object-uid':config['attestation']['references']['referenceValues']['uid']='00000000-0000-4000-8000-000000009999'
    elif change=='platform':config['attestation']['references']['peerPods']['sha256']='f'*64
    elif change=='attestation-code':config['attestation']['references']['attestationPolicy']['sha256']='f'*64
    elif change=='trustee':config['attestation']['references']['trustee']['sha256']='f'*64
    elif change=='subject':config['identity']['subject']='00000000-0000-4000-8000-000000009999';config['bundle']['subject']=config['identity']['subject']
    else:config['bundle']['subject']='00000000-0000-4000-8000-000000009999'
    try:after=storage_contract.launch_inputs_digest(config)
    except storage_contract.StorageContractError:return
    assert after!=before


def test_complete_preparation_stays_stable_after_loading_its_reference(enrolled,monkeypatch):
    pod,config,objects=reserved(enrolled,'workload');fake_generated(monkeypatch,'workload')
    first=m.prepare_initdata(pod,config,objects.__getitem__,PROFILE)
    changed=copy.deepcopy(config)
    changed['attestation']['referenceSet']=a.digest({'measurement':first['initdata']['sha256']})
    changed['attestation']['references']['referenceValues']['sha256']=a.digest({'loaded':first['initdata']['sha256']})
    for resource in storage_admission.resources(changed):
        kind='validatingadmissionpolicies' if resource['kind']=='ValidatingAdmissionPolicy' else 'validatingadmissionpolicybindings'
        path='/apis/admissionregistration.k8s.io/v1/'+kind+'/'+resource['metadata']['name']
        old=objects[path];resource['metadata']=old['metadata'];resource.update({k:old[k] for k in ('status',) if k in old});objects[path]=resource
    second=m.prepare_initdata(pod,changed,objects.__getitem__,PROFILE)
    assert second['request']['storageBoundarySHA256']!=first['request']['storageBoundarySHA256']
    assert second['initdata']['annotation']==first['initdata']['annotation']
    assert second['initdata']['sha256']==first['initdata']['sha256']


@pytest.mark.parametrize('index',range(4))
def test_azure_budget_matches_pinned_vendor_go_renderer(index):
    value=json.loads((Path(__file__).parent/'fixtures/azure_userdata_vendor_sizes.json').read_text())
    assert value['sourceRevision']==m.AZURE_USERDATA_SOURCE
    case=value['cases'][index]
    arguments={'forwarder_bytes':case['forwarderBytes'],'forwarder_lines':case['forwarderLines']}
    if not case['fits']:
        with pytest.raises(m.PolicyError,match='^ConfidentialAzureUserDataTooLarge$'):
            m.azure_userdata_budget(value['inputAnnotation'],**arguments)
        return
    result=m.azure_userdata_budget(value['inputAnnotation'],**arguments)
    assert result['cloudConfigBytesMax']==case['cloudConfigBytes']
    assert result['base64UserDataBytesMax']==case['base64UserDataBytes']
    assert result['pullAuthBytesMax']==12288
    assert result['platformBoundsVerified'] is False
    assert result['launchApprovalGranted'] is False


@pytest.mark.parametrize('size,lines',[(0,1),(-1,1),(10,0),(1,2),(True,1),(10,False),(10.0,1),(1048577,1)])
def test_azure_budget_rejects_invalid_public_bounds(size,lines):
    encoded=a.encode_initdata({'aa.toml':'aa','cdh.toml':'cdh','policy.rego':'public-policy'})['annotation']
    with pytest.raises(m.PolicyError,match='^ConfidentialAzureUserDataBudgetRejected$'):
        m.azure_userdata_budget(encoded,forwarder_bytes=size,forwarder_lines=lines)


def test_azure_budget_reports_safe_failure_without_input():
    with pytest.raises(m.PolicyError,match='^ConfidentialAzureUserDataBudgetRejected$') as error:
        m.azure_userdata_budget('PRIVATE_INPUT',forwarder_bytes=128,forwarder_lines=1)
    assert 'PRIVATE_INPUT' not in str(error.value)


@pytest.mark.parametrize('valid',[True,False])
def test_azure_budget_cli_reads_public_artifact_only(monkeypatch,tmp_path,capsys,valid):
    import importlib.util
    import sys
    path=Path(__file__).resolve().parents[2]/'scripts/confidential-artifacts.py'
    spec=importlib.util.spec_from_file_location('azure_budget_artifact_cli',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    artifact=tmp_path/'prepared.json';output=tmp_path/'budget.json'
    encoded=a.encode_initdata({'aa.toml':'aa','cdh.toml':'cdh','policy.rego':'public-policy'})['annotation']
    artifact.write_text(json.dumps({'initdata':{'annotation':encoded if valid else 'PRIVATE_INPUT'}}))
    monkeypatch.setattr(sys,'argv',['confidential-artifacts.py','azure-userdata-budget',
        '--initdata-artifact',str(artifact),'--forwarder-max-bytes','3584','--forwarder-max-lines','64','--output',str(output)])
    assert module.main()==(0 if valid else 1)
    captured=capsys.readouterr()
    assert 'PRIVATE_INPUT' not in captured.out+captured.err
    if valid:
        value=json.loads(output.read_text())
        assert value['launchApprovalGranted'] is False
        assert value['base64UserDataBytesMax']<=value['limitBytes']
        assert output.stat().st_mode&0o777==0o600
    else:
        assert captured.err.strip()=='ConfidentialAzureUserDataBudgetRejected'
        assert not output.exists()
