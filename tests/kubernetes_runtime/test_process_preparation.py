"""Local preparation cannot enroll, approve or execute a confidential workspace."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from saw_kubernetes import attestation, storage_contract, compile_profile_files
from saw_kubernetes.compiler import ContractError, prepare_confidential_process
from .test_storage_compiler import compilable, ready, enrolled, setup, bound_setup, bound

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def preparation(compilable):
    files, config = compilable
    storage = config['confidentialAttestation']['storageContracts']['default/notebook']
    inputs = {'schemaVersion': 1, 'identity': copy.deepcopy(storage['identity']),
              'bindings': copy.deepcopy(config['bindings']),
              'credentialBindings': copy.deepcopy(config['credentialBindings']),
              'bundle': copy.deepcopy(storage['bundle'])}
    for key in ('modelInputs', 'customInferenceURL'):
        if key in config:
            inputs[key] = copy.deepcopy(config[key])
    if 'browserProof' in storage:
        inputs['browserProof'] = copy.deepcopy(storage['browserProof'])
    return files, inputs, config


def test_prepared_process_matches_the_real_approved_compiler(preparation):
    files, inputs, approved = preparation
    artifact = prepare_confidential_process(files, inputs)
    actual = compile_profile_files(files, approved)['workspaces'][0]['sandboxes'][0]['spec']
    assert artifact['status'] == 'prepared-unqualified'
    assert artifact['kind'] == 'ConfidentialProcessPreparation'
    assert artifact['mainProcessSpec'] == {'version': 1, 'command': actual['command'],
        'tty': actual['tty'], 'await_main_process_attachment': False}
    assert artifact['processSHA256'] == attestation.digest(artifact['mainProcessSpec'])
    attestation.verify_launch_spec(approved['confidentialAttestation']['settings'],
                                  'default/notebook', artifact['sandboxSpec'])
    assert 'attestation' not in artifact and 'workspaces' not in artifact
    assert 'schemaVersion' not in artifact
    with pytest.raises(storage_contract.StorageContractError):
        storage_contract.validate_plan(artifact)


def test_preparation_does_not_change_inputs_or_use_network(preparation, monkeypatch):
    files, inputs, _ = preparation
    before = copy.deepcopy((files, inputs))
    def forbidden(*args, **kwargs):
        pytest.fail('Preparation attempted external execution or network access')
    monkeypatch.setattr(socket, 'create_connection', forbidden)
    monkeypatch.setattr(subprocess, 'run', forbidden)
    prepare_confidential_process(files, inputs)
    assert (files, inputs) == before


@pytest.mark.parametrize('change', ['unknown', 'identity', 'registration', 'slot', 'binding',
    'bundle-owner', 'bundle-digest', 'credential-value', 'unused-credential', 'provider-input',
    'qualification', 'version'])
def test_invalid_public_input_fails_without_echo(preparation, change):
    files, inputs, _ = preparation
    private = 'PRIVATE_VALUE_MUST_NOT_APPEAR'
    if change == 'unknown': inputs['apiKey'] = private
    elif change == 'identity': inputs['identity']['subject'] = private
    elif change == 'registration': inputs['identity']['registration'] = private
    elif change == 'slot': inputs['identity']['sandbox'] = 'foreign'
    elif change == 'binding': inputs['bindings']['foreign/slot'] = inputs['bindings']['default/notebook']
    elif change == 'bundle-owner': inputs['bundle']['owner'] = 'foreign'
    elif change == 'bundle-digest': inputs['bundle']['gateDigest'] = 'sha256:' + '0' * 64
    elif change == 'credential-value': inputs['credentialBindings'][0]['value'] = private
    elif change == 'unused-credential': inputs['credentialBindings'].append({'secret':'foreign','key':'api_key','type':'nvidia'})
    elif change == 'provider-input': inputs['modelInputs'] = {'inference.api_key': private}
    elif change == 'qualification': inputs['qualification'] = {'negativeTests':'passed'}
    else: inputs['schemaVersion'] = True
    with pytest.raises(ContractError) as error:
        prepare_confidential_process(files, inputs)
    assert str(error.value) == 'ConfidentialProcessPreparationRejected'
    assert private not in str(error.value)


def cli():
    spec = importlib.util.spec_from_file_location('confidential_process_artifact_cli', ROOT/'scripts/confidential-artifacts.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_writes_new_private_unqualified_artifact(preparation, tmp_path, monkeypatch, capsys):
    files, inputs, _ = preparation
    source = tmp_path/'public.json'
    source.write_text(json.dumps({'files':files, 'inputs':inputs}))
    output = tmp_path/'prepared.json'
    monkeypatch.setattr(sys, 'argv', ['confidential-artifacts.py','process-input',
        '--process-inputs',str(source),'--output',str(output)])
    module = cli()
    assert module.main() == 0
    artifact = json.loads(output.read_text())
    assert artifact == prepare_confidential_process(files, inputs)
    assert os.stat(output).st_mode & 0o777 == 0o600
    captured = capsys.readouterr()
    assert 'no plan or approval' in captured.out
    assert artifact['mainProcessSpec']['command'][2] not in captured.out
    before = output.read_bytes()
    assert module.main() == 1
    assert output.read_bytes() == before
    assert capsys.readouterr().err.strip() == 'ConfidentialProcessPreparationRejected'


@pytest.mark.parametrize('raw', ['{"files":{},"inputs":{},"inputs":{}}',
    '{"files":{},"inputs":{},"apiKey":"PRIVATE_VALUE"}', 'x' * (2 * 1024 * 1024 + 1)])
def test_cli_rejects_duplicate_extra_or_large_input(raw, tmp_path, monkeypatch, capsys):
    source = tmp_path/'rejected.json'; source.write_text(raw)
    output = tmp_path/'absent.json'
    monkeypatch.setattr(sys, 'argv', ['confidential-artifacts.py','process-input',
        '--process-inputs',str(source),'--output',str(output)])
    assert cli().main() == 1
    assert not output.exists()
    captured = capsys.readouterr()
    assert captured.out == ''
    assert captured.err.strip() == 'ConfidentialProcessPreparationRejected'


@pytest.fixture
def kata_preparation(preparation):
    import shutil
    import yaml
    from saw_kubernetes import guest_initialize, browser_proof, harness
    from saw_kubernetes.core import shared
    if not shutil.which('helm'):
        pytest.skip('Helm is required for the real Kata BOM')
    _, inputs, _ = preparation
    values = {'profiles':['kata-data-science'], 'webSearch':{'enabled':False}, 'harnessEnabled':True}
    rendered = subprocess.run(['helm','template','kata-bom',str(ROOT/'charts/saw-bom'),'-f','-'],
        input=json.dumps(values),capture_output=True,text=True,check=True)
    cm, = [d for d in yaml.safe_load_all(rendered.stdout) if d and d['kind']=='ConfigMap']
    documents, raw, index = shared.split_bom_files(cm['data'])
    bundles = harness.read_bundles(raw,index)
    profiles = shared.parse_profiles(documents,strict=True)
    workspace, = [w for _,w in shared.enabled_workspaces(profiles)]
    sandbox, = [s for s in workspace.sandboxes if s.enabled]
    selected = harness.binding_for(sandbox,bundles)
    model = sandbox.inference['model']['default']
    publication = {'harness':{**selected,'bom':{k:v for k,v in cm['data'].items()
        if k=='harness-index.yaml' or k.startswith('harness__'+selected['name']+'__')}},
        'model':{'model':model,'generation':1}}
    identity = inputs['identity']
    inputs['bundle'] = guest_initialize.configuration(identity['owner'],identity['subject'],
        identity['workspace'],identity['sandbox'],publication=publication)
    inputs['credentialBindings'] = [{'secret':'inference','key':'api_key','type':'nvidia'}]
    inputs.pop('modelInputs',None)
    binding = inputs['bindings']['default/notebook']
    binding['toolGate'].update(modelSelector=True,harness=selected)
    binding['browser'] = {'ownerLogin':identity['owner'],'origin':'https://notebook.cluster.example.com'}
    inputs['browserProof'] = browser_proof.configuration(identity)
    return cm['data'],inputs


def test_real_kata_bom_prepares_private_browser_and_public_model(kata_preparation):
    artifact = prepare_confidential_process(*kata_preparation)
    command = artifact['mainProcessSpec']['command']
    assert 'saw-credential-proxy browser-proof-exec' in command[2]
    assert command[-1] == 'model-from-gate'
    assert artifact['status'] == 'prepared-unqualified'
    assert '.saw/gate-volume/bundle' in command[2]
    assert 'readFileSync(\'/sandbox/.saw/trusted/relay-proof\'' not in command[2]


@pytest.mark.parametrize('change',['missing-proof','foreign-proof','harness','model'])
def test_kata_preparation_rejects_mismatched_publication(kata_preparation,change):
    files,inputs = kata_preparation
    if change=='missing-proof':inputs.pop('browserProof')
    elif change=='foreign-proof':inputs['browserProof']['resource']='default/saw-foreign-deadbeefdeadbeef/browser-proof'
    elif change=='harness':inputs['bundle']['publication']['harness']['digest']='sha256:'+'0'*64
    else:inputs['modelInputs']={'inference.model':'different/model'}
    with pytest.raises(ContractError,match='^ConfidentialProcessPreparationRejected$'):
        prepare_confidential_process(files,inputs)
