"""Real profile assets enter a measured guest as public, verified data."""
import copy
import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from saw_kubernetes import guest_initialize as m,harness
from .test_guest_initialize import roots

ROOT=Path(__file__).resolve().parents[2]


@pytest.fixture
def notebook_publication():
    helm=shutil.which('helm')
    if not helm:pytest.skip('Helm is required')
    result=subprocess.run([helm,'template','profile',str(ROOT/'charts/saw-bom'),
        '--set','profiles={kata-data-science}','--set','harnessEnabled=true','--set','webSearch.enabled=false'],
        capture_output=True,text=True,check=True,timeout=30)
    cm=next(obj for obj in yaml.safe_load_all(result.stdout) if obj and obj['kind']=='ConfigMap')
    bom={k:v for k,v in cm['data'].items() if k.startswith('harness__') or k=='harness-index.yaml'}
    _,raw,index=m.shared.split_bom_files(bom)
    bundle=harness.read_bundles(raw,index)['ds-default']
    publication={'harness':{'name':bundle.name,'digest':bundle.digest,'bom':bom},
        'model':{'model':'nvidia/nemotron-3.5-lightning-30b-a3b','generation':1}}
    return publication,bundle


def config(publication):
    return m.configuration('alice','11111111-1111-4111-8111-111111111111','default','notebook',publication=publication)


def test_real_notebook_harness_and_model_are_verified_without_credentials(notebook_publication,roots,monkeypatch):
    publication,bundle=notebook_publication
    value=config(publication);raw=json.dumps(value)
    monkeypatch.setattr(m,'verify_mounts',lambda *args,**kwargs:None)
    assert value['schemaVersion']==2
    digest=m.initialize(raw,roots=roots)
    assert digest==value['gateDigest']
    directory=roots['gate']/('harness-'+bundle.digest.removeprefix('sha256:'))
    m.prepare_gate.verify(directory,harness.bundle_tree(bundle))
    assert (directory/'skills/pattern-author/SKILL.md').is_file()
    assert json.loads((roots['gate']/'bundle/model.json').read_text())==publication['model']
    assert m.verify_ready(raw,roots=roots)==digest
    audit=(roots['audit']/'log/tool-actions.jsonl');audit.write_text('existing audit\n')
    original=directory.stat().st_ino
    assert m.initialize(raw,roots=roots)==digest
    assert directory.stat().st_ino==original and audit.read_text()=='existing audit\n'
    assert list(roots['work'].iterdir())==[]


@pytest.mark.parametrize('change',['harness-digest','harness-name','harness-data','profile-data','private-field','model-field',
    'bad-model','model-bool','model-large','empty','browser','version','gate'])
def test_invalid_publication_is_rejected_before_any_write(notebook_publication,roots,change):
    publication,_=notebook_publication;value=config(publication)
    if change=='harness-digest':value['publication']['harness']['digest']='sha256:'+'a'*64
    elif change=='harness-name':value['publication']['harness']['name']='foreign'
    elif change=='harness-data':
        key=next(k for k in value['publication']['harness']['bom'] if k!='harness-index.yaml')
        value['publication']['harness']['bom'][key]='PRIVATE_INPUT'
    elif change=='profile-data':value['publication']['harness']['bom']['profiles__owner__default__providers.yaml']='PRIVATE_INPUT'
    elif change=='private-field':value['publication']['apiKey']='PRIVATE_INPUT'
    elif change=='model-field':value['publication']['model']['apiKey']='PRIVATE_INPUT'
    elif change=='bad-model':value['publication']['model']['model']='https://PRIVATE_INPUT'
    elif change=='model-bool':value['publication']['model']['generation']=True
    elif change=='model-large':value['publication']['model']['generation']=2**53
    elif change=='empty':value['publication']={}
    elif change=='browser':value['publication']['browserProof']='PRIVATE_INPUT'
    elif change=='version':value['schemaVersion']=1
    else:value['gateDigest']='sha256:'+'a'*64
    with pytest.raises((m.InitializationError,ValueError)) as error:m.initialize(json.dumps(value),roots=roots)
    assert 'PRIVATE_INPUT' not in str(error.value)
    assert all(list(root.iterdir())==[] for root in roots.values())


@pytest.mark.parametrize('change',['model','harness','gate'])
def test_workload_readiness_rejects_changed_public_files(notebook_publication,roots,monkeypatch,change):
    publication,bundle=notebook_publication;value=config(publication)
    monkeypatch.setattr(m,'verify_mounts',lambda *args,**kwargs:None)
    raw=json.dumps(value);m.initialize(raw,roots=roots)
    if change=='model':path=roots['gate']/'bundle/model.json'
    elif change=='harness':path=roots['gate']/('harness-'+bundle.digest.removeprefix('sha256:'))/'mcp.json'
    else:path=roots['gate']/'bundle/identity.json'
    path.chmod(0o600);path.write_text('{}')
    with pytest.raises(m.InitializationError,match='^ConfidentialTrustedBundleMismatch$'):m.verify_ready(raw,roots=roots)


def test_artifact_command_accepts_only_reviewed_publication_json(notebook_publication,tmp_path,monkeypatch,capsys):
    import importlib.util,sys
    path=tmp_path/'public-publication.json';path.write_text(json.dumps(notebook_publication[0]))
    spec=importlib.util.spec_from_file_location('public_initializer_artifacts',ROOT/'scripts/confidential-artifacts.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    args=['confidential-artifacts.py','initializer-input','--owner','alice','--subject',
        '11111111-1111-4111-8111-111111111111','--workspace','default','--sandbox','notebook',
        '--publication',str(path)]
    monkeypatch.setattr(sys,'argv',args)
    assert module.main()==0
    value=json.loads(capsys.readouterr().out)
    assert value==config(notebook_publication[0])
    path.write_text('{"model":{},"model":{"apiKey":"PRIVATE_INPUT"}}')
    assert module.main()==1
    captured=capsys.readouterr()
    assert captured.out=='' and 'PRIVATE_INPUT' not in captured.err
