"""Confidential identity bootstrap cannot copy a proof into the workspace."""
import base64
import importlib.util
from pathlib import Path

import pytest

ROOT=Path(__file__).resolve().parents[2]


@pytest.fixture
def identity(monkeypatch):
    spec=importlib.util.spec_from_file_location('relay_browser_identity',ROOT/'charts/saw-workspace-relay/files/identity.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    for key,value in {'TRUSTEE_BROWSER_PROOF':'true','UI_NAMESPACE':'saw-ui-fixture',
        'INSTALLATION':'installation','BROWSER_PROOF_REGISTRATION':'0123456789abcdef'}.items():
        monkeypatch.setenv(key,value)
    return module


@pytest.mark.parametrize('change',[None,'owner','registration','extra','invalid','missing'])
def test_confidential_proof_only_reads_its_ui_secret(identity,monkeypatch,change):
    proof=base64.b64encode(('a'*64).encode()).decode()
    obj={'metadata':{'labels':{'saw.redhat.com/runtime-owner':'installation',
        'saw.redhat.com/registration':'0123456789abcdef'}},'data':{'relay-proof':proof}}
    if change=='owner':obj['metadata']['labels']['saw.redhat.com/runtime-owner']='foreign'
    elif change=='registration':obj['metadata']['labels']['saw.redhat.com/registration']='fedcba9876543210'
    elif change=='extra':obj['data']['api_key']='PRIVATE_INPUT'
    elif change=='invalid':obj['data']['relay-proof']=base64.b64encode(b'PRIVATE_INPUT').decode()
    elif change=='missing':obj['data']={}
    calls=[]
    def api(url,**kwargs):
        assert kwargs.get('method','GET')=='GET'
        calls.append(url)
        return obj
    monkeypatch.setattr(identity,'api',api)
    def no_write(*args,**kwargs):pytest.fail('confidential bootstrap attempted a proof write')
    monkeypatch.setattr(identity.secrets,'token_hex',no_write)
    if change:
        with pytest.raises(RuntimeError,match='^confidential browser proof is unavailable$'):
            identity.provision_browser_proof({},no_write,{})
    else:identity.provision_browser_proof({},no_write,{})
    assert calls==['https://kubernetes.default.svc/api/v1/namespaces/saw-ui-fixture/secrets/relay-browser-proof']
