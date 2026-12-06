"""Public browser references never contain the private UI proof."""
import copy

import pytest

from saw_kubernetes import attestation as a,browser_proof as m,storage_contract
from .test_storage_driver import ready,enrolled,setup,bound_setup,bound


def test_browser_resource_is_inside_the_enrolled_boundary(ready):
    ready['browserProof']=m.configuration(ready['identity'])
    assert storage_contract.validate(ready)==ready
    previous=storage_contract.launch_inputs_digest(ready)
    without=copy.deepcopy(ready);del without['browserProof']
    assert previous!=storage_contract.launch_inputs_digest(without)
    script='prepare-public-config\n'+m.COMMAND+'\n'
    result=m.startup(script,ready['browserProof'],ready['identity'])
    assert 'saw-browser-proof --binding-json' in result
    assert ' --public-config "$OPENCLAW_CONFIG_PATH" -- openclaw gateway run' in result
    assert 'relay-proof' not in result and 'api_key' not in result
    assert result==m.startup(script,ready['browserProof'],ready['identity'])


@pytest.mark.parametrize('field',['owner','subject','registration','slot','resource','schemaVersion','extra'])
def test_changed_or_foreign_browser_reference_is_rejected(ready,field):
    ready['browserProof']=m.configuration(ready['identity'])
    ready['browserProof'][field]='PRIVATE_INPUT'
    with pytest.raises(storage_contract.StorageContractError) as error:
        storage_contract.validate(ready)
    assert str(error.value)=='ConfidentialBrowserProofBindingRejected'


@pytest.mark.parametrize('resource',['inference','web-search','image-policy'])
def test_provider_and_public_policy_are_not_browser_resources(ready,resource):
    value=m.configuration(ready['identity'])
    value['resource']=a.resource(ready['identity']['owner'],ready['identity']['registration'],resource)
    with pytest.raises(m.BrowserProofError,match='^ConfidentialBrowserProofBindingRejected$'):
        m.validate(value,ready['identity'])


@pytest.mark.parametrize('script',['','openclaw gateway run',m.COMMAND+'\n'+m.COMMAND])
def test_unexpected_command_shape_fails_with_fixed_reason(ready,script):
    with pytest.raises(m.BrowserProofError,match='^ConfidentialBrowserProofCommandRejected$'):
        m.startup(script,m.configuration(ready['identity']),ready['identity'])


def test_browser_source_inventory_stays_unqualified_and_pinned():
    import hashlib,yaml
    from pathlib import Path
    root=Path(__file__).resolve().parents[2]
    lock=yaml.safe_load((root/'deploy/confidential/source-lock.yaml').read_text())
    browser=lock['confidentialBrowserProof']
    assert browser['status']=='source-and-local-image-build-only'
    assert browser['providerResourcesPermitted'] is False
    assert all(value is None for value in lock['qualified'].values())
    assert '@sha256:' in browser['workloadBaseImage']
    files = {entry['path']: entry['sha256'] for entry in browser['files']}
    required = {
        'deploy/confidential/workload.Containerfile',
        'credential-proxy/go.mod',
        'credential-proxy/go.sum',
        'credential-proxy/cmd/saw-browser-proof/main.go',
        'credential-proxy/internal/browserproof/binding.go',
        'credential-proxy/internal/browserproof/command.go',
        'credential-proxy/internal/browserproof/loader.mjs',
        'credential-proxy/internal/browserproof/memory_linux.go',
        'credential-proxy/internal/browserproof/memory_other.go',
        'credential-proxy/internal/browserproof/run.go',
        'credential-proxy/internal/cdh/cdh.go',
    }
    assert required <= files.keys()
    recipe = (root/'deploy/confidential/workload.Containerfile').read_text()
    assert './cmd/saw-browser-proof' in recipe
    assert 'cmd/saw-credential-proxy' not in recipe
    assert 'internal/proxy' not in recipe
    for path, digest in files.items():
        assert hashlib.sha256((root/path).read_bytes()).hexdigest()==digest
