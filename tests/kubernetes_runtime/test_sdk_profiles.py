"""Confidential controller SDK inputs track the approved gateway source."""
import importlib.util
import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('sdk_profiles', ROOT / 'kubernetes-runtime/sdk_profiles.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def test_confidential_sdk_matches_the_gateway_pin_and_complete_generator_inputs():
    revision, name = M.PROFILES['confidential']
    source = yaml.safe_load((ROOT / 'deploy/confidential/source-lock.yaml').read_text())
    assert revision == source['base']['openshell']
    lock = json.loads((ROOT / 'kubernetes-runtime' / name).read_text())
    assert set(lock) == {'proto/' + value + '.proto' for value in [
        'openshell', 'datamodel', 'sandbox', 'options', 'extension', 'credential_driver'
    ]} | {'tasks/scripts/generate_python_proto.py'}
    assert all(re.fullmatch('[a-f0-9]{64}', value) for value in lock.values())


def test_stock_profile_and_its_existing_lock_stay_available():
    assert M.PROFILES['stock'] == ('305c8b3d7bbdb97a6f2f7264c3ad43b0087c307f', 'sdk-lock.json')
    lock = json.loads((ROOT / 'kubernetes-runtime/sdk-lock.json').read_text())
    assert lock['proto/openshell.proto'] == 'efc7842c224157acdab9811f089e25b956ae188dc0e5a45320a5dcd43b1f2133'
    assert M.PROFILES['stock'][1] != M.PROFILES['confidential'][1]


def test_runtime_build_context_includes_each_sdk_input():
    entries=(ROOT/'kubernetes-runtime/Containerfile.dockerignore').read_text().splitlines()
    for name in ['build-sdk.py','sdk_profiles.py','sdk-lock.json','sdk-confidential-lock.json']:
        assert '!kubernetes-runtime/'+name in entries


def test_packaged_projector_imports_canonical_attestation_without_copy(tmp_path):
    import shutil,sys
    from saw_kubernetes import attestation
    path=tmp_path/'saw_workspace.py'
    shutil.copy2(ROOT/'charts/saw-users/files/workspace.py',path)
    spec=importlib.util.spec_from_file_location('packaged_workspace_for_test',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    assert not (tmp_path/'attestation.py').exists()
    assert module._attestation_module() is attestation
