"""Check source preparation without a cluster or registry credentials."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('prepare_native_supervisor', ROOT / 'scripts/prepare-native-supervisor.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
build_spec = importlib.util.spec_from_file_location(
    'build_native_confidential_supervisor', ROOT / 'scripts/build-native-confidential-supervisor.py')
build = importlib.util.module_from_spec(build_spec)
build_spec.loader.exec_module(build)


@pytest.fixture
def source(tmp_path, monkeypatch):
    root = tmp_path / 'saw'
    checkout = tmp_path / 'openshell'
    checkout.mkdir()
    files = ['deploy/confidential/openshell-confidential.patch',
             'deploy/confidential/native-supervisor.patch', 'deploy/confidential/native-credentials.rs']
    for name in files:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    lock = {'base':{'openshell':'a'*40}, 'nativeCredentials':{'files':[
        {'path':name, 'sha256':hashlib.sha256((root/name).read_bytes()).hexdigest()} for name in files]}}
    (root/'deploy/confidential/source-lock.yaml').write_text(yaml.safe_dump(lock))
    calls = []
    def git(path, *args):
        calls.append(args)
        if args == ('rev-parse','HEAD'):return 'a'*40
        if args == ('rev-parse','--show-toplevel'):return str(checkout)
        return ''
    monkeypatch.setattr(m,'ROOT',root)
    monkeypatch.setattr(m,'git',git)
    return root, checkout, calls


def test_default_checks_without_editing(source):
    root, checkout, calls = source
    before = {p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()}
    result = m.prepare(checkout)
    assert result['status'] == 'checked' and not result['qualified']
    assert not result['clusterChanged'] and not result['imageBuilt']
    assert calls[-1][0:2] == ('apply','--check')
    assert len(list(checkout.iterdir())) == 0
    assert before == {p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()}


def test_apply_materializes_only_the_canonical_module(source):
    root, checkout, calls = source
    (checkout/'crates/openshell-supervisor/src').mkdir(parents=True)
    assert m.prepare(checkout, apply=True)['status'] == 'prepared'
    assert calls[-1][0] == 'apply' and '--check' not in calls[-1]
    assert (checkout/'crates/openshell-supervisor/src/confidential_credentials.rs').read_bytes() == (root/'deploy/confidential/native-credentials.rs').read_bytes()


@pytest.mark.parametrize('change', ['revision','dirty','root'])
def test_changed_source_is_rejected_before_mutation(source, monkeypatch, change):
    _, checkout, calls = source
    original = m.git
    def altered(path,*args):
        if change == 'revision' and args == ('rev-parse','HEAD'):return 'b'*40
        if change == 'dirty' and args[0] == 'status':return ' M PRIVATE_INPUT'
        if change == 'root' and args == ('rev-parse','--show-toplevel'):return str(checkout.parent)
        return original(path,*args)
    monkeypatch.setattr(m,'git',altered)
    with pytest.raises(m.PreparationError) as error:m.prepare(checkout,apply=True)
    assert 'PRIVATE_INPUT' not in str(error.value)
    assert not any(v[0]=='apply' for v in calls)


def test_changed_input_or_existing_module_is_rejected(source):
    root, checkout, calls = source
    path = root/'deploy/confidential/native-credentials.rs'
    original = path.read_bytes()
    path.write_text('PRIVATE_INPUT')
    with pytest.raises(m.PreparationError,match='^NativeSupervisorInputChanged$'):m.prepare(checkout)
    path.write_bytes(original)
    module=checkout/'crates/openshell-supervisor/src/confidential_credentials.rs'
    module.parent.mkdir(parents=True)
    module.write_text('PRIVATE_INPUT')
    with pytest.raises(m.PreparationError,match='^NativeSupervisorModuleAlreadyExists$'):m.prepare(checkout)
    assert module.read_text() == 'PRIVATE_INPUT'


def test_raw_git_errors_are_never_exposed(tmp_path, monkeypatch):
    def rejected(*args, **kwargs):return subprocess.CompletedProcess(args[0],1,'PRIVATE_INPUT','PRIVATE_INPUT')
    monkeypatch.setattr(m.subprocess,'run',rejected)
    with pytest.raises(m.PreparationError,match='^NativeSupervisorSourceCommandRejected$'):
        m.git(tmp_path,'apply','--check')


def test_candidate_lock_pins_real_inputs_and_remains_unqualified():
    lock = yaml.safe_load((ROOT/'deploy/confidential/source-lock.yaml').read_text())
    candidate = lock['nativeCredentials']
    assert candidate['status'] == 'source-candidate-unqualified'
    assert candidate['liveActivation'] is False and candidate['startupDeadlineSeconds'] == 300
    for entry in candidate['files']:
        assert hashlib.sha256((ROOT/entry['path']).read_bytes()).hexdigest() == entry['sha256']
    assert all(value is None for value in lock['qualified'].values())
    assert '[lib]\npath = "../native-credentials.rs"' in (ROOT/'deploy/confidential/native-credentials-test/Cargo.toml').read_text()


def test_native_supervisor_build_recipe_is_pinned_and_unqualified():
    lock = yaml.safe_load((ROOT/'deploy/confidential/source-lock.yaml').read_text())
    candidate = lock['nativeCredentials']['imageBuild']
    assert candidate['status'] == 'local-build-recipe-only'
    assert candidate['platform'] == 'linux/amd64'
    assert candidate['baseImage'] == 'pinned-source:deploy/docker/Dockerfile.supervisor'
    assert candidate['publication'] is False and candidate['liveActivation'] is False
    for entry in candidate['files']:
        assert hashlib.sha256((ROOT/entry['path']).read_bytes()).hexdigest() == entry['sha256']
    assert build.load_lock() == lock['base']['openshell']


def test_native_supervisor_recipe_requires_pinned_base_and_expected_entrypoint(tmp_path):
    source = tmp_path/'openshell'
    dockerfile = source/'deploy/docker/Dockerfile.supervisor'
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text(
        'ARG SUPERVISOR_BASE_IMAGE=registry.example.test/base@sha256:' + 'a'*64 + '\n'
        'COPY --chmod=0555 deploy/docker/.build/prebuilt-binaries/${TARGETARCH}/openshell-supervisor /openshell-supervisor\n'
        'ENTRYPOINT ["/openshell-supervisor"]\n')
    assert build.verify_container_recipe(source) == 'registry.example.test/base@sha256:' + 'a'*64
    dockerfile.write_text(dockerfile.read_text().replace('ENTRYPOINT ["/openshell-supervisor"]',
                                                         'ENTRYPOINT ["/other-binary"]'))
    with pytest.raises(build.BuildError, match='^NativeSupervisorContainerRecipeRejected$'):
        build.verify_container_recipe(source)


def test_native_supervisor_builder_rejects_wrong_host_before_source_access(tmp_path, monkeypatch):
    monkeypatch.setattr(build.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(build.platform, 'machine', lambda: 'arm64')
    with pytest.raises(build.BuildError, match='^NativeSupervisorBuildRequiresLinuxAmd64$'):
        build.build(tmp_path/'missing-source', 'candidate:test', 'podman')
