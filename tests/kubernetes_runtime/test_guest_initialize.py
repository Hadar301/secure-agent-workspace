"""Public guest initialization reuses the enrolled SAW gate and preserves data."""
import json
import os
from pathlib import Path

import pytest

from saw_kubernetes import guest_initialize as m


@pytest.fixture
def public():
    identity = m.shared.tool_gate_identity('alice', '11111111-1111-4111-8111-111111111111', 'default', 'notebook')
    files, _, digest, _ = m.shared.tool_gate_bundle(Path(m.shared.__file__).parent, identity, whole_volume=True)
    return {'schemaVersion': 1, 'owner': 'alice', 'subject': identity['subject'],
            'workspace': 'default', 'sandbox': 'notebook', 'gateDigest': digest}, files


@pytest.fixture
def roots(tmp_path):
    result = {role: tmp_path / role for role in m.ROOTS}
    for path in result.values():
        path.mkdir()
        # macOS inherits /private/tmp's group. Match the test process here;
        # production still requires the exact guest numeric ownership.
        os.chown(path, -1, os.getegid())
    return result


@pytest.mark.parametrize('change', ['extra-key', 'bad-digest', 'foreign-owner', 'duplicate'])
def test_rejected_input_writes_nothing(public, roots, change):
    value, _ = public
    if change == 'extra-key': value['apiKey'] = 'private-input'
    elif change == 'bad-digest': value['gateDigest'] = 'sha256:' + 'a' * 64
    elif change == 'foreign-owner': value['owner'] = 'bob'
    raw = json.dumps(value)
    if change == 'duplicate': raw = raw[:-1] + ',"owner":"bob"}'
    with pytest.raises(m.InitializationError) as error:
        m.initialize(raw, roots=roots)
    assert 'private-input' not in str(error.value)
    assert all(list(root.iterdir()) == [] for root in roots.values())


def test_publication_reuses_the_real_bundle_and_preserves_audit(public, roots, monkeypatch):
    value, files = public
    checked = []
    monkeypatch.setattr(m, 'verify_mounts', lambda roots: checked.append(True))
    assert m.initialize(json.dumps(value), roots=roots) == value['gateDigest']
    log = roots['audit'] / 'log/tool-actions.jsonl'
    log.write_text('existing audit data\n')
    inode = (roots['gate'] / 'bundle').stat().st_ino
    assert m.initialize(json.dumps(value), roots=roots) == value['gateDigest']
    assert (roots['gate'] / 'bundle').stat().st_ino == inode
    assert log.read_text() == 'existing audit data\n'
    assert list(roots['work'].iterdir()) == []
    m.prepare_gate.verify(roots['gate'] / 'bundle', files)
    assert len(checked) == 4


def test_unsafe_audit_link_is_rejected_before_gate_publication(public, roots, monkeypatch, tmp_path):
    value, _ = public
    monkeypatch.setattr(m, 'verify_mounts', lambda roots: None)
    external = tmp_path / 'external'
    external.mkdir()
    (roots['audit'] / 'log').symlink_to(external, target_is_directory=True)
    with pytest.raises(m.InitializationError, match='^ConfidentialInitializerPublicationFailed$'):
        m.initialize(json.dumps(value), roots=roots)
    assert list(roots['gate'].iterdir()) == [] and list(external.iterdir()) == []


def test_mount_gate_rejects_host_directories_before_any_write(public, roots):
    value, _ = public
    with pytest.raises(m.InitializationError, match='^ConfidentialInitializerMountRejected$'):
        m.initialize(json.dumps(value), roots=roots)
    assert all(list(root.iterdir()) == [] for root in roots.values())


@pytest.mark.parametrize('change', ['valid', 'read-only', 'subtree', 'filesystem', 'user', 'shared-device', 'permissions'])
def test_guest_mount_contract(public, roots, tmp_path, monkeypatch, change):
    import os
    import stat
    from types import SimpleNamespace

    mountinfo = tmp_path / 'mountinfo'
    metadata, rows = {}, []
    for index, root in enumerate(roots.values(), start=1):
        metadata[str(root)] = SimpleNamespace(st_mode=stat.S_IFDIR | 0o2770, st_ino=2,
            st_uid=0, st_gid=65534, st_dev=os.makedev(8, index))
        rows.append(f'{index} 0 8:{index} / {root} rw - ext4 /dev/disk{index} rw')
    if change == 'read-only': rows[1] = rows[1].replace(' rw ', ' ro ')
    elif change == 'subtree': rows[1] = rows[1].replace(' / ', ' /subdirectory ')
    elif change == 'filesystem': rows[1] = rows[1].replace('ext4', 'xfs')
    elif change == 'shared-device': metadata[str(roots['gate'])].st_dev = metadata[str(roots['work'])].st_dev
    elif change == 'permissions': metadata[str(roots['gate'])].st_mode = stat.S_IFDIR | 0o777
    mountinfo.write_text('\n'.join(rows) + '\n')
    monkeypatch.setattr(m.os, 'geteuid', lambda: 0 if change == 'user' else 65534)
    monkeypatch.setattr(m.os, 'getegid', lambda: 65534)
    original = Path.lstat
    monkeypatch.setattr(Path, 'lstat', lambda self: metadata[str(self)] if str(self) in metadata else original(self))
    if change == 'valid':
        m.verify_mounts(roots, mountinfo)
    else:
        with pytest.raises(m.InitializationError, match='^ConfidentialInitializerMountRejected$'):
            m.verify_mounts(roots, mountinfo)


def test_initializer_timeout_has_a_safe_status_and_clears_alarm(monkeypatch, capsys):
    alarms = []
    monkeypatch.setattr(m.os, 'umask', lambda _: None)
    monkeypatch.setattr(m.signal, 'alarm', alarms.append)
    def blocked(raw, **kwargs):
        m._timed_out(None, None)
    monkeypatch.setattr(m, 'initialize', blocked)
    assert m.main() == 75
    assert alarms == [300, 0]
    assert capsys.readouterr().err.strip() == 'ConfidentialInitializerTimedOut'


def test_public_input_generation_matches_the_compiler_bundle(public):
    value, _ = public
    assert m.configuration(value['owner'], value['subject'], value['workspace'], value['sandbox']) == value


def test_public_artifact_command_uses_the_same_generator(public, monkeypatch, capsys):
    import importlib.util
    import sys
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location('initializer_artifacts', root / 'scripts/confidential-artifacts.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    value, _ = public
    monkeypatch.setattr(sys, 'argv', ['confidential-artifacts.py', 'initializer-input',
        '--owner', value['owner'], '--subject', value['subject'],
        '--workspace', value['workspace'], '--sandbox', value['sandbox']])
    assert module.main() == 0
    assert json.loads(capsys.readouterr().out) == value


def test_foreign_owner_cannot_replace_an_initialized_gate(public, roots, monkeypatch):
    value, files = public
    monkeypatch.setattr(m, 'verify_mounts', lambda roots: None)
    m.initialize(json.dumps(value), roots=roots)
    other = m.configuration('bob', '22222222-2222-4222-8222-222222222222', 'default', 'notebook')
    with pytest.raises(m.InitializationError, match='^ConfidentialInitializerPublicationFailed$'):
        m.initialize(json.dumps(other), roots=roots)
    m.prepare_gate.verify(roots['gate'] / 'bundle', files)


def test_ready_check_preserves_existing_files(public, roots, monkeypatch):
    value, _ = public
    monkeypatch.setattr(m, 'verify_mounts', lambda roots, **kwargs: None)
    m.initialize(json.dumps(value), roots=roots)
    log = roots['audit'] / 'log/tool-actions.jsonl'
    log.write_text('retained audit record\n')
    before = {str(p.relative_to(root)): (p.stat().st_ino, p.stat().st_mtime_ns)
              for root in roots.values() for p in root.rglob('*')}
    def denied(*args, **kwargs):
        raise AssertionError('readiness must not write')
    monkeypatch.setattr(m.os, 'mkdir', denied)
    monkeypatch.setattr(m.os, 'fsync', denied)
    monkeypatch.setattr(m.prepare_gate, 'publish_tree', denied)
    original = m.os.open
    def read_only(path, flags, *args, **kwargs):
        assert not flags & (m.os.O_WRONLY | m.os.O_RDWR | m.os.O_CREAT | m.os.O_TRUNC)
        return original(path, flags, *args, **kwargs)
    monkeypatch.setattr(m.os, 'open', read_only)
    assert m.verify_ready(json.dumps(value), roots=roots) == value['gateDigest']
    after = {str(p.relative_to(root)): (p.stat().st_ino, p.stat().st_mtime_ns)
             for root in roots.values() for p in root.rglob('*')}
    assert before == after
    assert log.read_text() == 'retained audit record\n'


def test_ready_check_never_initializes_missing_data(public, roots, monkeypatch):
    value, _ = public
    monkeypatch.setattr(m, 'verify_mounts', lambda roots, **kwargs: None)
    with pytest.raises(m.InitializationError, match='^ConfidentialTrustedBundleMismatch$'):
        m.verify_ready(json.dumps(value), roots=roots)
    assert all(not list(root.iterdir()) for root in roots.values())


@pytest.mark.parametrize('available', [True, False])
def test_mount_wait_has_a_fixed_deadline(monkeypatch, available):
    elapsed, calls = [0], []
    def mounts(roots, **kwargs):
        calls.append(kwargs)
        if not available or len(calls) < 3:
            raise m.InitializationError('ConfidentialInitializerMountRejected')
    monkeypatch.setattr(m, 'verify_mounts', mounts)
    def advance(seconds):
        elapsed[0] += seconds
    if available:
        m.wait_mounts(read_only_gate=True, timeout=3, clock=lambda: elapsed[0], sleep=advance)
        assert elapsed[0] == 2 and len(calls) == 3
    else:
        with pytest.raises(m.InitializationError, match='^ConfidentialInitializerMountUnavailable$'):
            m.wait_mounts(read_only_gate=True, timeout=3, clock=lambda: elapsed[0], sleep=advance)
        assert elapsed[0] == 3 and len(calls) == 4
    assert all(call == {'read_only_gate': True} for call in calls)


@pytest.mark.parametrize('args', [['--private-value'], ['--verify-only', '--private-value'], 'private-value'])
def test_main_rejects_unknown_arguments_without_exposing_them(args, capsys):
    assert m.main(args) == 64
    output = capsys.readouterr()
    assert output.out == ''
    assert output.err == 'ConfidentialInitializerInputRejected\n'


def test_main_verify_path_uses_the_bounded_read_only_check(monkeypatch, capsys):
    calls, alarms = [], []
    monkeypatch.setattr(m.os, 'umask', lambda _: None)
    monkeypatch.setattr(m.signal, 'alarm', alarms.append)
    monkeypatch.setenv(m.ENVIRONMENT, 'public-input')
    monkeypatch.setattr(m, 'verify_ready', lambda raw, **kw: calls.append((raw, kw)))
    assert m.main(['--verify-only']) == 0
    assert calls == [('public-input', {'wait': True})]
    assert alarms == [300, 0]
    assert capsys.readouterr().out == 'ConfidentialVolumesReady\n'
