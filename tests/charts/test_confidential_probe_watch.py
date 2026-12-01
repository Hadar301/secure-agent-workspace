"""Guest observer fixtures use public synthetic identities only."""
import importlib.util
from pathlib import Path
import sys

import pytest

SOURCE = Path(__file__).resolve().parents[2] / "deploy/confidential/probe_watch.py"
spec = importlib.util.spec_from_file_location("confidential_probe_watch", SOURCE)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


@pytest.fixture
def fixture():
    identity = m.ProbeIdentity('example-workspace', 'initializer-abcde',
        '00000000-0000-4000-8000-000000000001', 'initializer',
        '00000000-0000-4000-8000-000000000002')
    owner = {'apiVersion':'batch/v1', 'kind':'Job', 'name':identity.job_name,
             'uid':identity.job_uid, 'controller':True}
    pod = {'apiVersion':'v1', 'kind':'Pod', 'metadata':{'namespace':identity.namespace,
        'name':identity.pod_name, 'uid':identity.pod_uid, 'ownerReferences':[owner]}}
    job = {'apiVersion':'batch/v1', 'kind':'Job', 'metadata':{'namespace':identity.namespace,
        'name':identity.job_name, 'uid':identity.job_uid, 'resourceVersion':'12'}}
    objects = {f'/api/v1/namespaces/{identity.namespace}/pods/{identity.pod_name}':pod,
        f'/apis/batch/v1/namespaces/{identity.namespace}/jobs/{identity.job_name}':job}
    return identity, objects, pod, job


@pytest.mark.parametrize('reason', sorted(m.FAILURES))
def test_first_failure_requests_normal_delete_before_slow_evidence(fixture, reason):
    identity, objects, _, _ = fixture
    calls = []
    stop = m.ProbeStop(identity)
    assert stop.observe(reason, objects.__getitem__, lambda *args:calls.append(args)) == reason
    assert calls == [(f'/apis/batch/v1/namespaces/{identity.namespace}/jobs/{identity.job_name}',
        {'apiVersion':'v1', 'kind':'DeleteOptions', 'propagationPolicy':'Foreground',
         'preconditions':{'uid':identity.job_uid, 'resourceVersion':'12'}})]
    # Simulate slow collection only after the deletion request has returned.
    calls.append('collect-evidence')
    assert stop.observe('CloudObservationFailed', objects.__getitem__, lambda *_:pytest.fail('duplicate delete')) == reason
    assert stop.delete_requested and calls[-1] == 'collect-evidence'


@pytest.mark.parametrize('target,field', [('pod','uid'),('pod','namespace'),('pod','name'),
    ('job','uid'),('job','namespace'),('job','name'),('job','resourceVersion'),
    ('owner','uid'),('owner','name'),('owner','kind'),('owner','apiVersion')])
def test_changed_identity_never_deletes(fixture, target, field):
    identity, objects, pod, job = fixture
    value = pod['metadata'] if target == 'pod' else job['metadata'] if target == 'job' else pod['metadata']['ownerReferences'][0]
    value[field] = '' if field == 'resourceVersion' else 'PRIVATE_INPUT'
    with pytest.raises(m.ProbeStopError, match='^GuestProbeFreshIdentityRejected$'):
        m.ProbeStop(identity).observe('FailedCreatePodSandbox', objects.__getitem__, lambda *_:pytest.fail('delete'))


def test_delete_rejection_has_safe_reason_and_no_fallback(fixture):
    identity, objects, _, _ = fixture
    stop = m.ProbeStop(identity)
    calls = []
    def reject(*args):
        calls.append(args)
        raise RuntimeError('PRIVATE_INPUT')
    with pytest.raises(m.ProbeStopError, match='^GuestProbeNormalDeleteFailed$'):
        stop.observe('FailedCreatePodSandbox', objects.__getitem__, reject)
    assert not stop.delete_requested and len(calls) == 1
    # A retry keeps the original failure and uses a fresh resource version.
    job = objects[next(p for p in objects if '/jobs/' in p)]
    job['metadata']['resourceVersion'] = '13'
    stop.observe('CloudObservationFailed', objects.__getitem__, lambda *args:calls.append(args))
    assert calls[-1][1]['preconditions']['resourceVersion'] == '13'
    assert stop.reason == 'FailedCreatePodSandbox'


def test_unrecognized_event_message_is_never_echoed(fixture):
    identity, objects, _, _ = fixture
    with pytest.raises(m.ProbeStopError, match='^GuestProbeFailureReasonRejected$'):
        m.ProbeStop(identity).observe('PRIVATE_INPUT', objects.__getitem__, lambda *_:pytest.fail('delete'))
