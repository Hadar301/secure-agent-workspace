"""Stop an owned guest probe before slow evidence collection.

This helper uses normal Job deletion with UID/resource-version preconditions.
It has no launch, finalizer, cloud, credential or force-delete operation.
Call observe before waiting for cloud threads or collecting logs. A successful
DELETE request is not proof of cleanup; poll both API and cloud state afterward.
"""
from dataclasses import dataclass
import uuid

FAILURES = frozenset({"FailedCreatePodSandbox", "InitializerPodFailed",
                      "InitializerObservationDeadlineExceeded", "CloudObservationFailed"})


class ProbeStopError(ValueError):
    """Fixed public reason. Never include an Event message or API response."""


@dataclass(frozen=True)
class ProbeIdentity:
    namespace: str
    pod_name: str
    pod_uid: str
    job_name: str
    job_uid: str

    def __post_init__(self):
        import re
        for name in (self.namespace, self.pod_name, self.job_name):
            if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", name):
                raise ProbeStopError("GuestProbeIdentityRejected")
        try:
            for value in (self.pod_uid, self.job_uid):
                if str(uuid.UUID(value)) != value or uuid.UUID(value).int == 0:
                    raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ProbeStopError("GuestProbeIdentityRejected") from None


class ProbeStop:
    """One serialized observer; no new launch is permitted after a failure."""

    def __init__(self, identity):
        if not isinstance(identity, ProbeIdentity):
            raise ProbeStopError("GuestProbeIdentityRejected")
        self.identity = identity
        self.reason = None
        self.delete_requested = False

    def observe(self, reason, read, delete):
        """Request deletion first. Caller may then collect slow evidence.

        read(path) returns fresh API objects; delete(path, body) must fail on
        API rejection. Neither callback may print API bodies or raw stderr.
        On API failure the caller must stop launch work and report the fixed
        error. Retrying this method uses the same owned identities only.
        """
        if reason not in FAILURES:
            raise ProbeStopError("GuestProbeFailureReasonRejected")
        if self.reason is None:
            self.reason = reason
        if self.delete_requested:
            return self.reason
        i = self.identity
        pod_path = f"/api/v1/namespaces/{i.namespace}/pods/{i.pod_name}"
        job_path = f"/apis/batch/v1/namespaces/{i.namespace}/jobs/{i.job_name}"
        try:
            pod, job = read(pod_path), read(job_path)
            pm, jm = pod['metadata'], job['metadata']
            owner, = [v for v in pm['ownerReferences'] if v.get('controller') is True]
            if (pod.get('kind') != 'Pod' or pod.get('apiVersion') != 'v1'
                    or job.get('kind') != 'Job' or job.get('apiVersion') != 'batch/v1'
                    or pm['namespace'] != i.namespace or pm['name'] != i.pod_name
                    or pm['uid'] != i.pod_uid or jm['namespace'] != i.namespace
                    or jm['name'] != i.job_name or jm['uid'] != i.job_uid
                    or owner['uid'] != i.job_uid or owner['name'] != i.job_name
                    or owner['kind'] != 'Job' or owner['apiVersion'] != 'batch/v1'
                    or not isinstance(jm['resourceVersion'], str)
                    or not jm['resourceVersion']):
                raise ValueError()
        except Exception:
            raise ProbeStopError("GuestProbeFreshIdentityRejected") from None
        options = {'apiVersion': 'v1', 'kind': 'DeleteOptions',
                   'propagationPolicy': 'Foreground',
                   'preconditions': {'uid': i.job_uid, 'resourceVersion': jm['resourceVersion']}}
        try:
            delete(job_path, options)
        except Exception:
            raise ProbeStopError("GuestProbeNormalDeleteFailed") from None
        self.delete_requested = True
        return self.reason
