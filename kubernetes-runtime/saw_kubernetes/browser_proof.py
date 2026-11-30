"""Public binding and fixed startup for a measured workload UI proof.

This module never reads Vault, KBS, Kubernetes Secrets, or proof values.
Metadata is not evidence. Trustee must bind the complete measured launch to
this registration before it can release the named resource.
"""
import copy
import shlex

from . import attestation

FIELDS = {'schemaVersion', 'owner', 'subject', 'registration', 'slot', 'resource'}
COMMAND = 'exec openclaw gateway run --bind loopback --port 18789'


class BrowserProofError(ValueError):
    """Fixed reasons only."""


def configuration(identity):
    return validate({
        'schemaVersion': 1, 'owner': identity['owner'], 'subject': identity['subject'],
        'registration': identity['registration'],
        'slot': identity['workspace'] + '/' + identity['sandbox'],
        'resource': attestation.resource(identity['owner'], identity['registration'], 'browser-proof'),
    }, identity)


def validate(value, identity):
    try:
        expected = {
            'schemaVersion': 1, 'owner': identity['owner'], 'subject': identity['subject'],
            'registration': identity['registration'],
            'slot': identity['workspace'] + '/' + identity['sandbox'],
            'resource': attestation.resource(identity['owner'], identity['registration'], 'browser-proof'),
        }
        if (not isinstance(value, dict) or set(value) != FIELDS
                or attestation.canonical(value) != attestation.canonical(expected)):
            raise ValueError()
        return copy.deepcopy(value)
    except (ValueError, TypeError, KeyError):
        raise BrowserProofError('ConfidentialBrowserProofBindingRejected') from None


def startup(script, binding, identity):
    public = validate(binding, identity)
    if not isinstance(script, str) or script.count(COMMAND) != 1:
        raise BrowserProofError('ConfidentialBrowserProofCommandRejected')
    replacement = ('exec /usr/local/bin/saw-credential-proxy browser-proof-exec --binding-json '
        + shlex.quote(attestation.canonical(public))
        + ' --public-config "$OPENCLAW_CONFIG_PATH" -- openclaw gateway run --bind loopback --port 18789')
    return script.replace(COMMAND, replacement)
