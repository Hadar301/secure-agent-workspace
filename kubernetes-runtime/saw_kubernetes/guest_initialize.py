"""Initialize the reviewed public gate inside one confidential guest.

The measured command pins the public input. CSI admission and the launch
approval bind the three actual disk identities. This process checks the guest
mounts and creates only the standard gate bundle and local audit directory.
"""
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import uuid
import time

from . import prepare_gate,harness
from .core import shared

ENVIRONMENT = "SAW_CONFIDENTIAL_INITIALIZER_JSON"
ROOTS = {role: Path("/" + role) for role in ("work", "gate", "audit")}


class InitializationError(ValueError):
    """Only fixed status reasons leave the initializer."""


def public_input(raw):
    try:
        if not isinstance(raw, str) or len(raw.encode()) > 131072:
            raise ValueError()
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError()
                result[key] = value
            return result
        value = json.loads(raw, object_pairs_hook=unique)
        if (not isinstance(value, dict)
                or set(value) not in ({"schemaVersion", "owner", "subject", "workspace", "sandbox", "gateDigest"},
                                     {"schemaVersion", "owner", "subject", "workspace", "sandbox", "gateDigest", "publication"})
                or type(value["schemaVersion"]) is not int or value["schemaVersion"] != (2 if "publication" in value else 1)
                or str(uuid.UUID(value["subject"])) != value["subject"]
                or not isinstance(value["gateDigest"], str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", value["gateDigest"])):
            raise ValueError()
        for key in ("owner", "workspace", "sandbox"):
            if not isinstance(value[key], str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value[key]):
                raise ValueError()
        if 'publication' in value:
            publication=value['publication']
            if not isinstance(publication,dict) or not publication or set(publication)-{'harness','model'}:raise ValueError()
            if 'model' in publication:
                model=publication['model']
                if not isinstance(model,dict) or set(model)!={'model','generation'}:raise ValueError()
                prepare_gate.model_selection(model['model'],model['generation'])
            publication_harness(value)
        return value
    except (ValueError, TypeError, KeyError, AttributeError,shared.InstallerError):
        raise InitializationError("ConfidentialInitializerInputRejected") from None


def configuration(owner, subject, workspace, sandbox, *, publication=None):
    """Build the public measured input from the canonical whole-volume bundle."""
    value = {"schemaVersion": 1, "owner": owner, "subject": subject,
             "workspace": workspace, "sandbox": sandbox, "gateDigest": "sha256:" + "0" * 64}
    if publication is not None:
        value.update(schemaVersion=2,publication=publication)
    public_input(json.dumps(value))
    identity = shared.tool_gate_identity(owner, subject, workspace, sandbox)
    try:
        _, _, value["gateDigest"], _ = shared.tool_gate_bundle(
            Path(shared.__file__).parent, identity, harness_rules=harness.tool_rules(publication_harness(value)),whole_volume=True)
    except (OSError, ValueError, shared.InstallerError):
        raise InitializationError("ConfidentialInitializerBundleUnavailable") from None
    return value


def verify_mounts(roots=ROOTS, mountinfo=Path("/proc/self/mountinfo"), *, read_only_gate=False):
    """Require three distinct writable ext4 roots initialized by the helper."""
    try:
        if (type(read_only_gate) is not bool or os.geteuid() != 65534
                or os.getegid() != 65534 or set(roots) != set(ROOTS)):
            raise ValueError()
        with mountinfo.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError()
        rows = [line.split() for line in raw.decode("ascii").splitlines()]
        seen = set()
        for role, root in roots.items():
            info = root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_ino != 2
                    or info.st_uid != 0 or info.st_gid != 65534
                    or stat.S_IMODE(info.st_mode) != 0o2770 or info.st_dev in seen):
                raise ValueError()
            seen.add(info.st_dev)
            matches = [row for row in rows if len(row) >= 10 and row[4] == str(root)]
            if len(matches) != 1:
                raise ValueError()
            row = matches[0]
            separator = row.index("-")
            device = str(os.major(info.st_dev)) + ":" + str(os.minor(info.st_dev))
            mode = "ro" if read_only_gate and role == "gate" else "rw"
            if (row[2] != device or row[3] != "/" or mode not in row[5].split(",")
                    or row[separator + 1] != "ext4"
                    or (mode == "rw" and "rw" not in row[separator + 3].split(","))):
                raise ValueError()
    except (ValueError, TypeError, IndexError, OSError, UnicodeError):
        raise InitializationError("ConfidentialInitializerMountRejected") from None


def _audit(root, *, create=True):
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if create:
            try:
                os.mkdir("log", 0o700, dir_fd=directory)
            except FileExistsError:
                pass
        log = os.open("log", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(log)
            if (info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                    or stat.S_IMODE(info.st_mode) not in {0o700, 0o2700}):
                raise InitializationError("ConfidentialInitializerAuditRejected")
            flags = ((os.O_WRONLY | os.O_APPEND | os.O_CREAT) if create else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open("tool-actions.jsonl", flags, 0o600, dir_fd=log)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise InitializationError("ConfidentialInitializerAuditRejected")
                if create:
                    os.fsync(fd)
            finally:
                os.close(fd)
            if create:
                os.fsync(log)
        finally:
            os.close(log)
        if create:
            os.fsync(directory)
    finally:
        os.close(directory)


def publication_harness(value):
    """Read one measured inline bundle through the canonical BOM validator."""
    selected=value.get('publication',{}).get('harness')
    if selected is None:return None
    if (not isinstance(selected,dict) or set(selected)!={'name','digest','bom'}
            or not isinstance(selected['name'],str) or not isinstance(selected['digest'],str)
            or not re.fullmatch(r'sha256:[a-f0-9]{64}',selected['digest'])
            or not isinstance(selected['bom'],dict) or not selected['bom'] or len(selected['bom'])>256):raise ValueError()
    for key,raw in selected['bom'].items():
        if (not isinstance(key,str) or not isinstance(raw,str)
                or key!='harness-index.yaml' and not key.startswith('harness__'+selected['name']+'__')):raise ValueError()
    profiles,raw,index=shared.split_bom_files(selected['bom'])
    bundles=harness.read_bundles(raw,index)
    if profiles or set(bundles)!={selected['name']} or bundles[selected['name']].digest!=selected['digest']:raise ValueError()
    return bundles[selected['name']]


def _verify_publication(value,roots,files):
    publication=value.get('publication',{})
    prepare_gate.verify(roots['gate']/'bundle',files,model_selector='model' in publication)
    if 'model' in publication:
        path=roots['gate']/'bundle/model.json'
        if path.is_symlink() or not path.is_file() or path.stat().st_size>4096:raise ValueError()
        if json.loads(path.read_text())!=publication['model']:raise ValueError()
    bundle=publication_harness(value)
    if bundle is not None:
        prepare_gate.verify(roots['gate']/('harness-'+bundle.digest.removeprefix('sha256:')),harness.bundle_tree(bundle))


def _bundle(raw):
    value = public_input(raw)
    identity = shared.tool_gate_identity(value["owner"], value["subject"], value["workspace"], value["sandbox"])
    assets = Path(shared.__file__).parent
    try:
        files, _, digest, _ = shared.tool_gate_bundle(assets, identity, harness_rules=harness.tool_rules(publication_harness(value)),whole_volume=True)
    except (OSError, ValueError, shared.InstallerError):
        raise InitializationError("ConfidentialInitializerBundleUnavailable") from None
    if digest != value["gateDigest"]:
        raise InitializationError("ConfidentialInitializerBundleMismatch")
    return value, files, digest


def wait_mounts(roots=ROOTS, *, read_only_gate=False, timeout=240, clock=time.monotonic, sleep=time.sleep):
    """Wait for CSI mounts without changing ownership or weakening their checks."""
    if type(timeout) is not int or not 1 <= timeout <= 240:
        raise InitializationError("ConfidentialInitializerInputRejected")
    deadline = clock() + timeout
    while True:
        try:
            verify_mounts(roots, read_only_gate=read_only_gate)
            return
        except InitializationError:
            remaining = deadline - clock()
            if remaining <= 0:
                raise InitializationError("ConfidentialInitializerMountUnavailable") from None
            sleep(min(1, remaining))


def initialize(raw, *, roots=ROOTS, wait=False):
    value, files, digest = _bundle(raw)
    if wait:
        wait_mounts(roots)
    else:
        verify_mounts(roots)
    try:
        # A retry can observe the completed gate after an earlier audit failure.
        # Preserve standard local audit data and publish the identical tree.
        _audit(roots["audit"])
        publication=value.get('publication',{})
        bundle=publication_harness(value)
        if bundle is not None:
            prepare_gate.publish_tree(roots['gate'],roots['gate']/('harness-'+bundle.digest.removeprefix('sha256:')),harness.bundle_tree(bundle))
        prepare_gate.publish_tree(roots["gate"], roots["gate"] / "bundle", files,model_selector='model' in publication,replace=True)
        if 'model' in publication:
            model=publication['model'];prepare_gate.publish_model(roots['gate'],roots['gate']/'bundle',model['model'],model['generation'])
        _verify_publication(value,roots,files)
        verify_mounts(roots)
    except InitializationError:
        raise
    except (OSError, ValueError):
        raise InitializationError("ConfidentialInitializerPublicationFailed") from None
    return digest


def verify_ready(raw, *, roots=ROOTS, wait=False):
    """Read-only gate and audit verification before the workload bootstrap."""
    value, files, digest = _bundle(raw)
    if wait:
        wait_mounts(roots, read_only_gate=True)
    else:
        verify_mounts(roots, read_only_gate=True)
    try:
        _audit(roots["audit"], create=False)
        _verify_publication(value,roots,files)
        verify_mounts(roots, read_only_gate=True)
    except InitializationError:
        raise
    except (OSError, ValueError):
        raise InitializationError("ConfidentialTrustedBundleMismatch") from None
    return digest


def _timed_out(signum, frame):
    raise InitializationError("ConfidentialInitializerTimedOut")


def main(argv=()):
    if not isinstance(argv, (tuple, list)) or tuple(argv) not in ((), ("--verify-only",)):
        print("ConfidentialInitializerInputRejected", file=sys.stderr)
        return 64
    verify_only = bool(argv)
    os.umask(0o077)
    previous = signal.signal(signal.SIGALRM, _timed_out)
    signal.alarm(300)
    try:
        raw = os.environ.get(ENVIRONMENT)
        if verify_only:
            verify_ready(raw, wait=True)
            print("ConfidentialVolumesReady")
        else:
            initialize(raw, wait=True)
            print("ConfidentialGuestInitialized")
        return 0
    except InitializationError as error:
        print(str(error), file=sys.stderr)
        return {"ConfidentialInitializerInputRejected":64, "ConfidentialInitializerBundleMismatch":65,
                "ConfidentialTrustedBundleMismatch":65, "ConfidentialInitializerBundleUnavailable":69,
                "ConfidentialInitializerMountRejected":69, "ConfidentialInitializerMountUnavailable":69,
                "ConfidentialInitializerPublicationFailed":74, "ConfidentialInitializerAuditRejected":74,
                "ConfidentialInitializerTimedOut":75}.get(str(error), 70)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
