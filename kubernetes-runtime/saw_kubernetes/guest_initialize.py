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

from . import prepare_gate
from .core import shared

ENVIRONMENT = "SAW_CONFIDENTIAL_INITIALIZER_JSON"
ROOTS = {role: Path("/" + role) for role in ("work", "gate", "audit")}


class InitializationError(ValueError):
    """Only fixed status reasons leave the initializer."""


def public_input(raw):
    try:
        if not isinstance(raw, str) or len(raw.encode()) > 8192:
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
                or set(value) != {"schemaVersion", "owner", "subject", "workspace", "sandbox", "gateDigest"}
                or type(value["schemaVersion"]) is not int or value["schemaVersion"] != 1
                or str(uuid.UUID(value["subject"])) != value["subject"]
                or not isinstance(value["gateDigest"], str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", value["gateDigest"])):
            raise ValueError()
        for key in ("owner", "workspace", "sandbox"):
            if not isinstance(value[key], str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value[key]):
                raise ValueError()
        return value
    except (ValueError, TypeError, KeyError, AttributeError):
        raise InitializationError("ConfidentialInitializerInputRejected") from None


def configuration(owner, subject, workspace, sandbox):
    """Build the public measured input from the canonical whole-volume bundle."""
    value = {"schemaVersion": 1, "owner": owner, "subject": subject,
             "workspace": workspace, "sandbox": sandbox, "gateDigest": "sha256:" + "0" * 64}
    public_input(json.dumps(value))
    identity = shared.tool_gate_identity(owner, subject, workspace, sandbox)
    try:
        _, _, value["gateDigest"], _ = shared.tool_gate_bundle(
            Path(shared.__file__).parent, identity, whole_volume=True)
    except (OSError, ValueError, shared.InstallerError):
        raise InitializationError("ConfidentialInitializerBundleUnavailable") from None
    return value


def verify_mounts(roots=ROOTS, mountinfo=Path("/proc/self/mountinfo")):
    """Require three distinct writable ext4 roots initialized by the helper."""
    try:
        if os.geteuid() != 65534 or os.getegid() != 65534 or set(roots) != set(ROOTS):
            raise ValueError()
        with mountinfo.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError()
        rows = [line.split() for line in raw.decode("ascii").splitlines()]
        seen = set()
        for root in roots.values():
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
            if (row[2] != device or row[3] != "/" or "rw" not in row[5].split(",")
                    or row[separator + 1] != "ext4" or "rw" not in row[separator + 3].split(",")):
                raise ValueError()
    except (ValueError, TypeError, IndexError, OSError, UnicodeError):
        raise InitializationError("ConfidentialInitializerMountRejected") from None


def _audit(root):
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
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
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open("tool-actions.jsonl", flags, 0o600, dir_fd=log)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise InitializationError("ConfidentialInitializerAuditRejected")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(log)
        finally:
            os.close(log)
        os.fsync(directory)
    finally:
        os.close(directory)


def initialize(raw, *, roots=ROOTS):
    value = public_input(raw)
    identity = shared.tool_gate_identity(value["owner"], value["subject"], value["workspace"], value["sandbox"])
    assets = Path(shared.__file__).parent
    try:
        files, _, digest, _ = shared.tool_gate_bundle(assets, identity, whole_volume=True)
    except (OSError, ValueError, shared.InstallerError):
        raise InitializationError("ConfidentialInitializerBundleUnavailable") from None
    if digest != value["gateDigest"]:
        raise InitializationError("ConfidentialInitializerBundleMismatch")
    verify_mounts(roots)
    try:
        # A retry can observe the completed gate after an earlier audit failure.
        # Preserve standard local audit data and publish the identical tree.
        _audit(roots["audit"])
        prepare_gate.publish_tree(roots["gate"], roots["gate"] / "bundle", files, replace=True)
        prepare_gate.verify(roots["gate"] / "bundle", files)
        verify_mounts(roots)
    except InitializationError:
        raise
    except (OSError, ValueError):
        raise InitializationError("ConfidentialInitializerPublicationFailed") from None
    return digest


def _timed_out(signum, frame):
    raise InitializationError("ConfidentialInitializerTimedOut")


def main():
    os.umask(0o077)
    previous = signal.signal(signal.SIGALRM, _timed_out)
    signal.alarm(300)
    try:
        initialize(os.environ.get(ENVIRONMENT))
        print("ConfidentialGuestInitialized")
        return 0
    except InitializationError as error:
        print(str(error), file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
