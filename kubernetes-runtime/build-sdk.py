"""Generate wire bindings from verified stock OpenShell source."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.request import urlopen

from sdk_profiles import PROFILES

profile = os.environ.get("SAW_SDK_PROFILE", "stock")
if profile not in PROFILES:
    raise ValueError("unsupported SDK source profile")
revision, lock = PROFILES[profile]
for name, expected in json.loads((Path("/build") / lock).read_text()).items():
    with urlopen(f"https://raw.githubusercontent.com/opendatahub-io/openshell/{revision}/{name}", timeout=30) as response:
        content = response.read()
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError("stock protobuf source checksum mismatch")
    path = Path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
Path("python/openshell/_proto").mkdir(parents=True)
command = [sys.executable, "tasks/scripts/generate_python_proto.py"]
if profile == "confidential":
    command.append("--no-pyi")
subprocess.run(command, check=True)
