#!/usr/bin/env -S uv run --script
"""Test annotation ownership in an unchanged, source-locked Agent Sandbox checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

import yaml


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    lock = yaml.safe_load((root / 'deploy/confidential/source-lock.yaml').read_text())
    check = lock['launchCompatibility']['agentSandbox']
    asset = (root / check['testPath']).resolve()
    source = args.source.resolve()
    revision = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=source,
                              capture_output=True, text=True, check=True).stdout.strip()
    if (revision != check['revision'] or revision != lock['base']['agentSandbox']
            or hashlib.sha256(asset.read_bytes()).hexdigest() != check['testSHA256']):
        raise SystemExit('AgentSandboxLaunchSourceRejected')
    dirty = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=all'],
                           cwd=source, capture_output=True, text=True, check=True)
    if dirty.stdout.strip():
        raise SystemExit('AgentSandboxLaunchSourceDirty')
    destination = source / 'controllers/saw_launch_review_test.go'
    if destination.exists():
        raise SystemExit('AgentSandboxLaunchOverlayPathOccupied')
    # The Go overlay supplies only our test. It does not modify vendor source.
    with tempfile.TemporaryDirectory(prefix='saw-agent-launch-') as directory:
        overlay = Path(directory) / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {str(destination): str(asset)}}))
        result = subprocess.run(['go', 'test', '-overlay', str(overlay), '-mod=readonly',
                                 '-timeout=120s', './controllers', '-run',
                                 '^TestSAWManualLaunchAnnotationOwnership$', '-count=1'], cwd=source)
        return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
