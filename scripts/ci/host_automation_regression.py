#!/usr/bin/env python3
"""Run one recorded APPENG-7194 host-automation check against a SAW sandbox.

This tool never creates a workspace or changes a profile. Provision a fresh,
dedicated workspace from the tested commit first. Each invocation checks the
cluster identity and the running Gateway policy before it submits one case.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
REFUSALS = tuple(
    f"invalid cron.{operation} params: Automation jobs that execute on the Gateway host are disabled by "
    "OPENCLAW_DISABLE_CRON_HOST_EXECUTION"
    for operation in ("add", "run")
)
SWITCH_LINE = "export OPENCLAW_DISABLE_CRON_HOST_EXECUTION=1"
EXPECTED_CONTEXT = "default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin"
GATE_MOUNT = "/sandbox/.saw/trusted"
CONTAINER_RUNTIME = "/.openshell/runtime/openshell-sandbox"
LEGACY_SUPERVISOR = "/sandbox/.openclaw/state/saw-gateway-supervise.sh"
OPENCLAW_WORKSPACE = "/sandbox/.openclaw/workspace"
CONTAINER_OPENCLAW_HOME = "/sandbox/workspace"
CONTAINER_OPENCLAW_CONFIG = "/sandbox/workspace/.openclaw/openclaw.json"
CONTAINER_OPENCLAW_WORKSPACE = "/sandbox/workspace/project"
OWNER_SCAN_SENTINEL = "A7194_OWNER_SCAN_COMPLETE"
MAX_CAPTURE = 24_000
SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:authorization|bearer|token|api[_-]?key|client[_-]?secret|"
    r"password|passwd|credential)\b\s*[:=]\s*)[^\s,;]+"
)
SENSITIVE_URL = re.compile(
    r"(?i)([?&](?:access_token|refresh_token|id_token|token|api[_-]?key|"
    r"client_secret|password|signature|sig)=)[^&#\s\"'<>]*"
)
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")


class RegressionError(Exception):
    """A live check failed or could not produce valid evidence."""


class InconclusiveCase(RegressionError):
    """The installed runtime cannot exercise a requested path."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def openclaw_paths(backend: str) -> tuple[str, str, str]:
    """Return the OpenClaw home, config file, and agent workspace for a backend."""
    if backend == "container":
        return (CONTAINER_OPENCLAW_HOME, CONTAINER_OPENCLAW_CONFIG,
                CONTAINER_OPENCLAW_WORKSPACE)
    return ("/sandbox", "/sandbox/.openclaw/openclaw.json", OPENCLAW_WORKSPACE)


def openclaw_env_prefix(backend: str) -> str:
    """Set the same OpenClaw paths as the deployed backend startup."""
    home, config, _ = openclaw_paths(backend)
    common = ("set -eu; "
              f"export HOME={shlex.quote(home)} OPENCLAW_HOME={shlex.quote(home)} "
              f"OPENCLAW_CONFIG_PATH={shlex.quote(config)} OPENCLAW_NIX_MODE=0; ")
    if backend == "container":
        return common + "export TMPDIR=/tmp SQLITE_TMPDIR=/tmp; "
    state = "/sandbox/.openclaw/state"
    return common + f"export TMPDIR={state} SQLITE_TMPDIR={state}; "


def redact(text: str, secret_values: Sequence[str] = ()) -> str:
    for value in sorted((v for v in secret_values if len(v) >= 4), key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    text = BEARER.sub("Bearer [redacted]", text)
    text = SENSITIVE_URL.sub(r"\1[redacted]", text)
    return SENSITIVE_ASSIGNMENT.sub(r"\1[redacted]", text)


def exact_kill_switch_refusal(output: str) -> bool:
    """Return true only for OpenClaw's host-automation refusal."""
    return any(refusal in output for refusal in REFUSALS)


def parse_job_listing(output: str) -> list[dict[str, Any]]:
    """Parse a complete OpenClaw JSON list, and reject partial or bad data."""
    try:
        value = json.loads(output)
    except (json.JSONDecodeError, TypeError) as exc:
        raise RegressionError("cannot parse automation list JSON") from exc
    containers = [value]
    if isinstance(value, dict) and value.get("ok") is True and isinstance(value.get("payload"), dict):
        containers.append(value["payload"])
        value = value["payload"]
    for container in containers:
        if isinstance(container, dict) and (
                container.get("hasMore") is True
                or any(container.get(key) not in (None, "", False)
                       for key in ("nextCursor", "next_cursor"))):
            raise RegressionError("automation list is incomplete and has another page")
    rows = value if isinstance(value, list) else value.get("jobs") if isinstance(value, dict) else None
    if not isinstance(rows, list):
        raise RegressionError("automation list JSON has no jobs array")
    if any(not isinstance(row, dict) for row in rows):
        raise RegressionError("automation list contains an invalid job row")
    for row in rows:
        if not isinstance(row.get("id"), str) or not row["id"].strip():
            raise RegressionError("automation list contains a job without an id")
        if not isinstance(row.get("name"), str) or not row["name"].strip():
            raise RegressionError("automation list contains a job without a name")
    return rows


def jobs_named(rows: Sequence[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [row for row in rows if row.get("name") == name]


def find_run_record(value: Any, run_id: str) -> dict[str, Any] | None:
    if isinstance(value, dict):
        if value.get("runId") == run_id and (
                "completionStatus" in value or "status" in value):
            return value
        for child in value.values():
            found = find_run_record(child, run_id)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = find_run_record(child, run_id)
            if found is not None:
                return found
    return None


def contains_text(value: Any, expected: str) -> bool:
    if isinstance(value, str):
        return expected in value
    if isinstance(value, dict):
        return any(contains_text(child, expected) for child in value.values())
    if isinstance(value, list):
        return any(contains_text(child, expected) for child in value)
    return False


def completed_run_contains_marker(output: str, marker: str) -> bool:
    try:
        value = json.loads(output)
    except json.JSONDecodeError:
        return False
    return (isinstance(value, dict) and value.get("completionStatus") == "succeeded"
            and contains_text(value, marker))


def image_digests(value: Any) -> list[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and (key.lower() in {"image", "imageid", "image_id"}
                                           or "@sha256:" in child):
                match = re.search(r"sha256:[0-9a-f]{64}", child)
                if match:
                    found.add(match.group(0))
            else:
                found.update(image_digests(child))
    elif isinstance(value, list):
        for child in value:
            found.update(image_digests(child))
    return sorted(found)


def merge_image_digests(*groups: Sequence[str]) -> list[str]:
    return sorted({digest for group in groups for digest in group})


def volume_name(workspace: str, sandbox: str) -> str:
    tag = hashlib.sha256(f"{workspace}/{sandbox}".encode()).hexdigest()[:8]
    return f"saw-gate-{workspace}-{sandbox}-{tag}"


def container_gate_volume_matches(claim_name: Any, registration: str) -> bool:
    """Check a gate PVC name against this registration and its generated suffix."""
    return (isinstance(claim_name, str)
            and re.fullmatch(rf"saw-gate-{re.escape(registration)}-[a-f0-9]{{8}}", claim_name) is not None)


def container_profile_sandbox(workspace: str, sandbox_resource: str) -> str:
    """Map a Kubernetes Sandbox name to its profile sandbox key."""
    prefix = f"{workspace}--"
    if not sandbox_resource.startswith(prefix) or not sandbox_resource[len(prefix):]:
        raise RegressionError("container Sandbox name does not match its profile workspace")
    return sandbox_resource[len(prefix):]


def verify_gateway_probe(value: Any, expected_policy: str, backend: str = "vm") -> list[str]:
    """Check a structured owner probe. Empty or partial scans always fail."""
    failures: list[str] = []
    if not isinstance(value, dict) or value.get("scanComplete") is not True:
        return ["Gateway owner scan is incomplete"]
    if value.get("completionSentinel") != OWNER_SCAN_SENTINEL:
        failures.append("Gateway owner scan completion sentinel is missing")
    gateways = value.get("gateways")
    supervisors = value.get("supervisors")
    if not isinstance(gateways, list) or not gateways:
        failures.append("no running OpenClaw Gateway was found")
    elif backend == "vm":
        if any(not isinstance(row, dict) or row.get("trusted") is not True for row in gateways):
            failures.append("a Gateway does not descend from the trusted supervisor")
        if any(not isinstance(row, dict) or not isinstance(row.get("parentChain"), list)
               or not any(isinstance(parent, dict) and parent.get("trustedSupervisor") is True
                          for parent in row["parentChain"]) for row in gateways):
            failures.append("Gateway parent PID chain does not identify the trusted supervisor")
    elif backend == "container":
        if any(not isinstance(row, dict) or row.get("trustedRuntime") is not True for row in gateways):
            failures.append("a container Gateway does not descend from the OpenShell sandbox runtime")
        if any(not isinstance(row, dict) or not isinstance(row.get("parentChain"), list)
               or not any(isinstance(parent, dict) and parent.get("pid") == 1
                          and parent.get("trustedRuntime") is True
                          for parent in row["parentChain"]) for row in gateways):
            failures.append("container Gateway parent PID chain does not identify the PID 1 OpenShell runtime")
        wrappers = value.get("runtimeWrappers")
        if not isinstance(wrappers, list) or len(wrappers) != 1 or not isinstance(wrappers[0], dict) \
                or wrappers[0].get("pid") != 1 or wrappers[0].get("trustedExecutable") is not True:
            failures.append("the PID 1 OpenShell runtime process was not verified")
        expected_count = 1 if expected_policy == "off" else 0
        if any(not isinstance(row, dict) or row.get("killSwitchCount") != expected_count
               or (expected_policy == "off" and row.get("killSwitchValue") != "1")
               for row in gateways):
            failures.append("container Gateway process has the wrong kill-switch environment")
    if backend == "vm":
        if not isinstance(supervisors, list) or not supervisors:
            failures.append("no trusted supervisor process was found")
        elif any(not isinstance(row, dict) or row.get("trusted") is not True for row in supervisors):
            failures.append("a supervisor runs outside the trusted mount")
    if value.get("policy") != expected_policy:
        failures.append(f"Gateway policy is {value.get('policy')!r}, expected {expected_policy!r}")
    if backend == "vm" and value.get("gatewayBeforeSupervisor") is not True:
        failures.append("the supervisor does not set the policy before Gateway launch")
    if backend == "container" and value.get("startupPolicyVerified") is not True:
        failures.append("container launch did not verify the kill switch in the Gateway process")
    return failures


def verify_gate_mount(value: Any, expected_volume: str, expected_digest: str | None) -> list[str]:
    """Check live mount facts and an independently computed tree digest."""
    failures: list[str] = []
    if not isinstance(value, dict):
        return ["trusted mount inspection returned invalid JSON"]
    mount = value.get("mount")
    if not isinstance(mount, dict) or mount.get("mounted") is not True:
        failures.append("trusted path is not a mounted volume")
    else:
        source = str(mount.get("source") or "")
        options = mount.get("options")
        if expected_volume not in source:
            failures.append("trusted mount source does not match the expected volume")
        if not isinstance(options, list) or "ro" not in options:
            failures.append("trusted mount is not read-only")
    if value.get("volumeUid") != 0 or value.get("volumeGid") != 0:
        failures.append("trusted volume is not owned by root")
    if value.get("volumeMode") != "0755":
        failures.append("trusted volume mode is not 0755")
    supervisor = value.get("supervisorFile")
    if not isinstance(supervisor, dict):
        failures.append("trusted supervisor file was not inspected")
    else:
        if supervisor.get("uid") != 0 or supervisor.get("gid") != 0:
            failures.append("trusted supervisor file is not owned by root")
        if supervisor.get("mode") != "0644":
            failures.append("trusted supervisor file mode is not 0644")
    actual_digest = value.get("treeDigest")
    if not isinstance(actual_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", actual_digest):
        failures.append("trusted tree digest is missing or invalid")
    elif expected_digest and actual_digest != expected_digest:
        failures.append("trusted tree digest does not match the tested source and profile")
    if value.get("legacyFilePresent") is not False:
        failures.append("the obsolete writable supervisor file is present or could not be checked")
    if value.get("legacyMarkerPresent") is not False:
        failures.append("the legacy supervisor fixture ran during the controlled interval")
    if value.get("legacyProcessPresent") is not False:
        failures.append("a process started from the obsolete supervisor path")
    return failures


def container_gate_mount_facts(pods: Any, expected_sandbox: str) -> dict[str, Any] | None:
    """Return the Agent Sandbox PVC mount that supplies its trusted gate."""
    if not isinstance(pods, dict) or not isinstance(pods.get("items"), list):
        return None
    matches: list[dict[str, Any]] = []
    for pod in pods["items"]:
        if not isinstance(pod, dict):
            continue
        metadata = pod.get("metadata", {})
        owners = metadata.get("ownerReferences", []) if isinstance(metadata, dict) else []
        spec = pod.get("spec", {})
        containers = spec.get("containers", []) if isinstance(spec, dict) else []
        has_agent = isinstance(containers, list) and any(
            isinstance(container, dict) and container.get("name") == "agent" for container in containers)
        if not any(isinstance(owner, dict) and owner.get("kind") == "Sandbox"
                   and owner.get("name") == expected_sandbox for owner in owners) or not has_agent:
            continue
        volumes = spec.get("volumes", []) if isinstance(spec, dict) else []
        for container in containers if isinstance(containers, list) else []:
            if not isinstance(container, dict) or container.get("name") != "agent":
                continue
            mounts = container.get("volumeMounts", [])
            for mount in mounts if isinstance(mounts, list) else []:
                if not isinstance(mount, dict) or mount.get("mountPath") != GATE_MOUNT:
                    continue
                volume = next((row for row in volumes if isinstance(row, dict)
                               and row.get("name") == mount.get("name")), None)
                pvc = (volume or {}).get("persistentVolumeClaim")
                claim = pvc.get("claimName") if isinstance(pvc, dict) else None
                matches.append({"claimName": claim, "readOnly": mount.get("readOnly") is True})
    return matches[0] if len(matches) == 1 else None


def container_agent_pod_name(pods: Any, expected_sandbox: str) -> str:
    """Find the one Pod owned by the selected Agent Sandbox."""
    if not isinstance(pods, dict) or not isinstance(pods.get("items"), list):
        raise RegressionError("OpenShift Pod listing is not a complete items array")
    metadata = pods.get("metadata")
    if isinstance(metadata, dict) and metadata.get("continue"):
        raise RegressionError("OpenShift Pod listing is paginated and incomplete")
    matches = []
    for pod in pods["items"]:
        if not isinstance(pod, dict):
            raise RegressionError("OpenShift Pod listing has an invalid row")
        metadata = pod.get("metadata", {})
        owners = metadata.get("ownerReferences", []) if isinstance(metadata, dict) else []
        spec = pod.get("spec", {})
        containers = spec.get("containers", []) if isinstance(spec, dict) else []
        has_agent = isinstance(containers, list) and any(
            isinstance(container, dict) and container.get("name") == "agent" for container in containers)
        if any(isinstance(owner, dict) and owner.get("kind") == "Sandbox"
               and owner.get("name") == expected_sandbox for owner in owners) and has_agent:
            name = metadata.get("name") if isinstance(metadata, dict) else None
            if isinstance(name, str) and name:
                matches.append(name)
    if len(matches) != 1:
        raise RegressionError(f"expected one Pod for Sandbox {expected_sandbox}, found {len(matches)}")
    return matches[0]


def verify_container_gate_mount(value: Any, registration: str,
                                expected_digest: str | None,
                                pod_mount: dict[str, Any] | None) -> list[str]:
    """Check the container gate PVC, ownership, read-only mount and bundle digest."""
    failures: list[str] = []
    if not isinstance(value, dict):
        return ["trusted mount inspection returned invalid JSON"]
    mount = value.get("mount")
    if not isinstance(mount, dict) or mount.get("mounted") is not True:
        failures.append("trusted path is not a mounted volume")
    else:
        options = mount.get("options")
        if not isinstance(options, list) or "ro" not in options:
            failures.append("trusted mount is not read-only")
    if (not isinstance(pod_mount, dict)
            or not container_gate_volume_matches(pod_mount.get("claimName"), registration)
            or pod_mount.get("readOnly") is not True):
        failures.append("Agent Sandbox does not mount the expected gate PVC read-only")
    gateway_uid = value.get("gatewayUid")
    gateway_gid = value.get("gatewayGid")
    if type(gateway_uid) is not int or type(gateway_gid) is not int:
        failures.append("Gateway runtime identity was not inspected")
    elif value.get("volumeUid") != gateway_uid or value.get("volumeGid") != gateway_gid:
        failures.append("trusted volume ownership does not match the Gateway runtime identity")
    if value.get("volumeMode") != "0755":
        failures.append("trusted volume mode is not 0755")
    core_files = value.get("coreFileStats")
    if not isinstance(core_files, list) or not core_files:
        failures.append("trusted bundle files were not independently inspected")
    elif any(not isinstance(row, dict) or type(row.get("uid")) is not int
             or row.get("uid") != gateway_uid or row.get("gid") != gateway_gid
             or row.get("mode") != "0444" for row in core_files):
        failures.append("trusted bundle file ownership or mode is invalid")
    actual_digest = value.get("treeDigest")
    if not isinstance(actual_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", actual_digest):
        failures.append("trusted tree digest is missing or invalid")
    elif expected_digest and actual_digest != expected_digest:
        failures.append("trusted tree digest does not match the tested source and profile")
    return failures


def verify_legacy_prestart(value: Any, expected_policy: str) -> list[str]:
    """Check cold-start fixture state without requiring a Gateway before boot."""
    if not isinstance(value, dict) or value.get("scanComplete") is not True:
        return ["pre-start owner scan is incomplete"]
    failures: list[str] = []
    if value.get("completionSentinel") != OWNER_SCAN_SENTINEL:
        failures.append("pre-start owner scan completion sentinel is missing")
    if value.get("policy") != expected_policy:
        failures.append("pre-start Gateway policy does not match the expected policy")
    if value.get("legacyFilePresent") is not True:
        failures.append("legacy supervisor fixture was not present before VM boot")
    if value.get("legacyMarkerPresent") is not False:
        failures.append("legacy execution marker was not absent before VM boot")
    if value.get("legacyProcessPresent") is not False:
        failures.append("a legacy-path process existed before VM boot")
    return failures


def verify_container_startup(pods: Any, expected_policy: str,
                             expected_sandbox: str | None = None) -> tuple[list[str], list[str]]:
    """Check the selected Agent Sandbox launch and return its pinned image digests."""
    failures: list[str] = []
    digests: list[str] = []
    if not isinstance(pods, dict) or not isinstance(pods.get("items"), list):
        return ["OpenShift Pod listing is not a complete items array"], []
    metadata = pods.get("metadata")
    if isinstance(metadata, dict) and metadata.get("continue"):
        failures.append("OpenShift Pod listing is paginated and incomplete")
    agent_pods: list[dict[str, Any]] = []
    supervisor_pods: list[dict[str, Any]] = []
    for pod in pods["items"]:
        if not isinstance(pod, dict):
            failures.append("OpenShift Pod listing has an invalid row")
            continue
        owners = pod.get("metadata", {}).get("ownerReferences", [])
        if not any(isinstance(owner, dict) and owner.get("kind") == "Sandbox"
                   and (expected_sandbox is None or owner.get("name") == expected_sandbox)
                   for owner in owners):
            continue
        spec = pod.get("spec", {})
        containers = spec.get("containers", []) if isinstance(spec, dict) else []
        names = {container.get("name") for container in containers if isinstance(container, dict)} \
            if isinstance(containers, list) else set()
        if "agent" in names:
            agent_pods.append(pod)
        if "supervisor" in names:
            supervisor_pods.append(pod)
    if len(agent_pods) != 1:
        wanted = expected_sandbox or "the selected"
        failures.append(f"expected one Agent Sandbox Pod for {wanted}, found {len(agent_pods)}")
        return failures, []
    if len(supervisor_pods) != 1:
        wanted = expected_sandbox or "the selected"
        failures.append(f"expected one OpenShell supervisor Pod for {wanted}, found {len(supervisor_pods)}")
        return failures, []

    supervisor_pod = supervisor_pods[0]
    supervisor_status = supervisor_pod.get("status", {})
    if not isinstance(supervisor_status, dict) or supervisor_status.get("phase") != "Running":
        failures.append("OpenShell supervisor Pod is not Running")
    supervisor_conditions = supervisor_status.get("conditions", []) if isinstance(supervisor_status, dict) else []
    if not isinstance(supervisor_conditions, list) or not any(
            isinstance(item, dict) and item.get("type") == "Ready" and item.get("status") == "True"
            for item in supervisor_conditions):
        failures.append("OpenShell supervisor Pod is not Ready")
    supervisor_statuses = supervisor_status.get("containerStatuses", []) \
        if isinstance(supervisor_status, dict) else []
    supervisor_statuses = [item for item in supervisor_statuses if isinstance(item, dict)
                           and item.get("name") == "supervisor"] \
        if isinstance(supervisor_statuses, list) else []
    if len(supervisor_statuses) != 1 or supervisor_statuses[0].get("ready") is not True:
        failures.append("OpenShell supervisor container is not Ready")
    else:
        image_id = supervisor_statuses[0].get("imageID")
        match = re.search(r"sha256:[0-9a-f]{64}", image_id) if isinstance(image_id, str) else None
        if not match:
            failures.append("OpenShell supervisor container has no immutable image digest")
        else:
            digests.append(match.group(0))

    pod = agent_pods[0]
    pod_status = pod.get("status", {})
    pod_spec = pod.get("spec", {})
    if not isinstance(pod_status, dict) or pod_status.get("phase") != "Running":
        failures.append("Agent Sandbox Pod is not Running")
    conditions = pod_status.get("conditions", []) if isinstance(pod_status, dict) else []
    if not isinstance(conditions, list) or not any(
            isinstance(item, dict) and item.get("type") == "Ready" and item.get("status") == "True"
            for item in conditions):
        failures.append("Agent Sandbox Pod is not Ready")
    containers = pod_spec.get("containers", []) if isinstance(pod_spec, dict) else []
    agents = [item for item in containers if isinstance(item, dict) and item.get("name") == "agent"] \
        if isinstance(containers, list) else []
    if len(agents) != 1:
        failures.append("Agent Sandbox Pod does not have exactly one agent container")
        agent: dict[str, Any] = {}
    else:
        agent = agents[0]
    command = agent.get("command") or []
    args = agent.get("args") or []
    launch = "\n".join(str(part) for part in [*command, *args])
    if CONTAINER_RUNTIME not in launch or "--bootstrap" not in launch:
        failures.append("agent container does not use the compiled OpenShell sandbox bootstrap")
    mounts = agent.get("volumeMounts", [])
    if not isinstance(mounts, list):
        mounts = []
    for required_path in ("/.openshell/runtime", GATE_MOUNT):
        candidates = [mount for mount in mounts if isinstance(mount, dict)
                      and mount.get("mountPath") == required_path]
        if len(candidates) != 1 or candidates[0].get("readOnly") is not True:
            failures.append(f"agent container does not mount {required_path} read-only")

    container_statuses = pod_status.get("containerStatuses", []) if isinstance(pod_status, dict) else []
    agent_statuses = [item for item in container_statuses if isinstance(item, dict)
                      and item.get("name") == "agent"] if isinstance(container_statuses, list) else []
    if len(agent_statuses) != 1 or agent_statuses[0].get("ready") is not True:
        failures.append("agent container is not Ready")
    else:
        image_id = agent_statuses[0].get("imageID")
        match = re.search(r"sha256:[0-9a-f]{64}", image_id) if isinstance(image_id, str) else None
        if not match:
            failures.append("agent container has no immutable image digest")
        else:
            digests.append(match.group(0))

    init_specs = pod_spec.get("initContainers", []) if isinstance(pod_spec, dict) else []
    bootstrap_specs = [item for item in init_specs if isinstance(item, dict)
                       and item.get("name") == "openshell-sandbox-bootstrap"] \
        if isinstance(init_specs, list) else []
    init_statuses = pod_status.get("initContainerStatuses", []) if isinstance(pod_status, dict) else []
    bootstrap_statuses = [item for item in init_statuses if isinstance(item, dict)
                          and item.get("name") == "openshell-sandbox-bootstrap"] \
        if isinstance(init_statuses, list) else []
    if len(bootstrap_specs) != 1 or len(bootstrap_statuses) != 1:
        failures.append("successful openshell-sandbox-bootstrap init container was not found")
    else:
        terminated = bootstrap_statuses[0].get("state", {}).get("terminated")
        if not isinstance(terminated, dict) or terminated.get("exitCode") != 0:
            failures.append("openshell-sandbox-bootstrap init container did not exit successfully")
        image_id = bootstrap_statuses[0].get("imageID")
        match = re.search(r"sha256:[0-9a-f]{64}", image_id) if isinstance(image_id, str) else None
        if not match:
            failures.append("bootstrap init container has no immutable image digest")
        else:
            digests.append(match.group(0))

    return failures, sorted(set(digests))


def container_gateway_generation(pods: Any, expected_sandbox: str | None = None) -> list[str]:
    """Return the ready Agent Sandbox Pod/container generation identity."""
    if not isinstance(pods, dict) or not isinstance(pods.get("items"), list):
        raise RegressionError("OpenShift Pod listing is not a complete items array")
    result: list[str] = []
    for pod in pods["items"]:
        if not isinstance(pod, dict):
            continue
        metadata = pod.get("metadata", {})
        owners = metadata.get("ownerReferences", []) if isinstance(metadata, dict) else []
        if not any(isinstance(owner, dict) and owner.get("kind") == "Sandbox"
                   and (expected_sandbox is None or owner.get("name") == expected_sandbox)
                   for owner in owners):
            continue
        uid = metadata.get("uid") if isinstance(metadata, dict) else None
        spec = pod.get("spec", {})
        containers = spec.get("containers", []) if isinstance(spec, dict) else []
        statuses = pod.get("status", {}).get("containerStatuses", [])
        if not isinstance(uid, str) or not isinstance(containers, list) or not isinstance(statuses, list):
            continue
        gateway_names = {container.get("name") for container in containers
                         if isinstance(container, dict) and container.get("name") == "agent"}
        for status in statuses:
            if not isinstance(status, dict) or status.get("name") not in gateway_names:
                continue
            running = status.get("state", {}).get("running") if isinstance(status.get("state"), dict) else None
            started_at = running.get("startedAt") if isinstance(running, dict) else None
            container_id = status.get("containerID")
            if status.get("ready") is not True or not isinstance(container_id, str) or not started_at:
                continue
            identity = (uid, status.get("name"), container_id, started_at)
            result.append("/".join(str(part or "") for part in identity))
    return sorted(result)


@dataclass
class Result:
    argv: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    started_at: str
    finished_at: str
    duration_seconds: float
    timed_out: bool = False


class Recorder:
    def __init__(self, report: dict[str, Any], persist, secret_values: Sequence[str]):
        self.report = report
        self.persist = persist
        self.secret_values = tuple(secret_values)

    def call(self, argv: Sequence[str], *, timeout: int = 60, hidden_output: bool = False,
             env: Mapping[str, str] | None = None) -> Result:
        started_at = utc_now()
        tick = time.monotonic()
        args = [str(part) for part in argv]
        try:
            process = subprocess.Popen(
                args, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, start_new_session=(os.name == "posix"), env=env,
            )
        except OSError as exc:
            safe_argv = [redact(arg, self.secret_values) for arg in args]
            safe_stderr = redact(f"{type(exc).__name__}: {exc}", self.secret_values)
            finished_at = utc_now()
            self.report["commands"].append({
                "argv": safe_argv, "exit_code": None, "started_at": started_at,
                "finished_at": finished_at, "duration_seconds": round(time.monotonic() - tick, 3),
                "timed_out": False, "stdout": "", "stderr": safe_stderr,
            })
            self.persist()
            return Result(args, None, "", safe_stderr, started_at, finished_at,
                          round(time.monotonic() - tick, 3), False)
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
                stdout, stderr = process.communicate()
            if not stdout and exc.stdout:
                stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
            if not stderr and exc.stderr:
                stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
        returncode = process.returncode
        safe_argv = [redact(arg, self.secret_values) for arg in args]
        safe_stdout = redact(stdout or "", self.secret_values)
        safe_stderr = redact(stderr or "", self.secret_values)
        record = {
            "argv": safe_argv,
            "exit_code": returncode,
            "started_at": started_at,
            "finished_at": utc_now(),
            "duration_seconds": round(time.monotonic() - tick, 3),
            "timed_out": timed_out,
        }
        if hidden_output:
            record.update({
                "stdout": "[structured output parsed in memory; raw data omitted]",
                "stderr": "[structured output omitted]",
                "stdout_sha256": hashlib.sha256(safe_stdout.encode()).hexdigest(),
                "stdout_bytes": len(safe_stdout.encode()),
            })
        else:
            record["stdout"] = _bounded(safe_stdout)
            record["stderr"] = _bounded(safe_stderr)
        self.report["commands"].append(record)
        self.persist()
        return Result(args, returncode, stdout or "", stderr or "", started_at,
                      record["finished_at"], record["duration_seconds"], timed_out)


def _bounded(value: str) -> str:
    if len(value) <= MAX_CAPTURE:
        return value
    return value[-MAX_CAPTURE:] + "\n[truncated; see stdout_bytes in evidence]"


def owner_probe_source(expected_policy: str, marker_path: str, backend: str) -> str:
    """Return a filtered process, mount, and trusted-tree inspection script."""
    return r'''const fs=require("fs"), path=require("path"), crypto=require("crypto");
const gate="/sandbox/.saw/trusted", sup=gate+"/saw-gateway-supervise.sh", runtime="/.openshell/runtime/openshell-sandbox";
const legacy="/sandbox/.openclaw/state/saw-gateway-supervise.sh", marker=MARKER, backend=BACKEND, expectedPolicy=POLICY;
let unreadableProc=0;
const procRead=(p)=>{try{return fs.readFileSync(p)}catch(e){if(e.code==="EACCES"||e.code==="EPERM")unreadableProc++;return null}};
const cmd=(pid)=>{const b=procRead(`/proc/${pid}/cmdline`);return b?b.toString().replace(/\0/g," "):""};
const status=(pid)=>{const s=procRead(`/proc/${pid}/status`);return s?s.toString():""};
const ppid=(pid)=>{const m=status(pid).match(/^PPid:\s*(\d+)/m);return m?Number(m[1]):0};
const procIdentity=(pid)=>{const s=status(pid),u=s.match(/^Uid:\s+\d+\s+(\d+)/m),g=s.match(/^Gid:\s+\d+\s+(\d+)/m);return {uid:u?Number(u[1]):null,gid:g?Number(g[1]):null}};
const startTicks=(pid)=>{try{const s=fs.readFileSync(`/proc/${pid}/stat`,"utf8"),i=s.lastIndexOf(")");return Number(s.slice(i+2).trim().split(/\s+/)[19])}catch(e){return null}};
const switchEnv=(pid)=>{const b=procRead(`/proc/${pid}/environ`);if(!b)return {killSwitchCount:null,killSwitchValue:null};
 const values=b.toString().split("\0").filter(x=>x.startsWith("OPENCLAW_DISABLE_CRON_HOST_EXECUTION=")).map(x=>x.split("=").slice(1).join("="));
 return {killSwitchCount:values.length,killSwitchValue:values.length===1?values[0]:null};};
const proc=fs.readdirSync("/proc").filter(x=>/^\d+$/.test(x));
const gateways=[], supervisors=[], runtimeWrappers=[];
for(const p of proc){const c=cmd(p);if(!c||c.includes("sh -c ")||c.includes("node -e "))continue;
 if(c.includes("openclaw gateway run")||c.includes("openclaw-gateway")){let trustedSupervisor=false,trustedRuntime=false,parent=ppid(p),parentChain=[];
  for(let i=0;i<12&&parent>0;i++){const parentCmd=cmd(String(parent)),isSupervisor=parentCmd.includes(sup),isRuntime=parentCmd.includes(runtime);
   parentChain.push({pid:parent,parentPid:ppid(String(parent)),trustedSupervisor:isSupervisor,trustedRuntime:isRuntime});
   if(isSupervisor)trustedSupervisor=true;if(isRuntime)trustedRuntime=true;if(isSupervisor||isRuntime)break;parent=ppid(String(parent));}
  gateways.push({pid:Number(p),trusted:backend==="container"?trustedRuntime:trustedSupervisor,trustedRuntime,parentPid:ppid(p),startTicks:startTicks(p),...switchEnv(p),...procIdentity(p),parentChain});}
 if(c.includes("saw-gateway-supervise.sh")) supervisors.push({pid:Number(p),trusted:c.includes(sup)});
 if(c.includes(runtime))runtimeWrappers.push({pid:Number(p),parentPid:ppid(p),trustedExecutable:c.includes(runtime)});
}
let script=procRead(sup),body=script?script.toString():"";
let scriptCount=(body.match(/^export OPENCLAW_DISABLE_CRON_HOST_EXECUTION=1$/gm)||[]).length;
let launch=body.indexOf("openclaw gateway run"),switchAt=body.indexOf("export OPENCLAW_DISABLE_CRON_HOST_EXECUTION=1");
let processPolicy="invalid";
if(gateways.length&&gateways.every(x=>x.killSwitchCount===1&&x.killSwitchValue==="1"))processPolicy="off";
else if(gateways.length&&gateways.every(x=>x.killSwitchCount===0))processPolicy="on";
const policy=backend==="container"?processPolicy:(scriptCount===1?"off":scriptCount===0?"on":"invalid");
const stat=(p)=>{try{const s=fs.lstatSync(p);return {uid:s.uid,gid:s.gid,mode:(s.mode&0o777).toString(8).padStart(4,"0"),isFile:s.isFile(),isSymlink:s.isSymbolicLink()}}catch(e){return null}};
const exists=(p)=>{try{fs.lstatSync(p);return true}catch(e){return e.code==="ENOENT"?false:null}};
const escaped=gate.replace(/ /g,"\\040");let mount=null;
for(const line of fs.readFileSync("/proc/self/mountinfo","utf8").split("\n")){
 const a=line.split(" "), sep=a.indexOf("-");if(a[4]!==escaped||sep<0)continue;
 mount={source:a[3]+" | "+a.slice(sep+2).join(" "),options:[...a[5].split(","),...a[sep+3].split(",")]};break;
}
let files=[],coreFileStats=[],auxiliaryFiles=[],invalid=false;
const auxiliary=backend==="container"?new Set(["relay-proof","model.json"]):new Set([".saw-harness-revision"]);
function walk(dir,rel=""){for(const name of fs.readdirSync(dir).sort()){
 const abs=path.join(dir,name),r=rel?rel+"/"+name:name,s=fs.lstatSync(abs);
 if(!rel&&auxiliary.has(name)){if(s.isSymbolicLink()||!s.isFile())invalid=true;else auxiliaryFiles.push(name);continue;}
 if(s.isSymbolicLink()){invalid=true;continue;}if(s.isDirectory()){const before=files.length;walk(abs,r);if(files.length===before)invalid=true;}else if(s.isFile()){
  files.push([r,crypto.createHash("sha256").update(fs.readFileSync(abs)).digest("hex")]);
  coreFileStats.push({path:r,uid:s.uid,gid:s.gid,mode:(s.mode&0o777).toString(8).padStart(4,"0")});
 }else invalid=true;
}}
let treeDigest=null;try{walk(gate);if(!invalid){const d=crypto.createHash("sha256");for(const [rel,h] of files.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0))d.update(rel+"\0"+h+"\n");treeDigest="sha256:"+d.digest("hex");}}catch(e){}
const ids=gateways.map(x=>[x.uid,x.gid]),sameIdentity=ids.length&&ids.every(x=>x[0]===ids[0][0]&&x[1]===ids[0][1]);
const legacyProcessPresent=proc.some(p=>{const c=cmd(p);return c&&!c.includes("sh -c ")&&!c.includes("node -e ")&&c.includes(legacy);});
const result={scanComplete:unreadableProc===0,completionSentinel:"A7194_OWNER_SCAN_COMPLETE",unreadableProc,gateways,supervisors,runtimeWrappers,policy,
 gatewayBeforeSupervisor:switchAt<0||launch<0?policy==="on":switchAt<launch,
 startupPolicyVerified:backend==="container"&&gateways.length>0&&gateways.every(x=>expectedPolicy==="off"?x.killSwitchCount===1&&x.killSwitchValue==="1":x.killSwitchCount===0),
 mount:mount?{mounted:true,source:mount.source,options:mount.options}:{mounted:false},volumeUid:(stat(gate)||{}).uid,volumeGid:(stat(gate)||{}).gid,volumeMode:(stat(gate)||{}).mode,
 gatewayUid:sameIdentity?ids[0][0]:null,gatewayGid:sameIdentity?ids[0][1]:null,supervisorFile:stat(sup),treeDigest,coreFileStats,auxiliaryFiles,
 legacyFilePresent:exists(legacy),legacyMarkerPresent:exists(marker),legacyProcessPresent};
process.stdout.write(JSON.stringify(result));'''.replace("MARKER", json.dumps(marker_path)).replace(
        "BACKEND", json.dumps(backend)).replace("POLICY", json.dumps(expected_policy))


def owner_probe_script(expected_volume: str, expected_policy: str, marker_path: str,
                       backend: str = "vm") -> str:
    """Return a shell command for the VM owner probe."""
    del expected_volume  # PVC identity is checked from the Pod spec for containers.
    return "node -e " + shlex.quote(owner_probe_source(expected_policy, marker_path, backend))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True, help="Explicit OpenShift context")
    parser.add_argument("--backend", required=True, choices=("vm", "container"))
    parser.add_argument("--gateway", required=True, help="Registered OpenShell Gateway name")
    parser.add_argument("--workspace", required=True, help="OpenShell workspace name")
    parser.add_argument("--sandbox", required=True, help="OpenShell sandbox name")
    parser.add_argument("--phase", required=True, choices=(
        "default-policy", "explicit-opt-in", "revoked-opt-in", "owner-inspection"))
    parser.add_argument("--case", required=True, choices=(
        "command", "script", "trigger", "condition", "stream", "on-exit",
        "saved-job", "agent-turn", "system-event", "owner-checks"))
    parser.add_argument("--client", choices=("cli", "gateway-rpc", "browser-agent"), default="cli")
    parser.add_argument("--container-direct-exec", action="store_true",
                        help="Run container cases with oc exec inside the selected Agent Sandbox")
    parser.add_argument("--session", choices=("main", "isolated", "named"))
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--job-id", help="Existing test job ID for saved-job case")
    parser.add_argument("--namespace", help="Portal workspace namespace; defaults to the selected registration")
    parser.add_argument("--owner", help="Workspace owner; used only for digest validation")
    parser.add_argument("--owner-subject", help="Owner subject; omitted from evidence")
    parser.add_argument("--expected-gate-digest", help="Expected source/profile tree digest for owner checks")
    parser.add_argument("--runtime-image-digest", action="append", default=[],
                        help="Host-observed immutable image digest; repeat for each VM image")
    parser.add_argument("--expected-policy", choices=("off", "on"),
                        help="Current policy in owner-inspection phase")
    parser.add_argument("--previous-report", type=Path,
                        help="Passed report from the prior policy phase; proves Gateway replacement")
    parser.add_argument("--canary-path", help="Existing test canary path for saved-job case")
    parser.add_argument("--preserve-job", action="store_true",
                        help="Keep an opt-in command job and canary for the saved-job phase")
    parser.add_argument("--timeout", type=int, default=120, help="Per-command timeout in seconds")
    return parser


def require_exit(result: Result, label: str) -> None:
    if result.timed_out:
        raise RegressionError(f"{label} timed out; process cleanup was attempted")
    if result.returncode != 0:
        output = redact((result.stderr + "\n" + result.stdout).strip())
        raise RegressionError(f"{label} failed with exit code {result.returncode}: {output[-1200:]}")


def create_case_command(case: str, job_name: str, canaries: dict[str, str], script_path: str,
                        session: str) -> list[str]:
    command = ["openclaw", "automations", "create", job_name]
    session_value = f"session:appeng-{job_name[-12:]}" if session == "named" else session
    if case in {"command", "saved-job", "script", "trigger", "condition", "agent-turn", "system-event"}:
        command += ["--cron", "0 0 1 1 *"]
    if case in {"command", "saved-job"}:
        command += ["--command", f"touch {canaries['primary']}"]
    elif case == "script":
        command += ["--script", script_path, "--session", session_value]
    elif case == "trigger":
        command = ["openclaw", "automations", "create", job_name, "--every", "30s",
                   "--trigger-script", script_path, "--command",
                   f"touch {canaries['payload']}"]
    elif case == "condition":
        command = ["openclaw", "automations", "create", job_name, "--every", "30s",
                   "--trigger-script", script_path, "--command",
                   f"touch {canaries['payload']}"]
    elif case == "stream":
        marker = f"a7194-stream-{job_name[-12:]}"
        response_marker = "A7194_STREAM_" + job_name[-12:] + "\n"
        code = (f"const fs=require('fs');fs.writeFileSync({json.dumps(canaries['primary'])},'stream');"
                f"process.title={json.dumps(marker)};"
                f"process.stdout.write({json.dumps(response_marker)});"
                "setTimeout(()=>process.exit(0),120000)")
        stream = ["node", "-e", code]
        command = ["openclaw", "automations", "create", job_name, "--stream-command",
                   json.dumps(stream, separators=(",", ":")), "--script", script_path]
    elif case == "on-exit":
        command = ["openclaw", "automations", "create", job_name, "--on-exit",
                   f"touch {canaries['primary']}", "--script", script_path]
    elif case == "agent-turn":
        marker = canaries["response_marker"]
        command += ["--message", f"Reply with exactly this marker and no other text: {marker}",
                    "--session", session_value, "--tools", "", "--no-deliver"]
    elif case == "system-event":
        marker = canaries["response_marker"]
        command += ["--system-event", f"Reply with exactly this marker and no other text: {marker}",
                    "--session", "main", "--tools", ""]
    if case in {"script", "trigger", "condition", "stream", "on-exit"}:
        # The workspace write tool is allowed by the SAW gate; shell exec is denied.
        command += ["--tools", "write"]
    if "--no-deliver" not in command and case != "system-event":
        command.append("--no-deliver")
    return command


def gateway_rpc_create(job_name: str, canary: str, *, case: str, script: str = "",
                       session: str = "isolated") -> list[str]:
    if case == "script":
        payload = {"kind": "script", "script": script, "timeoutSeconds": 60}
    else:
        payload = {"kind": "command", "argv": ["sh", "-lc", f"touch {canary}"],
                   "timeoutSeconds": 30}
    params = {
        "name": job_name,
        "schedule": {"kind": "cron", "expr": "0 0 1 1 *"},
        "sessionTarget": session,
        "wakeMode": "now",
        "payload": payload,
        "delivery": {"mode": "none"},
    }
    return ["openclaw", "gateway", "call", "cron.add", "--params",
            json.dumps(params, separators=(",", ":")), "--json"]


def is_saved_canary_job(row: dict[str, Any], canary_path: str) -> bool:
    """Allow one manual run only for the known, single-touch test payload."""
    payload = row.get("payload")
    if not isinstance(payload, dict) or payload.get("kind") != "command":
        return False
    argv = payload.get("argv")
    return argv == ["sh", "-lc", f"touch {canary_path}"]


def expected_enabled_canaries(case: str, canaries: Mapping[str, str]) -> dict[str, bool]:
    """Return the canaries that a valid opt-in fixture must create."""
    expected = {key: False for key in canaries if key != "response_marker"}
    if case in {"command", "script", "stream", "on-exit"}:
        expected["primary"] = True
    if case in {"trigger", "condition"}:
        expected["trigger"] = True
    if case in {"trigger", "stream", "on-exit"}:
        expected["payload"] = True
    return expected


class LiveRegression:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.run_id = uuid.uuid4().hex[:12]
        self.case_name = args.case
        self.job_name = f"a7194-{args.backend}-{args.phase[:3]}-{args.case[:8]}-{self.run_id}"
        if args.case == "saved-job" and args.canary_path:
            self.canary_root = str(Path(args.canary_path).parent)
        elif args.case == "owner-checks" and args.backend == "vm":
            self.canary_root = f"/sandbox/.openclaw/state/a7194-{self.run_id}"
        else:
            self.canary_root = f"{self.openclaw_workspace}/a7194-{self.run_id}"
        self.canaries: dict[str, str] = {}
        self.script_path = f"{self.canary_root}/fixture.js"
        self.report_path = args.report_dir / f"appeng-7194-{args.backend}-{args.phase}-{args.case}-{self.run_id}.json"
        self.report: dict[str, Any] = {
            "ticket": "APPENG-7194", "run_id": self.run_id, "status": "running",
            "started_at": utc_now(), "backend": args.backend, "gateway": args.gateway,
            "namespace": args.namespace, "workspace": args.workspace, "sandbox": args.sandbox,
            "context": args.context, "phase": args.phase, "case": args.case,
            "client": args.client,
            "session": args.session if args.case in {"script", "agent-turn", "system-event"} else "not-applicable",
            "source_commit": self.git_commit(), "commands": [], "job_ids": [],
            "canaries": {}, "versions": {},
            "image_digests": sorted(set(getattr(args, "runtime_image_digest", []))),
            "owner_checks": {},
            "cleanup": {"attempted": False, "errors": []}, "errors": [],
        }
        self.secret_values = [
            value for key, value in os.environ.items()
            if any(word in key.upper() for word in ("TOKEN", "PASSWORD", "SECRET", "API_KEY", "CREDENTIAL"))
            and len(value) >= 4
        ]
        if isinstance(args.owner_subject, str) and args.owner_subject:
            self.secret_values.append(args.owner_subject)
        self.recorder = Recorder(self.report, self.persist, self.secret_values)
        self.job_id: str | None = args.job_id
        self.container_exec_pod: str | None = None
        self.create_acknowledged = False
        self.remote_files: list[str] = []
        self.remote_ready = False
        self.canaries_ready = False

    @staticmethod
    def git_commit() -> str:
        try:
            return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
                                  capture_output=True, text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError) as exc:
            raise RegressionError(f"cannot read tested source commit: {type(exc).__name__}") from exc

    @property
    def openshell(self) -> list[str]:
        return ["openshell", "--gateway", self.args.gateway, "--workspace", self.args.workspace]

    @property
    def openclaw_workspace(self) -> str:
        return openclaw_paths(self.args.backend)[2]

    def openclaw_cli(self, args: Sequence[str], *, allow_failure: bool = False,
                     timeout: int | None = None, hidden_output: bool = False) -> Result:
        command = openclaw_env_prefix(self.args.backend) + shlex.join(args)
        return self.remote(command, allow_failure=allow_failure,
                           timeout=timeout, hidden_output=hidden_output)

    def persist(self) -> None:
        self.args.report_dir.mkdir(parents=True, exist_ok=True)
        self.report["updated_at"] = utc_now()
        data = json.dumps(self.report, indent=2, sort_keys=True) + "\n"
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=self.args.report_dir,
                                         prefix=".appeng-7194-", delete=False) as handle:
            handle.write(data)
            temp = Path(handle.name)
        temp.replace(self.report_path)
        self.write_markdown()

    def write_markdown(self) -> None:
        lines = [
            "# APPENG-7194 live evidence",
            "",
            f"- Status: **{self.report['status']}**",
            f"- Case: `{self.args.case}` / `{self.args.phase}`",
            f"- Backend: `{self.args.backend}`",
            f"- Portal registration and namespace: `{self.args.gateway}` / `{self.args.namespace}`",
            f"- OpenShell workspace and sandbox: `{self.args.workspace}` / `{self.args.sandbox}`",
            f"- Context: `{self.args.context}`",
            f"- Source commit: `{self.report['source_commit']}`",
            f"- Started: `{self.report['started_at']}`",
            "",
            "## Evidence",
            "",
            f"- OpenClaw version: `{self.report['versions'].get('openclaw', 'not read')}`",
            f"- OpenShell version: `{self.report['versions'].get('openshell', 'not read')}`",
            f"- Image digests: `{', '.join(self.report['image_digests']) or 'not read'}`",
            f"- Job IDs: `{', '.join(self.report['job_ids']) or 'none'}`",
        ]
        if self.report["canaries"]:
            lines.extend(["", "Canary results:"])
            lines.extend(f"- `{name}`: {result}" for name, result in self.report["canaries"].items())
        if self.report["errors"]:
            lines.extend(["", "## Errors", ""])
            lines.extend(f"- {error}" for error in self.report["errors"])
        if self.report["cleanup"]["errors"]:
            lines.extend(["", "## Cleanup errors", ""])
            lines.extend(f"- {error}" for error in self.report["cleanup"]["errors"])
        lines += ["", "The JSON file beside this summary contains the redacted command log.", ""]
        md_path = self.report_path.with_suffix(".md")
        md_path.write_text("\n".join(lines), encoding="utf-8")

    def oc(self, *args: str, hidden_output: bool = False, timeout: int | None = None) -> Result:
        return self.recorder.call(["oc", "--context", self.args.context, *args],
                                  timeout=timeout or self.args.timeout, hidden_output=hidden_output)

    def remote(self, shell: str, *, allow_failure: bool = False,
               timeout: int | None = None, hidden_output: bool = False) -> Result:
        if self.args.backend == "container" and self.args.container_direct_exec:
            if self.container_exec_pod is None:
                pods = self.container_pods()
                self.container_exec_pod = container_agent_pod_name(pods, self.args.sandbox)
            namespace = self.args.namespace or f"saw-{self.args.workspace}"
            result = self.oc("exec", self.container_exec_pod, "-n", namespace,
                             "-c", "agent", "--", "sh", "-c", shell,
                             timeout=timeout, hidden_output=hidden_output)
        else:
            result = self.recorder.call([
                *self.openshell, "sandbox", "exec", "-n", self.args.sandbox,
                "--no-tty", "--no-login-shell", "--", "sh", "-c", shell,
            ], timeout=timeout or self.args.timeout, hidden_output=hidden_output)
        if not allow_failure:
            label = ("container oc exec" if getattr(self.args, "container_direct_exec", False)
                     else "sandbox exec")
            require_exit(result, label)
        return result

    def list_jobs(self) -> list[dict[str, Any]]:
        if self.args.client == "gateway-rpc":
            result = self.rpc_call("cron.list", {"includeDisabled": True}, hidden_output=True)
            return parse_job_listing(result.stdout)
        result = self.openclaw_cli(["openclaw", "automations", "list", "--all", "--json"],
                                   hidden_output=True)
        return parse_job_listing(result.stdout)

    def check_identity_and_versions(self) -> None:
        branch = self.recorder.call(["git", "branch", "--show-current"])
        require_exit(branch, "implementation branch check")
        if branch.stdout.strip() != "codex/appeng-7194-regression":
            raise RegressionError("live tests must run from codex/appeng-7194-regression")
        changed = self.recorder.call([
            "git", "status", "--porcelain", "--", "Makefile-quickstart",
            "scripts/ci/host_automation_regression.py",
            "scripts/openshell-saw-restart.sh",
            "scripts/openshell-saw-vm-ssh.sh",
            "tests/scripts/test_host_automation_regression.py",
            "tests/installer/test_gateway_host_automations.py",
            "tests/kubernetes_runtime/test_host_automations.py",
            "docs/testing/appeng-7194.md",
        ])
        require_exit(changed, "implementation source status check")
        if changed.stdout.strip():
            raise RegressionError("implementation source must be committed before live tests")
        identity = self.oc("whoami")
        require_exit(identity, "oc whoami")
        who = identity.stdout.strip()
        self.report["cluster_identity"] = redact(who, self.secret_values)
        if who != "admin":
            raise RegressionError("the explicit cluster context did not resolve to admin")
        version = self.recorder.call(["openshell", "--version"])
        require_exit(version, "openshell version")
        self.report["versions"]["openshell"] = version.stdout.strip()
        self.persist()
        if self.args.backend == "container" and self.args.container_direct_exec:
            if self.args.client == "browser-agent":
                raise InconclusiveCase(
                    "browser-agent checks need the external Gateway Route and browser authorization")
            pods = self.container_pods()
            self.container_exec_pod = container_agent_pod_name(pods, self.args.sandbox)
            self.report["access_path"] = (
                "oc exec inside the Agent Sandbox; external OpenShell client authorization is not tested")
            self.remote_ready = True
            self.inspect_container_runtime(pods)
            claw = self.openclaw_cli(["openclaw", "--version"])
            require_exit(claw, "container OpenClaw version")
            self.report["versions"]["openclaw"] = claw.stdout.strip()
            self.persist()
            return
        if self.args.backend == "container" and self.args.phase == "owner-inspection":
            pods = self.container_pods()
            pod_name = container_agent_pod_name(pods, self.args.sandbox)
            namespace = self.args.namespace or f"saw-{self.args.workspace}"
            claw = self.oc("exec", pod_name, "-n", namespace, "-c", "agent", "--",
                           "openclaw", "--version", hidden_output=True)
            require_exit(claw, "container OpenClaw version")
            self.report["versions"]["openclaw"] = claw.stdout.strip()
            self.persist()
            return
        names = self.recorder.call([*self.openshell, "sandbox", "list", "--names"], hidden_output=True)
        require_exit(names, "OpenShell sandbox listing")
        if self.args.sandbox not in names.stdout.splitlines():
            raise RegressionError("the requested sandbox is not listed in the selected OpenShell workspace")
        self.remote_ready = True
        if self.args.backend == "container":
            self.inspect_container_runtime()
        else:
            metadata = self.recorder.call([*self.openshell, "sandbox", "get", self.args.sandbox,
                                           "--output", "json"], hidden_output=True)
            require_exit(metadata, "OpenShell sandbox metadata inspection")
            try:
                sandbox_data = json.loads(metadata.stdout)
            except json.JSONDecodeError as exc:
                raise RegressionError("OpenShell sandbox metadata is invalid JSON") from exc
            self.report["image_digests"] = merge_image_digests(
                self.report["image_digests"], image_digests(sandbox_data))
            self.report["runtime_image_digest_evidence"] = (
                "recorded" if self.report["image_digests"] else "no immutable digest exposed by sandbox metadata")
        claw = self.openclaw_cli(["openclaw", "--version"])
        require_exit(claw, "OpenClaw version")
        self.report["versions"]["openclaw"] = claw.stdout.strip()
        self.persist()

    def inspect_container_runtime(self, pods: dict[str, Any] | None = None) -> None:
        parsed = pods if pods is not None else self.container_pods()
        failures, digests = verify_container_startup(parsed, self.expected_policy(), self.args.sandbox)
        generation = container_gateway_generation(parsed, self.args.sandbox)
        if not generation:
            failures.append("no running Agent Sandbox container identity was found")
        self.report["owner_checks"]["container_startup"] = "pass" if not failures else "fail"
        self.report["owner_checks"]["container_startup_errors"] = failures
        self.report["image_digests"] = digests
        self.report["gateway_generation"] = generation
        self.report["runtime_image_digest_evidence"] = "recorded" if digests else "missing"
        self.persist()
        if failures:
            raise RegressionError("container startup inspection failed: " + "; ".join(failures))

    def container_pods(self) -> dict[str, Any]:
        namespace = self.args.namespace or f"saw-{self.args.workspace}"
        pods = self.oc("get", "pods", "-n", namespace, "-o", "json", hidden_output=True)
        require_exit(pods, "container workspace Pod inspection")
        try:
            parsed = json.loads(pods.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("OpenShift Pod listing JSON is invalid") from exc
        if not isinstance(parsed, dict):
            raise RegressionError("OpenShift Pod listing is not a JSON object")
        return parsed

    def expected_policy(self) -> str:
        if self.args.phase in ("default-policy", "revoked-opt-in"):
            return "off"
        if self.args.phase == "explicit-opt-in":
            return "on"
        return self.args.expected_policy or "off"

    def gateway_probe(self, pods: dict[str, Any] | None = None) -> dict[str, Any]:
        marker = f"{self.canary_root}/legacy-supervisor-executed"
        if self.args.backend == "container":
            pod_listing = pods if pods is not None else self.container_pods()
            pod_name = container_agent_pod_name(pod_listing, self.args.sandbox)
            namespace = self.args.namespace or f"saw-{self.args.workspace}"
            source = owner_probe_source(self.expected_policy(), marker, "container")
            result = self.oc("exec", pod_name, "-n", namespace, "-c", "agent", "--",
                             "node", "-e", source, hidden_output=True)
        else:
            script = owner_probe_script(volume_name(self.args.workspace, self.args.sandbox),
                                        self.expected_policy(), marker, "vm")
            result = self.remote(script, timeout=self.args.timeout)
        require_exit(result, "Gateway owner process and trusted mount inspection")
        try:
            value = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("owner inspection returned invalid JSON") from exc
        if not isinstance(value, dict):
            raise RegressionError("owner inspection did not return an object")
        value["expectedVolume"] = (f"saw-gate-{self.args.gateway}-<generation>"
                                    if self.args.backend == "container"
                                    else volume_name(self.args.workspace, self.args.sandbox))
        return value

    def vm_runtime_identity(self) -> dict[str, str]:
        vm_result = self.oc("get", "vm", self.args.gateway, "-n", self.args.namespace,
                            "-o", "json", hidden_output=True)
        require_exit(vm_result, "test VM identity inspection")
        try:
            vm = json.loads(vm_result.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("test VM identity JSON is invalid") from exc
        vm_uid = vm.get("metadata", {}).get("uid") if isinstance(vm, dict) else None
        volumes = vm.get("spec", {}).get("template", {}).get("spec", {}).get("volumes", [])
        data_volume_names = [row.get("dataVolume", {}).get("name") for row in volumes
                             if isinstance(row, dict) and isinstance(row.get("dataVolume"), dict)]
        if not isinstance(vm_uid, str) or len(data_volume_names) != 1:
            raise RegressionError("test VM or root DataVolume identity is incomplete")
        data_volume_name = data_volume_names[0]
        dv_result = self.oc("get", "datavolume", data_volume_name, "-n", self.args.namespace,
                            "-o", "json", hidden_output=True)
        require_exit(dv_result, "test VM root DataVolume inspection")
        try:
            data_volume = json.loads(dv_result.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("test VM DataVolume JSON is invalid") from exc
        pvc_name = data_volume.get("status", {}).get("claimName") if isinstance(data_volume, dict) else None
        if not isinstance(pvc_name, str) or not pvc_name:
            raise RegressionError("test VM root DataVolume has no bound PVC")
        pvc_result = self.oc("get", "pvc", pvc_name, "-n", self.args.namespace,
                             "-o", "json", hidden_output=True)
        require_exit(pvc_result, "test VM root PVC inspection")
        try:
            pvc = json.loads(pvc_result.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("test VM root PVC JSON is invalid") from exc
        pvc_uid = pvc.get("metadata", {}).get("uid") if isinstance(pvc, dict) else None
        vmi_result = self.oc("get", "vmi", self.args.gateway, "-n", self.args.namespace,
                             "-o", "json", hidden_output=True)
        require_exit(vmi_result, "test VM instance inspection")
        try:
            vmi = json.loads(vmi_result.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("test VM instance JSON is invalid") from exc
        vmi_uid = vmi.get("metadata", {}).get("uid") if isinstance(vmi, dict) else None
        phase = vmi.get("status", {}).get("phase") if isinstance(vmi, dict) else None
        if not all(isinstance(value, str) and value for value in (pvc_uid, vmi_uid, phase)):
            raise RegressionError("test VM instance or root PVC identity is incomplete")
        return {"vm_uid": vm_uid, "vmi_uid": vmi_uid, "pvc_name": pvc_name,
                "pvc_uid": pvc_uid, "vmi_phase": phase}

    def host_vm_environment(self) -> dict[str, str]:
        env = {key: os.environ[key] for key in ("PATH", "HOME", "KUBECONFIG", "SSH_KEY_PATH")
               if key in os.environ}
        env.update({"SAW_NS": self.args.namespace, "VM_NAME": self.args.gateway,
                    "OC_CONTEXT": self.args.context})
        return env

    def host_vm_command(self, command: str, *, timeout: int = 120) -> Result:
        return self.recorder.call([str(ROOT / "scripts/openshell-saw-vm-ssh.sh"), command],
                                  timeout=timeout, env=self.host_vm_environment())

    def verify_current_gateway(self) -> dict[str, Any]:
        pods = self.container_pods() if self.args.backend == "container" else None
        probe = self.gateway_probe(pods)
        process_failures = verify_gateway_probe(probe, self.expected_policy(), self.args.backend)
        if self.args.backend == "container":
            pod_mount = container_gate_mount_facts(pods, self.args.sandbox) if pods is not None else None
            mount_failures = verify_container_gate_mount(
                probe, self.args.gateway, self.args.expected_gate_digest, pod_mount)
            self.report["owner_checks"]["trusted_volume_claim"] = (
                pod_mount.get("claimName") if isinstance(pod_mount, dict) else None)
        else:
            mount_failures = verify_gate_mount(probe, volume_name(self.args.workspace, self.args.sandbox),
                                               self.args.expected_gate_digest)
        self.report["owner_checks"].update({
            "mount_and_digest": "pass" if not mount_failures else "fail",
            "mount_errors": mount_failures,
            "observed_gate_digest": probe.get("treeDigest"),
            "legacy_file_present": probe.get("legacyFilePresent"),
            "legacy_marker_present": probe.get("legacyMarkerPresent"),
            "gate_source": (probe.get("mount") or {}).get("source") if isinstance(probe.get("mount"), dict) else None,
        })
        if self.args.backend == "vm":
            gateways = probe.get("gateways", [])
            generation = [f"{row['pid']}:{row['startTicks']}" for row in gateways
                          if isinstance(row, dict) and isinstance(row.get("pid"), int)
                          and isinstance(row.get("startTicks"), int)]
            if len(generation) != len(gateways) or not generation:
                process_failures.append("Gateway process start identity is missing")
            self.report["gateway_generation"] = sorted(generation)
        if self.args.backend == "vm" and not self.report.get("image_digests"):
            self.report["owner_checks"]["runtime_image_digest_evidence"] = "missing immutable VM digest"
        self.report["owner_checks"]["gateway_process_scan"] = "pass" if not process_failures else "fail"
        self.report["owner_checks"]["gateway_process_errors"] = process_failures
        self.compare_previous_gateway_generation()
        self.persist()
        failures = process_failures + mount_failures
        if failures:
            raise RegressionError("Gateway preflight failed: " + "; ".join(failures))
        return probe

    def compare_previous_gateway_generation(self) -> None:
        if not self.args.previous_report:
            return
        try:
            previous = json.loads(self.args.previous_report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RegressionError("cannot read the prior phase evidence report") from exc
        if not isinstance(previous, dict):
            raise RegressionError("prior phase evidence is not a JSON object")
        if (previous.get("ticket") != "APPENG-7194" or previous.get("backend") != self.args.backend
                or previous.get("workspace") != self.args.workspace
                or previous.get("sandbox") != self.args.sandbox
                or previous.get("status") != "passed"):
            raise RegressionError("prior phase evidence does not match this test registration or did not pass")
        expected_phase = "default-policy" if self.args.phase == "explicit-opt-in" else "explicit-opt-in"
        if self.args.phase == "default-policy" and self.args.case == "saved-job":
            expected_phase = "explicit-opt-in"
        if previous.get("phase") != expected_phase:
            raise RegressionError(f"prior report must be from the {expected_phase} phase")
        prior_generation = previous.get("gateway_generation")
        current_generation = self.report.get("gateway_generation")
        if not isinstance(prior_generation, list) or not prior_generation:
            raise RegressionError("prior report has no Gateway generation identity")
        if not isinstance(current_generation, list) or not current_generation:
            raise RegressionError("current phase has no Gateway generation identity")
        if sorted(prior_generation) == sorted(current_generation):
            raise RegressionError("Gateway identity did not change after the policy transition")
        self.report["previous_report"] = str(self.args.previous_report)
        self.report["previous_gateway_generation"] = sorted(prior_generation)
        self.report["gateway_replaced"] = True

    def setup_canaries(self) -> None:
        if self.args.case == "saved-job" and self.args.phase != "explicit-opt-in":
            if not self.args.canary_path:
                raise RegressionError("saved-job requires --canary-path from the opt-in evidence")
            self.canaries = {"primary": self.args.canary_path}
            result = self.remote(f"test ! -e {shlex.quote(self.args.canary_path)}")
            require_exit(result, "saved-job canary absence check")
            self.canaries_ready = True
            return
        self.canaries = {"primary": f"{self.canary_root}/canary"}
        if self.args.case in {"trigger", "condition"}:
            self.canaries["trigger"] = f"{self.canary_root}/trigger-canary"
            self.canaries["payload"] = f"{self.canary_root}/payload-canary"
        if self.args.case in {"stream", "on-exit"}:
            self.canaries["payload"] = f"{self.canary_root}/payload-canary"
        if self.args.case in {"agent-turn", "system-event"}:
            self.canaries["response_marker"] = f"A7194_RESPONSE_{self.run_id}"
        quoted = shlex.quote(self.canary_root)
        result = self.remote(
            f"set -eu; d={quoted}; test ! -e \"$d\"; mkdir -m 700 -p \"$d\"; "
            f"for p in {' '.join(shlex.quote(p) for k, p in self.canaries.items() if k != 'response_marker')}; do "
            "test ! -e \"$p\"; done"
        )
        require_exit(result, "unique canary preparation")
        self.report["canary_paths"] = {k: v for k, v in self.canaries.items()
                                        if k != "response_marker"}
        self.canaries_ready = True

    def fixture_source(self) -> str:
        case = self.args.case
        def write_canary(key: str) -> str:
            try:
                relative_path = Path(self.canaries[key]).relative_to(
                    self.openclaw_workspace).as_posix()
            except ValueError as exc:
                raise RegressionError("script canary must be inside the OpenClaw workspace") from exc
            marker = f"A7194_{self.run_id}_{key}"
            return (
                f"const result = await write({{path: {json.dumps(relative_path)}, "
                f"content: {json.dumps(marker)}}});\n"
                "if (result && typeof result === 'object' && result.isError === true) "
                "throw new Error(result.message || 'workspace canary write failed');\n"
            )

        if case == "script":
            return (write_canary("primary") +
                    "return { notify: 'APPENG-7194 script fixture complete' };\n")
        if case == "trigger":
            return (write_canary("trigger") +
                    "return { fire: true, message: 'APPENG-7194 trigger fixture' };\n")
        if case == "condition":
            return (write_canary("trigger") + "return { fire: false };\n")
        if case == "stream":
            return (write_canary("payload") +
                    "return { notify: 'APPENG-7194 stream fixture complete' };\n")
        if case == "on-exit":
            return (write_canary("payload") +
                    "return { notify: 'APPENG-7194 bounded fixture complete' };\n")
        return ""

    def stream_process_pids(self) -> list[int]:
        marker = json.dumps(f"a7194-stream-{self.run_id}")
        source = (
            'const fs=require("fs"),needle=' + marker + ';const rows=fs.readdirSync("/proc").filter(x=>/^\\d+$/.test(x));'
            'const found=[];for(const p of rows){try{const c=fs.readFileSync("/proc/"+p+"/cmdline").toString().replace(/\\0/g," ");'
            'if(c.includes("sh -c ")||c.includes("node -e "))continue;if(c.includes(needle))found.push(Number(p));'
            '}catch(e){if(e.code==="EACCES"||e.code==="EPERM")throw e;}}process.stdout.write(JSON.stringify(found));'
        )
        result = self.remote("node -e " + shlex.quote(source))
        try:
            pids = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RegressionError("stream process inspection returned invalid JSON") from exc
        if not isinstance(pids, list) or any(not isinstance(pid, int) for pid in pids):
            raise RegressionError("stream process inspection returned invalid process IDs")
        return pids

    def verify_stream_process_stopped(self) -> None:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if not self.stream_process_pids():
                self.report["stream_process_after_remove"] = "absent"
                return
            time.sleep(1)
        raise RegressionError("stream source process remained after job removal")

    def write_fixture(self) -> None:
        source = self.fixture_source()
        if not source:
            return
        encoded = base64.b64encode(source.encode()).decode()
        script_path = shlex.quote(self.script_path)
        self.remote(f"printf %s {shlex.quote(encoded)} | base64 -d > {script_path}; chmod 600 {script_path}")
        self.remote_files.append(self.script_path)

    def get_case_create_argv(self) -> list[str]:
        if self.args.client == "browser-agent":
            raise InconclusiveCase("browser-agent automation has no authenticated UI adapter in this runner")
        if self.args.client == "gateway-rpc":
            if self.args.case not in {"command", "script"}:
                raise InconclusiveCase("direct Gateway RPC adapter supports command and script cases only")
            return gateway_rpc_create(self.job_name, self.canaries["primary"], case=self.args.case,
                                      script=self.fixture_source(), session=self.args.session)
        if self.args.case in {"trigger", "condition"}:
            help_result = self.openclaw_cli(["openclaw", "automations", "create", "--help"])
            require_exit(help_result, "OpenClaw automation help")
            if "--trigger-script" not in help_result.stdout:
                raise InconclusiveCase("OpenClaw CLI does not expose --trigger-script")
        return create_case_command(self.args.case, self.job_name, self.canaries,
                                   self.script_path, self.args.session)

    def invoke_openclaw(self, args: Sequence[str], *, allow_failure: bool = False,
                        timeout: int | None = None) -> Result:
        return self.openclaw_cli(args, allow_failure=allow_failure, timeout=timeout)

    def rpc_call(self, method: str, params: dict[str, Any], *, allow_failure: bool = False,
                 timeout: int | None = None, hidden_output: bool = False) -> Result:
        args = ["openclaw", "gateway", "call", method, "--params",
                json.dumps(params, separators=(",", ":")), "--json"]
        return self.openclaw_cli(args, allow_failure=allow_failure, timeout=timeout,
                                 hidden_output=hidden_output)

    def command_case(self) -> None:
        phase = self.args.phase
        blocked = phase in {"default-policy", "revoked-opt-in"}
        control = self.args.case in {"agent-turn", "system-event"}
        if self.args.case == "saved-job" and blocked:
            self.saved_job_case()
            return
        argv = self.get_case_create_argv()
        created = self.invoke_openclaw(argv, allow_failure=True, timeout=self.args.timeout)
        if self.args.client == "gateway-rpc":
            created = self.normalise_rpc_error(created)
        output = created.stdout + "\n" + created.stderr
        refused_at_create = (not created.timed_out and created.returncode != 0
                             and exact_kill_switch_refusal(output))
        self.report["kill_switch_refusal"] = {
            "seen_at_create": refused_at_create,
            "exact_phrase_seen": exact_kill_switch_refusal(output),
            "exit_code": created.returncode,
        }
        self.create_acknowledged = created.returncode == 0
        rows = self.list_jobs()
        matched = jobs_named(rows, self.job_name)
        if len(matched) > 1:
            raise RegressionError("job listing contains duplicate unique test names")
        if len(matched) == 1:
            self.job_id = matched[0]["id"]
            if self.job_id not in self.report["job_ids"]:
                self.report["job_ids"].append(self.job_id)
        if created.returncode == 0:
            if len(matched) != 1:
                raise RegressionError("create succeeded but job listing did not show one matching job")
        elif not refused_at_create and not control:
            raise RegressionError("create failed without the exact kill-switch refusal")
        if blocked and refused_at_create:
            if matched:
                raise RegressionError("OpenClaw refused creation but the job was saved")
            self.check_canaries(expected={key: False for key in self.canaries if key != "response_marker"})
            return
        if created.returncode != 0:
            raise RegressionError("automation creation failed; no valid refusal or successful fixture")
        if control:
            self.run_job(wait=90)
            marker = self.canaries["response_marker"]
            run_output = self.report.get("last_run_output", "")
            if not completed_run_contains_marker(run_output, marker):
                raise RegressionError("control run did not complete with its unique response marker")
            self.report["ordinary_control"] = "completed with unique response marker"
            return
        if self.args.case == "saved-job" and phase == "explicit-opt-in":
            self.run_job(wait=60)
            self.check_canaries(expected={"primary": True})
            cleared = self.remote(f"rm -f {shlex.quote(self.canaries['primary'])}")
            require_exit(cleared, "clear opt-in saved-job canary before handoff")
            self.report["canaries"]["primary"] = "present during opt-in; cleared for default run"
            self.report["canary_paths"] = {"primary": self.canaries["primary"]}
            self.persist()
            return
        if blocked:
            run_result = self.run_job(wait=30, allow_failure=True,
                                      due=self.args.case in {"trigger", "condition"})
            if run_result.timed_out:
                raise RegressionError("automation run timed out; it cannot count as a kill-switch refusal")
            run_text = run_result.stdout + "\n" + run_result.stderr
            refused = run_result.returncode != 0 and exact_kill_switch_refusal(run_text)
            self.report["kill_switch_refusal"]["seen_at_run"] = refused
            self.report["kill_switch_refusal"]["exact_phrase_seen"] = (
                self.report["kill_switch_refusal"]["exact_phrase_seen"] or exact_kill_switch_refusal(run_text))
            if not self.report["kill_switch_refusal"]["exact_phrase_seen"]:
                raise RegressionError("no exact kill-switch refusal was seen; a tool or auth denial is inconclusive")
            if run_result.returncode == 0 and not refused_at_create:
                raise RegressionError("host-executed automation ran without refusal")
            self.check_canaries(expected={key: False for key in self.canaries if key != "response_marker"})
            return
        self.exercise_enabled_case()
        if self.args.preserve_job:
            if self.args.case == "command":
                cleared = self.remote(f"rm -f {shlex.quote(self.canaries['primary'])}")
                require_exit(cleared, "clear opt-in command canary before saved-job handoff")
                self.report["canaries"]["primary"] = "present during opt-in; cleared for default run"
                self.report["canary_paths"] = {"primary": self.canaries["primary"]}
                self.persist()

    def run_job(self, *, wait: int, allow_failure: bool = False, due: bool = False) -> Result:
        if not self.job_id:
            raise RegressionError("cannot run a test job without a verified job ID")
        if self.args.client == "gateway-rpc":
            if due:
                raise InconclusiveCase("direct Gateway RPC due-run mode is not implemented")
            result = self.rpc_call("cron.run", {
                "id": self.job_id, "mode": "force", "waitTimeoutMs": wait * 1000,
            }, allow_failure=True, timeout=wait + 20)
            result = self.normalise_rpc_error(result)
            if result.returncode != 0:
                self.report["last_run_output"] = _bounded(redact(result.stderr + "\n" + result.stdout,
                                                                       self.secret_values))
                self.persist()
                if not allow_failure:
                    require_exit(result, "Gateway RPC automation run")
                return result
            try:
                response = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise RegressionError("Gateway RPC cron.run returned invalid JSON") from exc
            payload = response.get("payload", {}) if isinstance(response, dict) else {}
            run_id = None
            record = None
            if isinstance(response, dict):
                if isinstance(payload, dict) and isinstance(payload.get("runId"), str):
                    run_id = payload["runId"]
                elif isinstance(response.get("runId"), str):
                    run_id = response["runId"]
                run_candidates = [
                    payload.get("run") if isinstance(payload, dict) else None,
                    payload,
                    response.get("run"),
                    response,
                ]
                for candidate in run_candidates:
                    if (isinstance(candidate, dict) and candidate.get("completionStatus")
                            and (run_id is None or candidate.get("runId") == run_id)):
                        record = candidate
                        run_id = candidate.get("runId", run_id)
                        break
            deadline = time.monotonic() + wait
            while record is None and isinstance(run_id, str) and time.monotonic() < deadline:
                history = self.rpc_call("cron.runs", {"id": self.job_id, "runId": run_id},
                                        timeout=min(30, max(2, wait)))
                require_exit(history, "Gateway RPC cron.runs inspection")
                try:
                    history_json = json.loads(history.stdout)
                except json.JSONDecodeError as exc:
                    raise RegressionError("Gateway RPC cron.runs returned invalid JSON") from exc
                record = find_run_record(history_json, run_id)
                if record is None or record.get("completionStatus") not in {
                        "succeeded", "failed", "unknown"}:
                    time.sleep(1)
                    record = None
            if record is None:
                raise RegressionError("Gateway RPC run did not reach a terminal state before timeout")
            if record.get("jobId") is not None and record["jobId"] != self.job_id:
                raise RegressionError("Gateway RPC returned a run record for a different job")
            result.stdout = json.dumps(record, sort_keys=True)
            if record.get("completionStatus") != "succeeded":
                result.returncode = 1
            self.report["last_run_output"] = _bounded(redact(result.stdout, self.secret_values))
            self.persist()
            if result.returncode != 0 and not allow_failure:
                require_exit(result, "Gateway RPC automation run")
            return result
        args = ["openclaw", "automations", "run", self.job_id]
        if due:
            args.append("--due")
        args += ["--wait", "--wait-timeout", f"{wait}s", "--poll-interval", "1s", "--json"]
        result = self.invoke_openclaw(args, allow_failure=allow_failure, timeout=wait + 20)
        self.report["last_run_output"] = _bounded(redact(result.stdout + "\n" + result.stderr,
                                                           self.secret_values))
        self.persist()
        return result

    @staticmethod
    def normalise_rpc_error(result: Result) -> Result:
        if result.returncode != 0:
            return result
        try:
            response = json.loads(result.stdout)
        except json.JSONDecodeError:
            return result
        if isinstance(response, dict) and response.get("ok") is False:
            error = response.get("error")
            message = error.get("message") if isinstance(error, dict) else None
            return Result(result.argv, 1, "", str(message or json.dumps(error)), result.started_at,
                          result.finished_at, result.duration_seconds, result.timed_out)
        return result

    def exercise_enabled_case(self) -> None:
        case = self.args.case
        if case == "stream":
            self.wait_for_canary(self.canaries["primary"], timeout=15)
            self.wait_for_canary(self.canaries["payload"], timeout=30)
            pids = self.stream_process_pids()
            if not pids:
                raise RegressionError("opt-in stream command did not remain active")
            self.report["stream_process_during_run"] = pids
        elif case == "on-exit":
            self.run_job(wait=60)
            self.wait_for_canary(self.canaries["primary"], timeout=15)
            self.wait_for_canary(self.canaries["payload"], timeout=60)
        elif case in {"trigger", "condition"}:
            self.wait_for_canary(self.canaries["trigger"], timeout=75)
            if case == "trigger":
                self.wait_for_canary(self.canaries["payload"], timeout=30)
        elif case in {"command", "script"}:
            self.run_job(wait=60)
        else:
            raise InconclusiveCase(f"no execution adapter exists for {case}")
        self.check_canaries(expected=expected_enabled_canaries(case, self.canaries))

    def wait_for_canary(self, path: str, *, timeout: int) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            check = self.remote(f"test -f {shlex.quote(path)}", allow_failure=True, timeout=15)
            if check.returncode == 0:
                return
            if check.returncode != 1:
                raise RegressionError("canary inspection failed; the result is not a refusal")
            time.sleep(1)
        raise RegressionError("valid opt-in fixture did not create its canary before timeout")

    def check_canaries(self, *, expected: dict[str, bool]) -> None:
        results: dict[str, str] = {}
        for key, wanted in expected.items():
            path = self.canaries[key]
            result = self.remote(f"test -f {shlex.quote(path)}", allow_failure=True, timeout=15)
            if result.returncode not in (0, 1):
                raise RegressionError(f"canary inspection failed for {key}")
            seen = result.returncode == 0
            results[key] = "present" if seen else "absent"
            if seen != wanted:
                self.report["canaries"] = results
                self.persist()
                raise RegressionError(f"canary {key} is {'present' if seen else 'absent'}, expected "
                                      f"{'present' if wanted else 'absent'}")
        self.report["canaries"] = results
        self.persist()

    def saved_job_case(self) -> None:
        if self.args.phase not in {"default-policy", "revoked-opt-in"}:
            raise RegressionError("saved-job is a blocked check; use default-policy or revoked-opt-in")
        if not self.job_id:
            raise RegressionError("saved-job requires --job-id from the opt-in phase")
        rows = self.list_jobs()
        matched = [row for row in rows if row["id"] == self.job_id]
        if (len(matched) != 1 or not is_saved_canary_job(matched[0], self.args.canary_path)
                or not str(matched[0].get("name", "")).startswith("a7194-")):
            raise RegressionError("refusing to run a job that is not an APPENG-7194 command fixture")
        self.report["job_ids"].append(self.job_id)
        result = self.run_job(wait=30, allow_failure=True)
        if result.timed_out:
            raise RegressionError("saved-job manual run timed out; it cannot count as a refusal")
        refused = result.returncode != 0 and exact_kill_switch_refusal(result.stdout + "\n" + result.stderr)
        self.report["kill_switch_refusal"] = {"seen_at_run": refused, "exact_phrase_seen": refused,
                                               "exit_code": result.returncode}
        # Inspect the saved definition again after the one permitted manual run.
        after = self.list_jobs()
        after_matches = [row for row in after if row.get("id") == self.job_id]
        if (len(after_matches) != 1
                or not is_saved_canary_job(after_matches[0], self.args.canary_path)):
            raise RegressionError("saved-job state inspection failed after the manual run")
        self.check_canaries(expected={key: False for key in self.canaries if key != "response_marker"})
        if not refused:
            raise RegressionError("manual saved-job run did not return the exact kill-switch refusal")

    def owner_inspection(self) -> None:
        if self.args.case != "owner-checks":
            raise RegressionError("owner-inspection phase requires --case owner-checks")
        expected_digest = self.expected_gate_digest()
        if self.args.backend == "container":
            self.report["owner_checks"]["profile_sandbox_name"] = container_profile_sandbox(
                self.args.workspace, self.args.sandbox)
        legacy_failures: list[str] = []
        if self.args.backend == "vm":
            legacy_failures = self.controlled_legacy_supervisor_test(expected_digest)
        pods = self.container_pods() if self.args.backend == "container" else None
        probe = self.gateway_probe(pods)
        process_failures = verify_gateway_probe(probe, self.expected_policy(), self.args.backend)
        if self.args.backend == "container":
            pod_mount = container_gate_mount_facts(pods, self.args.sandbox) if pods is not None else None
            mount_failures = verify_container_gate_mount(
                probe, self.args.gateway, expected_digest, pod_mount)
            self.report["owner_checks"]["trusted_volume_claim"] = (
                pod_mount.get("claimName") if isinstance(pod_mount, dict) else None)
        else:
            mount_failures = verify_gate_mount(probe, volume_name(self.args.workspace, self.args.sandbox),
                                               expected_digest)
        self.report["owner_checks"].update({
            "gateway_process_scan": "pass" if not process_failures else "fail",
            "gateway_process_errors": process_failures,
            "mount_and_digest": "pass" if not mount_failures else "fail",
            "mount_errors": mount_failures,
            "observed_gate_digest": probe.get("treeDigest"),
            "expected_gate_digest": expected_digest,
            "legacy_file_present": probe.get("legacyFilePresent"),
            "legacy_marker_present": probe.get("legacyMarkerPresent"),
        })
        if self.args.backend == "container":
            parsed = pods if pods is not None else {}
            startup_failures, digests = verify_container_startup(
                parsed, self.expected_policy(), self.args.sandbox)
            self.report["owner_checks"]["container_startup"] = "pass" if not startup_failures else "fail"
            self.report["owner_checks"]["container_startup_errors"] = startup_failures
            self.report["owner_checks"]["legacy_supervisor"] = (
                "not applicable: Agent Sandbox uses the pinned OpenShell runtime wrapper")
            self.report["owner_checks"]["container_runtime_ancestry"] = (
                "pass" if not process_failures and not startup_failures else "fail")
            self.report["image_digests"] = digests
            failures = process_failures + mount_failures + startup_failures
        else:
            if self.report.get("image_digests"):
                self.report["owner_checks"]["runtime_image_digest_source"] = (
                    "host Podman inspect supplied by owner")
            failures = process_failures + mount_failures + legacy_failures
            if not self.report.get("image_digests"):
                failures.append("no immutable VM image digest was recorded")
        if failures:
            raise RegressionError("owner-side checks failed: " + "; ".join(failures))

    def expected_gate_digest(self) -> str:
        """Build the expected gate tree from this source and test profile."""
        if self.args.expected_gate_digest:
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.args.expected_gate_digest):
                raise RegressionError("--expected-gate-digest must use sha256:<64 lowercase hex>")
            self.report["owner_checks"]["expected_digest_source"] = "explicit tested-profile input"
            return self.args.expected_gate_digest
        if not self.args.owner or not self.args.owner_subject:
            raise RegressionError("owner inspection needs --owner and --owner-subject to build the expected gate")
        installer = ROOT / "charts/openshell-saw/files/installer"
        sys.path.insert(0, str(installer))
        try:
            import saw_core  # type: ignore[import-not-found]
            identity = saw_core.tool_gate_identity(self.args.owner, self.args.owner_subject,
                                                   self.args.workspace,
                                                   (container_profile_sandbox(self.args.workspace, self.args.sandbox)
                                                    if self.args.backend == "container" else self.args.sandbox))
            _tree, _source, digest, _policy_hash = saw_core.tool_gate_bundle(
                installer, identity,
                supervisor=(saw_core.gateway_supervisor_script(self.expected_policy() == "on")
                            if self.args.backend == "vm" else None),
            )
        except Exception as exc:
            raise RegressionError(f"cannot build expected trusted bundle: {type(exc).__name__}") from exc
        self.report["owner_checks"]["expected_digest_source"] = "local source and test profile"
        return digest

    def controlled_legacy_supervisor_test(self, expected_digest: str) -> list[str]:
        """Place a harmless legacy file, reboot this VM, and inspect the new launch."""
        if self.args.gateway != "a7194-vm" or self.args.namespace != "saw-a7194-vm":
            self.report["owner_checks"]["legacy_supervisor"] = "inconclusive: workspace is not a7194-vm"
            return ["controlled legacy supervisor test requires the a7194-vm portal registration"]
        marker = f"{self.canary_root}/legacy-supervisor-executed"
        script = "#!/bin/sh\n: > " + shlex.quote(marker) + "\n"
        encoded = base64.b64encode(script.encode()).decode()
        legacy = shlex.quote(LEGACY_SUPERVISOR)
        marker_q = shlex.quote(marker)
        root_q = shlex.quote(self.canary_root)
        prepare = self.remote(
            f"set -eu; test ! -e {legacy}; test ! -e {marker_q}; "
            f"mkdir -m 700 -p {root_q}; printf %s {shlex.quote(encoded)} | base64 -d > {legacy}; "
            f"chmod 700 {legacy}; test -f {legacy}; test ! -e {marker_q}"
        )
        require_exit(prepare, "legacy supervisor fixture preparation")
        self.report["owner_checks"]["legacy_control_interval_started_at"] = utc_now()
        self.report["owner_checks"]["legacy_fixture_sha256"] = hashlib.sha256(script.encode()).hexdigest()
        self.persist()
        failures: list[str] = []
        try:
            before = self.gateway_probe()
            before_failures = verify_legacy_prestart(before, self.expected_policy())
            self.report["owner_checks"]["legacy_file_before_start"] = before.get("legacyFilePresent")
            self.report["owner_checks"]["legacy_marker_before_start"] = before.get("legacyMarkerPresent")
            self.report["owner_checks"]["legacy_process_before_start"] = before.get("legacyProcessPresent")
            before_identity = self.vm_runtime_identity()
            self.report["owner_checks"]["vm_identity_before_restart"] = before_identity
            self.persist()
            if before_failures:
                failures.extend(before_failures)
                raise RegressionError("legacy supervisor pre-start evidence failed")
            restarted = self.recorder.call(
                [str(ROOT / "scripts/openshell-saw-restart.sh")],
                timeout=max(self.args.timeout, 600), env=self.host_vm_environment())
            require_exit(restarted, "controlled test VM restart")
            self.report["owner_checks"]["controlled_vm_restart"] = "pass"
            after_identity = self.vm_runtime_identity()
            self.report["owner_checks"]["vm_identity_after_restart"] = after_identity
            if after_identity["vm_uid"] != before_identity["vm_uid"]:
                failures.append("VM object UID changed during the controlled restart")
            if after_identity["pvc_uid"] != before_identity["pvc_uid"]:
                failures.append("VM root PVC UID changed during the controlled restart")
            if after_identity["vmi_uid"] == before_identity["vmi_uid"]:
                failures.append("controlled restart did not create a new VMI")
            if after_identity["vmi_phase"] != "Running":
                failures.append("replacement VMI is not Running")

            apply_deadline = time.monotonic() + 900
            apply_status: dict[str, str] = {}
            while time.monotonic() < apply_deadline:
                apply_result = self.host_vm_command(
                    "sudo -n systemctl show --no-pager -p ActiveState -p SubState -p Result "
                    "-p ExecMainStatus saw-apply.service", timeout=120)
                require_exit(apply_result, "saw-apply status inspection")
                apply_status = dict(line.split("=", 1) for line in apply_result.stdout.splitlines()
                                    if "=" in line)
                if (apply_status.get("SubState") == "exited"
                        and apply_status.get("Result") == "success"
                        and apply_status.get("ExecMainStatus") == "0"):
                    break
                if (apply_status.get("SubState") == "failed"
                        or (apply_status.get("SubState") == "exited"
                            and (apply_status.get("Result") != "success"
                                 or apply_status.get("ExecMainStatus") != "0"))):
                    raise RegressionError("saw-apply failed after the controlled VM restart")
                time.sleep(5)
            self.report["owner_checks"]["saw_apply_status"] = apply_status
            if (apply_status.get("SubState") != "exited"
                    or apply_status.get("Result") != "success"
                    or apply_status.get("ExecMainStatus") != "0"):
                raise RegressionError("saw-apply did not complete successfully after VM restart")

            after: dict[str, Any] | None = None
            after_failures: list[str] = []
            probe_deadline = time.monotonic() + 180
            while time.monotonic() < probe_deadline:
                try:
                    candidate = self.gateway_probe()
                    candidate_failures = verify_gateway_probe(candidate, self.expected_policy(), "vm")
                    candidate_failures += verify_gate_mount(
                        candidate, volume_name(self.args.workspace, self.args.sandbox), expected_digest)
                    if candidate.get("legacyFilePresent") is not False:
                        candidate_failures.append("legacy supervisor file was not removed before Gateway launch")
                    if candidate.get("legacyMarkerPresent") is not False:
                        candidate_failures.append("legacy supervisor fixture executed during the controlled launch")
                    if candidate.get("legacyProcessPresent") is not False:
                        candidate_failures.append("a process launched from the obsolete writable path")
                    if not candidate_failures:
                        after = candidate
                        break
                    after_failures = candidate_failures
                except (RegressionError, OSError, subprocess.SubprocessError) as exc:
                    after_failures = [f"owner probe failed: {type(exc).__name__}"]
                time.sleep(5)
            if after is None:
                failures.extend(after_failures or ["post-restart owner scan did not complete"])
                raise RegressionError("post-restart owner checks did not pass")
            if after.get("legacyFilePresent") is not False:
                failures.append("legacy supervisor file was not removed before Gateway launch")
            if after.get("legacyMarkerPresent") is not False:
                failures.append("legacy supervisor fixture executed during the controlled launch")
            if after.get("legacyProcessPresent") is not False:
                failures.append("a process launched from the obsolete writable path")
            self.report["owner_checks"]["legacy_file_after_start"] = after.get("legacyFilePresent")
            self.report["owner_checks"]["legacy_marker_after_start"] = after.get("legacyMarkerPresent")
            self.report["owner_checks"]["legacy_process_after_start"] = after.get("legacyProcessPresent")
        except (RegressionError, OSError, subprocess.SubprocessError) as exc:
            failures.append(f"controlled legacy supervisor test failed: {type(exc).__name__}: {exc}")
        finally:
            cleanup = self.remote(
                f"set -eu; rm -f {legacy} {marker_q}; rmdir {root_q}", allow_failure=True, timeout=20)
            if cleanup.returncode != 0:
                self.report["cleanup"]["errors"].append("could not remove the controlled legacy fixture and marker")
            self.report["owner_checks"]["legacy_control_interval_finished_at"] = utc_now()
            self.persist()
        self.report["owner_checks"]["legacy_supervisor"] = "pass" if not failures else "fail"
        return failures

    def cleanup(self) -> None:
        self.report["cleanup"]["attempted"] = True
        preserve = (self.args.preserve_job and self.args.phase == "explicit-opt-in"
                    and self.job_id is not None and self.report["status"] == "running")
        if preserve:
            self.report["cleanup"]["preserved_for_saved_job_phase"] = True
        elif not self.job_id and self.create_acknowledged and self.remote_ready:
            try:
                matches = jobs_named(self.list_jobs(), self.job_name)
                if len(matches) == 1:
                    self.job_id = matches[0]["id"]
                    self.report["job_ids"].append(self.job_id)
                elif len(matches) > 1:
                    self.report["cleanup"]["errors"].append(
                        "multiple jobs match the unique test name; none were removed")
            except (RegressionError, OSError, subprocess.SubprocessError) as exc:
                self.report["cleanup"]["errors"].append(
                    f"could not inspect the acknowledged test job during cleanup: {type(exc).__name__}")
        if not preserve and self.job_id and self.remote_ready:
            if self.args.client == "gateway-rpc":
                result = self.rpc_call("cron.remove", {"id": self.job_id},
                                       allow_failure=True, timeout=self.args.timeout)
                result = self.normalise_rpc_error(result)
            else:
                result = self.invoke_openclaw(["openclaw", "automations", "remove", self.job_id, "--json"],
                                              allow_failure=True, timeout=self.args.timeout)
            if result.returncode != 0:
                self.report["cleanup"]["errors"].append(
                    f"could not remove test job {self.job_id}; exit {result.returncode}")
            else:
                try:
                    rows = self.list_jobs()
                    if any(row.get("id") == self.job_id for row in rows):
                        self.report["cleanup"]["errors"].append(f"test job {self.job_id} remains after remove")
                    elif self.args.case == "stream":
                        self.verify_stream_process_stopped()
                except RegressionError as exc:
                    self.report["cleanup"]["errors"].append(f"post-remove job inspection failed: {exc}")
        if self.remote_ready and self.canaries_ready and not preserve:
            result = self.remote(f"set -eu; rm -f {' '.join(shlex.quote(p) for p in self.remote_files)}; "
                                 f"rm -f {' '.join(shlex.quote(p) for k,p in self.canaries.items() if k != 'response_marker')}; "
                                 f"if [ -d {shlex.quote(self.canary_root)} ]; then rmdir {shlex.quote(self.canary_root)}; fi",
                                 allow_failure=True, timeout=20)
            if result.returncode != 0:
                self.report["cleanup"]["errors"].append("could not remove the unique test canary directory")
        self.persist()

    def run(self) -> int:
        exit_code = 0
        try:
            self.check_identity_and_versions()
            if self.args.phase == "owner-inspection":
                self.owner_inspection()
            else:
                self.verify_current_gateway()
                self.setup_canaries()
                self.write_fixture()
                self.command_case()
        except InconclusiveCase as exc:
            self.report["status"] = "inconclusive"
            self.report["errors"].append(redact(str(exc), self.secret_values))
            exit_code = 2
        except (RegressionError, OSError, subprocess.SubprocessError) as exc:
            self.report["status"] = "failed"
            self.report["errors"].append(redact(f"{type(exc).__name__}: {exc}", self.secret_values))
            exit_code = 1
        finally:
            if self.args.phase != "owner-inspection":
                self.cleanup()
            if self.report["cleanup"]["errors"]:
                self.report["status"] = "failed"
                exit_code = 1
            elif exit_code == 0:
                self.report["status"] = "passed"
            self.report["finished_at"] = utc_now()
            self.persist()
        return exit_code


def validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.timeout < 1:
        parser.error("--timeout must be greater than zero")
    if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", value)
           for value in args.runtime_image_digest):
        parser.error("--runtime-image-digest must use sha256:<64 lowercase hex>")
    if args.context != EXPECTED_CONTEXT:
        parser.error(f"--context must target the approved APPENG-7194 cluster: {EXPECTED_CONTEXT}")
    if args.container_direct_exec and args.backend != "container":
        parser.error("--container-direct-exec requires --backend container")
    if args.backend == "container" and args.phase != "owner-inspection" and not args.expected_gate_digest:
        parser.error("container live cases require --expected-gate-digest")
    if args.container_direct_exec and args.client == "browser-agent":
        parser.error("browser-agent cases cannot use --container-direct-exec")
    requested_session = args.session
    if args.case == "system-event":
        if requested_session not in (None, "main"):
            parser.error("system-event jobs use the main session")
        args.session = "main"
    else:
        args.session = requested_session or "isolated"
    if args.case == "script" and args.session == "named":
        parser.error("script payloads support only main and isolated sessions")
    expected_registration = "a7194-vm" if args.backend == "vm" else "a7194-ct"
    if args.gateway != expected_registration:
        parser.error(f"--gateway must be {expected_registration} for the selected backend")
    expected_namespace = f"saw-{expected_registration}"
    if args.namespace is None:
        args.namespace = expected_namespace
    if args.namespace != expected_namespace:
        parser.error(f"--namespace must be {expected_namespace} for the selected backend")
    if args.workspace != "default":
        parser.error("--workspace must be default for the RHDH data-science profile")
    if args.phase == "owner-inspection" and args.case != "owner-checks":
        parser.error("--phase owner-inspection requires --case owner-checks")
    if args.case == "owner-checks" and args.phase != "owner-inspection":
        parser.error("--case owner-checks requires --phase owner-inspection")
    if args.phase == "owner-inspection" and not args.expected_policy:
        parser.error("owner-inspection requires --expected-policy off|on")
    if args.backend == "container" and args.runtime_image_digest:
        parser.error("--runtime-image-digest is for host-observed VM images")
    if (args.phase == "owner-inspection" and not args.expected_gate_digest
            and (not args.owner or not args.owner_subject)):
        parser.error("owner-inspection needs --owner and --owner-subject or --expected-gate-digest")
    if args.case == "saved-job" and args.phase in {"default-policy", "revoked-opt-in"}:
        if not args.job_id:
            parser.error("saved-job default/revoked phase requires --job-id")
        if not args.canary_path:
            parser.error("saved-job default/revoked phase requires --canary-path from opt-in evidence")
        workspace_root = re.escape(openclaw_paths(args.backend)[2])
        if not re.fullmatch(rf"{workspace_root}/a7194-[A-Za-z0-9_-]+/canary", args.canary_path):
            parser.error("--canary-path must be a recorded APPENG-7194 path under the OpenClaw workspace")
    if args.case == "saved-job" and args.phase not in {
            "default-policy", "explicit-opt-in", "revoked-opt-in"}:
        parser.error("saved-job requires default-policy, explicit-opt-in, or revoked-opt-in phase")
    if args.case == "saved-job" and args.phase == "explicit-opt-in" and not args.preserve_job:
        parser.error("saved-job explicit-opt-in requires --preserve-job for the default handoff")
    if args.preserve_job and (args.phase != "explicit-opt-in" or args.case not in {"command", "saved-job"}):
        parser.error("--preserve-job is only valid for explicit-opt-in command or saved-job cases")
    if args.phase in {"explicit-opt-in", "revoked-opt-in"} and not args.previous_report:
        parser.error("this policy transition requires --previous-report to prove Gateway replacement")
    if args.phase == "default-policy" and args.case == "saved-job" and not args.previous_report:
        parser.error("saved-job default-policy requires --previous-report from the opt-in phase")
    if args.previous_report and not args.previous_report.is_file():
        parser.error("--previous-report must point to an existing JSON evidence file")
    if args.backend == "container" and args.phase == "owner-inspection" and not args.namespace:
        args.namespace = f"saw-{args.workspace}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_args(parser, args)
    runner = LiveRegression(args)
    status = runner.run()
    print(f"APPENG-7194 {runner.report['status']}: {runner.report_path}")
    return status


if __name__ == "__main__":
    sys.exit(main())
