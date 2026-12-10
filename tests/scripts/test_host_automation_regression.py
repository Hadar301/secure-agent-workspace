"""False-pass checks for the APPENG-7194 live evidence runner."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.ci import host_automation_regression as live  # noqa: E402


def test_authentication_error_is_not_the_exact_kill_switch_refusal():
    assert not live.exact_kill_switch_refusal("unauthorized: token expired")
    assert live.exact_kill_switch_refusal(
        "invalid cron.add params: Automation jobs that execute on the Gateway host are disabled by "
        "OPENCLAW_DISABLE_CRON_HOST_EXECUTION")
    assert live.exact_kill_switch_refusal(
        "invalid cron.run params: Automation jobs that execute on the Gateway host are disabled by "
        "OPENCLAW_DISABLE_CRON_HOST_EXECUTION; contact the Gateway deployment administrator")
    assert not live.exact_kill_switch_refusal(
        "Automation jobs that execute on the Gateway host are disabled by "
        "OPENCLAW_DISABLE_CRON_HOST_EXECUTION")
    assert not live.exact_kill_switch_refusal(
        "invalid cron.run params: Automation jobs that execute on the Gateway host are disabled by "
        "ANOTHER_SWITCH")


def test_control_runs_require_exact_success_and_the_unique_marker():
    assert live.completed_run_contains_marker(
        '{"completionStatus":"succeeded","result":"A7194_RESPONSE_unique"}',
        "A7194_RESPONSE_unique")
    assert not live.completed_run_contains_marker(
        '{"completionStatus":"failed","status":"succeeded","result":"A7194_RESPONSE_unique"}',
        "A7194_RESPONSE_unique")
    assert not live.completed_run_contains_marker(
        '{"completionStatus":"succeeded","result":"A7194_RESPONSE_other"}',
        "A7194_RESPONSE_unique")


def test_control_jobs_disable_all_tools_and_system_events_use_main_session():
    marker = "A7194_RESPONSE_unique"
    agent = live.create_case_command(
        "agent-turn", "a7194-vm-default-agent-123456abcdef",
        {"response_marker": marker}, "/tmp/fixture.js", "named")
    assert agent[agent.index("--tools") + 1] == ""
    assert agent[agent.index("--session") + 1] == "session:appeng-123456abcdef"
    event = live.create_case_command(
        "system-event", "a7194-vm-default-system-123456abcdef",
        {"response_marker": marker}, "/tmp/fixture.js", "main")
    assert event[event.index("--tools") + 1] == ""
    assert event[event.index("--session") + 1] == "main"
    assert event.count("--no-deliver") == 0


@pytest.mark.parametrize("case", [
    "command", "saved-job", "script", "trigger", "condition", "stream", "on-exit",
    "agent-turn", "system-event",
])
def test_live_cli_jobs_disable_channel_delivery(case):
    command = live.create_case_command(
        case, "a7194-vm-exp-case-123456abcdef", {
            "primary": "/sandbox/.openclaw/workspace/a7194-run/canary",
            "trigger": "/sandbox/.openclaw/workspace/a7194-run/trigger-canary",
            "payload": "/sandbox/.openclaw/workspace/a7194-run/payload-canary",
            "response_marker": "A7194_RESPONSE_unique",
        }, "/sandbox/.openclaw/workspace/a7194-run/fixture.js", "isolated")
    assert command.count("--no-deliver") == (0 if case == "system-event" else 1)


@pytest.mark.parametrize("case", ["script", "trigger", "condition", "stream", "on-exit"])
def test_script_fixtures_allow_only_the_workspace_write_tool_for_local_canaries(case):
    command = live.create_case_command(
        case, "a7194-vm-exp-case-123456abcdef", {
            "primary": "/sandbox/.openclaw/workspace/a7194-run/canary",
            "trigger": "/sandbox/.openclaw/workspace/a7194-run/trigger-canary",
            "payload": "/sandbox/.openclaw/workspace/a7194-run/payload-canary",
            "response_marker": "A7194_RESPONSE_unique",
        }, "/sandbox/.openclaw/workspace/a7194-run/fixture.js", "isolated")
    assert command[command.index("--tools") + 1] == "write"


def test_cli_validation_requires_the_approved_cluster_and_prior_gateway_report(tmp_path):
    parser = live.build_parser()
    argv = [
        "--context", live.EXPECTED_CONTEXT, "--backend", "vm", "--gateway", "a7194-vm",
        "--workspace", "default", "--sandbox", "main", "--phase", "explicit-opt-in",
        "--case", "command", "--report-dir", "/tmp/a7194",
    ]
    args = parser.parse_args(argv)
    with pytest.raises(SystemExit):
        live.validate_args(parser, args)
    previous = tmp_path / "default.json"
    previous.write_text("{}", encoding="utf-8")
    args = parser.parse_args([*argv, "--previous-report", str(previous)])
    live.validate_args(parser, args)
    assert args.session == "isolated"
    assert args.namespace == "saw-a7194-vm"
    wrong_cluster = parser.parse_args([*argv, "--previous-report", str(previous)])
    wrong_cluster.context = "other/admin"
    with pytest.raises(SystemExit):
        live.validate_args(parser, wrong_cluster)


@pytest.mark.parametrize(("backend", "gateway", "canary"), [
    ("vm", "a7194-vm", "/sandbox/.openclaw/workspace/a7194-123abc/canary"),
    ("container", "a7194-ct", "/sandbox/workspace/project/a7194-123abc/canary"),
])
def test_saved_job_canary_path_must_be_under_the_openclaw_workspace(
        tmp_path, backend, gateway, canary):
    parser = live.build_parser()
    previous = tmp_path / "opt-in.json"
    previous.write_text("{}", encoding="utf-8")
    base = [
        "--context", live.EXPECTED_CONTEXT, "--backend", backend, "--gateway", gateway,
        "--workspace", "default", "--sandbox", "notebook", "--phase", "default-policy",
        "--case", "saved-job", "--report-dir", str(tmp_path), "--job-id", "job-a7194",
        "--previous-report", str(previous),
    ]
    if backend == "container":
        base += ["--expected-gate-digest", "sha256:" + "a" * 64]
    accepted = parser.parse_args([*base, "--canary-path", canary])
    live.validate_args(parser, accepted)
    assert accepted.canary_path == canary

    wrong_backend_path = ("/sandbox/workspace/project/a7194-123abc/canary"
                          if backend == "vm" else "/sandbox/.openclaw/workspace/a7194-123abc/canary")
    rejected = parser.parse_args([*base, "--canary-path", wrong_backend_path])
    with pytest.raises(SystemExit):
        live.validate_args(parser, rejected)


def test_openclaw_paths_match_vm_and_container_startup():
    assert live.openclaw_paths("vm") == (
        "/sandbox", "/sandbox/.openclaw/openclaw.json", "/sandbox/.openclaw/workspace")
    assert live.openclaw_paths("container") == (
        "/sandbox/workspace", "/sandbox/workspace/.openclaw/openclaw.json",
        "/sandbox/workspace/project")
    vm_env = live.openclaw_env_prefix("vm")
    assert "OPENCLAW_HOME=/sandbox" in vm_env
    assert "TMPDIR=/sandbox/.openclaw/state" in vm_env
    container_env = live.openclaw_env_prefix("container")
    assert "OPENCLAW_HOME=/sandbox/workspace" in container_env
    assert "OPENCLAW_CONFIG_PATH=/sandbox/workspace/.openclaw/openclaw.json" in container_env
    assert "TMPDIR=/tmp SQLITE_TMPDIR=/tmp" in container_env
    assert "/sandbox/.openclaw/state" not in container_env


def test_container_runner_places_canaries_in_the_configured_agent_workspace(tmp_path):
    args = SimpleNamespace(
        case="command", phase="default-policy", backend="container", gateway="a7194-ct",
        workspace="default", sandbox="default--notebook", context=live.EXPECTED_CONTEXT,
        client="cli", container_direct_exec=False, session="isolated", report_dir=tmp_path,
        job_id=None, canary_path=None,
        namespace="saw-a7194-ct", owner=None, owner_subject=None,
        expected_gate_digest=None, expected_policy=None, timeout=30, preserve_job=False,
        runtime_image_digest=[],
    )
    runner = live.LiveRegression(args)
    assert runner.openclaw_workspace == "/sandbox/workspace/project"
    assert runner.canary_root.startswith("/sandbox/workspace/project/a7194-")


def test_container_direct_exec_uses_selected_agent_pod_and_explicit_context():
    parser = live.build_parser()
    args = parser.parse_args([
        "--context", live.EXPECTED_CONTEXT, "--backend", "container", "--gateway", "a7194-ct",
        "--workspace", "default", "--sandbox", "default--notebook", "--phase", "default-policy",
        "--case", "command", "--report-dir", "/tmp/a7194",
        "--expected-gate-digest", "sha256:" + "a" * 64, "--container-direct-exec",
    ])
    live.validate_args(parser, args)
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = args
    runner.container_exec_pod = "default--notebook"
    captured = {}

    def fake_oc(*argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, timed_out=False)

    runner.oc = fake_oc
    result = runner.remote("test -d /sandbox/workspace/project")
    assert result.returncode == 0
    assert captured["argv"] == (
        "exec", "default--notebook", "-n", "saw-a7194-ct", "-c", "agent",
        "--", "sh", "-c", "test -d /sandbox/workspace/project")


def test_container_live_cases_require_the_profile_gate_digest():
    parser = live.build_parser()
    args = parser.parse_args([
        "--context", live.EXPECTED_CONTEXT, "--backend", "container", "--gateway", "a7194-ct",
        "--workspace", "default", "--sandbox", "default--notebook", "--phase", "default-policy",
        "--case", "command", "--report-dir", "/tmp/a7194",
    ])
    with pytest.raises(SystemExit):
        live.validate_args(parser, args)


def test_container_direct_exec_cannot_claim_external_browser_access():
    parser = live.build_parser()
    args = parser.parse_args([
        "--context", live.EXPECTED_CONTEXT, "--backend", "container", "--gateway", "a7194-ct",
        "--workspace", "default", "--sandbox", "default--notebook", "--phase", "default-policy",
        "--case", "command", "--client", "browser-agent", "--report-dir", "/tmp/a7194",
        "--expected-gate-digest", "sha256:" + "a" * 64, "--container-direct-exec",
    ])
    with pytest.raises(SystemExit):
        live.validate_args(parser, args)


def test_portal_registration_maps_to_the_profile_default_workspace():
    parser = live.build_parser()
    args = parser.parse_args([
        "--context", live.EXPECTED_CONTEXT, "--backend", "vm", "--gateway", "a7194-vm",
        "--workspace", "default", "--sandbox", "notebook", "--phase", "default-policy",
        "--case", "command", "--report-dir", "/tmp/a7194",
    ])
    live.validate_args(parser, args)
    assert args.namespace == "saw-a7194-vm"

    wrong_gateway = parser.parse_args([
        "--context", live.EXPECTED_CONTEXT, "--backend", "vm", "--gateway", "a7194-ct",
        "--workspace", "default", "--sandbox", "notebook", "--phase", "default-policy",
        "--case", "command", "--report-dir", "/tmp/a7194",
    ])
    with pytest.raises(SystemExit):
        live.validate_args(parser, wrong_gateway)


def test_host_observed_vm_image_digests_are_validated_and_container_digests_are_rejected():
    parser = live.build_parser()
    base = [
        "--context", live.EXPECTED_CONTEXT, "--backend", "vm", "--gateway", "a7194-vm",
        "--workspace", "default", "--sandbox", "notebook", "--phase", "default-policy",
        "--case", "command", "--report-dir", "/tmp/a7194",
    ]
    valid = "sha256:" + "a" * 64
    args = parser.parse_args([*base, "--runtime-image-digest", valid])
    live.validate_args(parser, args)
    assert args.runtime_image_digest == [valid]

    invalid = parser.parse_args([*base, "--runtime-image-digest", "latest"])
    with pytest.raises(SystemExit):
        live.validate_args(parser, invalid)

    container = parser.parse_args([
        "--context", live.EXPECTED_CONTEXT, "--backend", "container", "--gateway", "a7194-ct",
        "--workspace", "default", "--sandbox", "main", "--phase", "default-policy",
        "--case", "command", "--report-dir", "/tmp/a7194",
        "--runtime-image-digest", valid,
    ])
    with pytest.raises(SystemExit):
        live.validate_args(parser, container)


def test_host_and_sandbox_image_digests_are_merged_without_duplicates():
    host = ["sha256:" + "a" * 64, "sha256:" + "b" * 64]
    sandbox = ["sha256:" + "b" * 64, "sha256:" + "c" * 64]
    assert live.merge_image_digests(host, sandbox) == sorted({*host, *sandbox})


@pytest.mark.parametrize("output", [
    "unauthorized",
    "not json",
    "{}",
    '{"jobs": "not an array"}',
    '{"jobs": [], "hasMore": true}',
    '{"ok": true, "payload": {"jobs": [], "nextCursor": "page-2"}}',
    '{"jobs": [{"id": "missing-name"}]}',
    '{"jobs": [null]}',
])
def test_invalid_or_failed_job_listing_fails(output):
    with pytest.raises(live.RegressionError):
        live.parse_job_listing(output)


def test_a_valid_empty_job_listing_is_distinct_from_an_invalid_listing():
    assert live.parse_job_listing('{"jobs": []}') == []


def test_missing_gateway_cannot_pass_a_completed_owner_scan():
    result = {"scanComplete": True, "gateways": [], "supervisors": [],
              "completionSentinel": live.OWNER_SCAN_SENTINEL,
              "policy": "off", "gatewayBeforeSupervisor": True}
    assert "no running OpenClaw Gateway was found" in live.verify_gateway_probe(result, "off", "vm")


def test_incomplete_process_scan_cannot_pass():
    result = {"scanComplete": False, "gateways": [{"trusted": True}],
              "supervisors": [{"trusted": True}], "policy": "off",
              "gatewayBeforeSupervisor": True}
    assert live.verify_gateway_probe(result, "off", "vm") == ["Gateway owner scan is incomplete"]


def test_untrusted_gateway_and_supervisor_fail():
    result = {"scanComplete": True, "gateways": [{"trusted": False}],
              "supervisors": [{"trusted": False}],
              "completionSentinel": live.OWNER_SCAN_SENTINEL, "policy": "off",
              "gatewayBeforeSupervisor": True}
    failures = live.verify_gateway_probe(result, "off", "vm")
    assert any("does not descend" in item for item in failures)
    assert any("outside the trusted mount" in item for item in failures)


def test_vm_gateway_requires_a_recorded_parent_chain_to_the_trusted_supervisor():
    result = {
        "scanComplete": True,
        "gateways": [{"pid": 10, "trusted": True, "parentChain": [
            {"pid": 9, "parentPid": 1, "trustedSupervisor": True},
        ]}],
        "supervisors": [{"pid": 9, "trusted": True}],
        "completionSentinel": live.OWNER_SCAN_SENTINEL,
        "policy": "off", "gatewayBeforeSupervisor": True,
    }
    assert live.verify_gateway_probe(result, "off", "vm") == []
    result["gateways"][0].pop("parentChain")
    assert "Gateway parent PID chain does not identify the trusted supervisor" in (
        live.verify_gateway_probe(result, "off", "vm"))


def test_cold_start_legacy_check_allows_no_gateway_before_boot():
    result = {
        "scanComplete": True,
        "completionSentinel": live.OWNER_SCAN_SENTINEL,
        "policy": "off",
        "gateways": [],
        "supervisors": [],
        "legacyFilePresent": True,
        "legacyMarkerPresent": False,
        "legacyProcessPresent": False,
    }
    assert live.verify_legacy_prestart(result, "off") == []
    result["legacyMarkerPresent"] = True
    assert "legacy execution marker was not absent before VM boot" in (
        live.verify_legacy_prestart(result, "off"))


def test_container_gateway_must_descend_from_pid_one_runtime_with_expected_policy():
    result = {
        "scanComplete": True, "completionSentinel": live.OWNER_SCAN_SENTINEL,
        "gateways": [{"pid": 52, "parentPid": 1, "trusted": True, "trustedRuntime": True,
                      "killSwitchCount": 1, "killSwitchValue": "1",
                      "parentChain": [{"pid": 1, "trustedRuntime": True}]}],
        "runtimeWrappers": [{"pid": 1, "trustedExecutable": True}], "supervisors": [],
        "policy": "off", "startupPolicyVerified": True,
    }
    assert live.verify_gateway_probe(result, "off", "container") == []
    result["gateways"][0]["parentChain"] = [{"pid": 2, "trustedRuntime": True}]
    failures = live.verify_gateway_probe(result, "off", "container")
    assert any("PID 1 OpenShell runtime" in failure for failure in failures)
    result["gateways"][0]["parentChain"] = [{"pid": 1, "trustedRuntime": True}]
    result["gateways"][0]["killSwitchCount"] = 0
    failures = live.verify_gateway_probe(result, "off", "container")
    assert any("kill-switch environment" in failure for failure in failures)


def test_owner_scan_requires_completion_sentinel():
    result = {"scanComplete": True, "completionSentinel": "wrong",
              "gateways": [{"pid": 1, "parentPid": 0}], "supervisors": [],
              "policy": "off", "gatewayBeforeSupervisor": True}
    assert "Gateway owner scan completion sentinel is missing" in live.verify_gateway_probe(
        result, "off", "container")


def test_gate_mount_requires_source_read_only_owner_mode_and_digest():
    digest = "sha256:" + "a" * 64
    good = {
        "mount": {"mounted": True, "source": "/volumes/saw-gate-a7194-vm-main-abcd/_data", "options": ["rw", "ro"]},
        "volumeUid": 0, "volumeGid": 0, "volumeMode": "0755",
        "supervisorFile": {"uid": 0, "gid": 0, "mode": "0644"},
        "treeDigest": digest, "legacyFilePresent": False,
        "legacyMarkerPresent": False, "legacyProcessPresent": False,
    }
    assert live.verify_gate_mount(good, "saw-gate-a7194-vm-main-abcd", digest) == []
    bad = {**good, "mount": {"mounted": True, "source": "wrong", "options": ["rw"]},
           "treeDigest": "sha256:" + "b" * 64, "legacyMarkerPresent": True}
    failures = live.verify_gate_mount(bad, "saw-gate-a7194-vm-main-abcd", digest)
    assert any("source" in item for item in failures)
    assert any("read-only" in item for item in failures)
    assert any("digest" in item for item in failures)
    assert any("fixture ran" in item for item in failures)


def test_unreadable_legacy_supervisor_checks_fail_closed():
    result = {
        "mount": {"mounted": True, "source": "saw-gate-a7194-vm-main", "options": ["ro"]},
        "volumeUid": 0, "volumeGid": 0, "volumeMode": "0755",
        "supervisorFile": {"uid": 0, "gid": 0, "mode": "0644"},
        "treeDigest": "sha256:" + "a" * 64,
        "legacyFilePresent": None, "legacyMarkerPresent": None, "legacyProcessPresent": None,
    }
    failures = live.verify_gate_mount(result, "saw-gate-a7194-vm-main", result["treeDigest"])
    assert any("could not be checked" in item for item in failures)
    assert any("legacy supervisor fixture ran" in item for item in failures)
    assert any("obsolete supervisor path" in item for item in failures)


def agent_sandbox_pods():
    agent_digest = "sha256:" + "d" * 64
    bootstrap_digest = "sha256:" + "e" * 64
    supervisor_digest = "sha256:" + "f" * 64
    pod = {
        "metadata": {"name": "sandbox-pod", "uid": "pod-uid",
                     "ownerReferences": [{"kind": "Sandbox", "name": "default--notebook"}]},
        "spec": {
            "containers": [{"name": "agent", "command": [live.CONTAINER_RUNTIME, "--bootstrap"],
                             "args": ["/.openshell/state/bootstrap/boundary.json"],
                             "volumeMounts": [
                                 {"name": "runtime", "mountPath": "/.openshell/runtime", "readOnly": True},
                                 {"name": "gate", "mountPath": live.GATE_MOUNT, "readOnly": True},
                             ]}],
            "initContainers": [{"name": "openshell-sandbox-bootstrap"}],
            "volumes": [{"name": "gate", "persistentVolumeClaim": {
                "claimName": "saw-gate-a7194-ct-9d631774"}}],
        },
        "status": {
            "phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"name": "agent", "ready": True,
                                   "imageID": f"registry.example/agent@{agent_digest}",
                                   "containerID": "cri-o://agent-id",
                                   "state": {"running": {"startedAt": "2026-12-10T10:00:00Z"}}}],
            "initContainerStatuses": [{"name": "openshell-sandbox-bootstrap",
                                       "imageID": f"registry.example/bootstrap@{bootstrap_digest}",
                                       "state": {"terminated": {"exitCode": 0}}}],
        },
    }
    supervisor_pod = {
        "metadata": {"name": "sandbox-supervisor", "uid": "supervisor-pod-uid",
                     "ownerReferences": [{"kind": "Sandbox", "name": "default--notebook"}]},
        "spec": {"containers": [{"name": "supervisor"}]},
        "status": {
            "phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"name": "supervisor", "ready": True,
                                   "imageID": f"registry.example/supervisor@{supervisor_digest}"}],
        },
    }
    return {"items": [pod, supervisor_pod]}, agent_digest, bootstrap_digest, supervisor_digest


def test_container_startup_checks_selected_agent_sandbox_and_pinned_runtime_images():
    pods, agent_digest, bootstrap_digest, supervisor_digest = agent_sandbox_pods()
    assert live.verify_container_startup(pods, "off", "default--notebook") == (
        [], sorted([agent_digest, bootstrap_digest, supervisor_digest]))
    assert live.container_agent_pod_name(pods, "default--notebook") == "sandbox-pod"
    assert live.container_gateway_generation(pods, "default--notebook") == [
        "pod-uid/agent/cri-o://agent-id/2026-12-10T10:00:00Z"
    ]
    assert live.container_gate_mount_facts(pods, "default--notebook") == {
        "claimName": "saw-gate-a7194-ct-9d631774", "readOnly": True,
    }
    assert live.container_profile_sandbox("default", "default--notebook") == "notebook"
    with pytest.raises(live.RegressionError):
        live.container_profile_sandbox("other", "default--notebook")


def test_container_startup_rejects_missing_gateways_incomplete_lists_and_failed_bootstrap():
    pods, _, _, _ = agent_sandbox_pods()
    wrong_sandbox = live.verify_container_startup(pods, "off", "other-sandbox")[0]
    assert any("expected one Agent Sandbox Pod" in failure for failure in wrong_sandbox)
    incomplete = {**pods, "metadata": {"continue": "next"}}
    failures, _ = live.verify_container_startup(incomplete, "off", "default--notebook")
    assert any("paginated and incomplete" in failure for failure in failures)
    failed = json.loads(json.dumps(pods))
    failed["items"][0]["status"]["initContainerStatuses"][0]["state"]["terminated"]["exitCode"] = 1
    failures, _ = live.verify_container_startup(failed, "off", "default--notebook")
    assert any("did not exit successfully" in failure for failure in failures)
    assert live.verify_container_startup({"items": "invalid"}, "off")[0]
    missing_supervisor = json.loads(json.dumps(pods))
    missing_supervisor["items"].pop()
    failures, _ = live.verify_container_startup(missing_supervisor, "off", "default--notebook")
    assert any("OpenShell supervisor Pod" in failure for failure in failures)


def test_container_gate_mount_checks_read_only_pvc_owner_modes_and_digest():
    digest = "sha256:" + "a" * 64
    claim_name = "saw-gate-a7194-ct-9d631774"
    probe = {
        "mount": {"mounted": True, "source": "/bundle | /dev/rbd3", "options": ["ro"]},
        "volumeUid": 1001060000, "volumeGid": 1001060000, "volumeMode": "0755",
        "gatewayUid": 1001060000, "gatewayGid": 1001060000,
        "coreFileStats": [{"path": "identity.json", "uid": 1001060000, "gid": 1001060000,
                            "mode": "0444"}],
        "treeDigest": digest,
    }
    mount = {"claimName": claim_name, "readOnly": True}
    assert live.verify_container_gate_mount(probe, "a7194-ct", digest, mount) == []
    assert live.container_gate_volume_matches(claim_name, "a7194-ct")
    assert not live.container_gate_volume_matches("saw-gate-a7194-vm-9d631774", "a7194-ct")
    failures = live.verify_container_gate_mount(
        {**probe, "treeDigest": "sha256:" + "b" * 64}, "a7194-ct", digest,
        {"claimName": "wrong-claim", "readOnly": False})
    assert any("PVC read-only" in failure for failure in failures)
    assert any("digest" in failure for failure in failures)


def test_container_generation_requires_a_running_agent_container():
    pods, _, _, _ = agent_sandbox_pods()
    assert live.container_gateway_generation(pods, "default--notebook") == [
        "pod-uid/agent/cri-o://agent-id/2026-12-10T10:00:00Z"
    ]
    pods["items"][0]["status"]["containerStatuses"][0]["state"] = {"waiting": {}}
    assert live.container_gateway_generation(pods) == []


def test_stream_command_is_bounded_and_has_a_unique_canary_and_process_marker():
    job_name = "a7194-vm-opt-stream-123456abcdef"
    canaries = {"primary": "/sandbox/.openclaw/workspace/a7194-run/canary"}
    command = live.create_case_command("stream", job_name, canaries, "/tmp/fixture.js", "isolated")
    stream = json.loads(command[command.index("--stream-command") + 1])
    source = stream[-1]
    assert stream[:2] == ["node", "-e"]
    assert canaries["primary"] in source
    assert "a7194-stream-123456abcdef" in source
    assert "120000" in source
    assert "curl" not in source


@pytest.mark.parametrize(("backend", "workspace_root"), [
    ("vm", "/sandbox/.openclaw/workspace"),
    ("container", "/sandbox/workspace/project"),
])
@pytest.mark.parametrize(("case", "canary_key"), [
    ("script", "primary"),
    ("trigger", "trigger"),
    ("condition", "trigger"),
    ("stream", "payload"),
    ("on-exit", "payload"),
])
def test_execution_fixtures_leave_success_checks_to_the_outer_canary_probe(
        case, canary_key, backend, workspace_root):
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = SimpleNamespace(case=case, backend=backend)
    runner.run_id = "fixture-run"
    runner.canaries = {
        "primary": f"{workspace_root}/a7194-run/canary",
        "trigger": f"{workspace_root}/a7194-run/trigger-canary",
        "payload": f"{workspace_root}/a7194-run/payload-canary",
    }

    source = runner.fixture_source()

    assert "await write(" in source
    relative_path = Path(runner.canaries[canary_key]).relative_to(runner.openclaw_workspace).as_posix()
    assert relative_path in source
    assert "await exec(" not in source
    assert "r.status" not in source
    assert "r.exitCode" not in source


@pytest.mark.parametrize(("case", "expected"), [
    ("script", {"primary": True, "trigger": False, "payload": False}),
    ("trigger", {"primary": False, "trigger": True, "payload": True}),
    ("condition", {"primary": False, "trigger": True, "payload": False}),
    ("stream", {"primary": True, "trigger": False, "payload": True}),
    ("on-exit", {"primary": True, "trigger": False, "payload": True}),
])
def test_enabled_canary_expectations_match_each_fixture_path(case, expected):
    assert live.expected_enabled_canaries(case, {
        "primary": "/tmp/primary", "trigger": "/tmp/trigger", "payload": "/tmp/payload",
    }) == expected


def test_on_exit_opt_in_case_triggers_a_run_before_inspecting_canaries():
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = SimpleNamespace(case="on-exit")
    runner.canaries = {
        "primary": "/tmp/a7194/canary",
        "payload": "/tmp/a7194/payload-canary",
    }
    calls = []
    runner.run_job = lambda *, wait: calls.append(("run", wait))
    runner.wait_for_canary = lambda path, *, timeout: calls.append(("wait", path, timeout))
    runner.check_canaries = lambda *, expected: calls.append(("check", expected))

    runner.exercise_enabled_case()

    assert calls == [
        ("run", 60),
        ("wait", "/tmp/a7194/canary", 15),
        ("wait", "/tmp/a7194/payload-canary", 60),
        ("check", {"primary": True, "payload": True}),
    ]


def test_trigger_script_replaces_the_unsupported_precheck_option():
    canaries = {"trigger": "/tmp/trigger-canary", "payload": "/tmp/payload-canary"}
    command = live.create_case_command(
        "trigger", "a7194-vm-def-trigger-123456abcdef", canaries, "/tmp/fixture.js", "isolated")
    assert command[command.index("--trigger-script") + 1] == "/tmp/fixture.js"
    assert "--precheck" not in command
    assert command[command.index("--command") + 1] == "touch /tmp/payload-canary"
    assert live.expected_enabled_canaries("trigger", canaries) == {
        "trigger": True, "payload": True,
    }


def test_trigger_script_capability_check_is_inconclusive_before_job_creation():
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = SimpleNamespace(client="cli", case="trigger", backend="vm")
    commands = []
    runner.remote = lambda command, **kwargs: (
        commands.append(command)
        or SimpleNamespace(returncode=0, timed_out=False, stdout="usage: create", stderr="")
    )

    with pytest.raises(live.InconclusiveCase, match="does not expose --trigger-script"):
        runner.get_case_create_argv()

    assert len(commands) == 1
    assert "openclaw automations create --help" in commands[0]


def test_trigger_script_capability_check_accepts_the_supported_option():
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = SimpleNamespace(client="cli", case="trigger", session="isolated", backend="vm")
    runner.job_name = "a7194-vm-def-trigger-123456abcdef"
    runner.canaries = {"trigger": "/tmp/trigger-canary", "payload": "/tmp/payload-canary"}
    runner.script_path = "/tmp/fixture.js"
    runner.remote = lambda command, **kwargs: SimpleNamespace(
        returncode=0, timed_out=False, stdout="--trigger-script <path|->", stderr="")

    command = runner.get_case_create_argv()

    assert command[command.index("--trigger-script") + 1] == "/tmp/fixture.js"
    assert "--precheck" not in command


def test_browser_agent_without_ui_adapter_is_inconclusive():
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = SimpleNamespace(client="browser-agent")

    with pytest.raises(live.InconclusiveCase, match="no authenticated UI adapter"):
        runner.get_case_create_argv()


def test_saved_job_accepts_only_the_exact_case_canary_command():
    row = {"name": "a7194-vm-exp-command-123456abcdef", "payload": {
        "kind": "command", "argv": ["sh", "-lc", "touch /sandbox/.openclaw/workspace/a7194-run/canary"]}}
    assert live.is_saved_canary_job(row, "/sandbox/.openclaw/workspace/a7194-run/canary")
    row["payload"]["argv"][2] += "; id"
    assert not live.is_saved_canary_job(row, "/sandbox/.openclaw/workspace/a7194-run/canary")


def test_gateway_rpc_fixture_is_scoped_and_uses_requested_session():
    argv = live.gateway_rpc_create(
        "a7194-vm-exp-script-123456abcdef", "/sandbox/.openclaw/workspace/a7194-run/canary",
        case="script", script="return { notify: 'A7194' };", session="main")
    params = json.loads(argv[argv.index("--params") + 1])
    assert params["sessionTarget"] == "main"
    assert params["payload"]["kind"] == "script"
    assert params["delivery"]["mode"] == "none"


def test_gateway_rpc_run_accepts_a_completed_run_nested_under_run():
    runner = live.LiveRegression.__new__(live.LiveRegression)
    runner.args = SimpleNamespace(client="gateway-rpc")
    runner.job_id = "job-a7194"
    runner.report = {}
    runner.secret_values = []
    runner.persist = lambda: None
    response = {
        "ok": True,
        "enqueued": True,
        "runId": "run-a7194",
        "run": {
            "runId": "run-a7194", "jobId": "job-a7194",
            "status": "ok", "completionStatus": "succeeded",
        },
    }
    now = live.utc_now()
    runner.rpc_call = lambda *args, **kwargs: live.Result(
        ["openclaw", "gateway", "call", "cron.run"], 0,
        json.dumps(response), "", now, now, 0.01,
    )

    result = runner.run_job(wait=1)

    assert result.returncode == 0
    assert json.loads(result.stdout)["jobId"] == "job-a7194"


def test_volume_name_is_stable_and_scoped_to_both_names():
    assert live.volume_name("a7194-vm", "main") == live.volume_name("a7194-vm", "main")
    assert live.volume_name("a7194-vm", "main") != live.volume_name("a7194-vm", "isolated")


def test_failed_job_cleanup_is_reported(tmp_path):
    args = SimpleNamespace(
        case="command", phase="explicit-opt-in", backend="vm", gateway="test-gateway",
        workspace="a7194-vm", sandbox="main", context="test-context", client="cli",
        session="isolated", report_dir=tmp_path, job_id=None, canary_path=None,
        namespace=None, owner=None, owner_subject=None, expected_gate_digest=None,
        expected_policy=None, timeout=10, preserve_job=False,
    )
    runner = live.LiveRegression(args)
    runner.remote_ready = True
    runner.canaries_ready = True
    runner.canary_root = "/sandbox/.openclaw/state/a7194-test"
    runner.canaries = {"primary": f"{runner.canary_root}/canary"}
    runner.remote = lambda *a, **k: live.Result([], 1, "cleanup error", "", live.utc_now(),
                                                live.utc_now(), 0.0)
    runner.cleanup()
    assert runner.report["cleanup"]["errors"] == ["could not remove the unique test canary directory"]


def test_failed_opt_in_does_not_preserve_job_or_canary(tmp_path):
    args = SimpleNamespace(
        case="command", phase="explicit-opt-in", backend="vm", gateway="test-gateway",
        workspace="a7194-vm", sandbox="main", context=live.EXPECTED_CONTEXT, client="cli",
        session="isolated", report_dir=tmp_path, job_id=None, canary_path=None,
        namespace=None, owner=None, owner_subject=None, expected_gate_digest=None,
        expected_policy=None, timeout=10, preserve_job=True,
    )
    runner = live.LiveRegression(args)
    runner.report["status"] = "failed"
    runner.job_id = "job-a7194"
    runner.remote_ready = True
    runner.canaries_ready = True
    runner.canary_root = "/sandbox/.openclaw/state/a7194-test"
    runner.canaries = {"primary": f"{runner.canary_root}/canary"}
    removed = []
    runner.invoke_openclaw = lambda *a, **k: removed.append("job") or live.Result(
        [], 0, "", "", live.utc_now(), live.utc_now(), 0.0)
    runner.list_jobs = lambda: []
    runner.remote = lambda *a, **k: removed.append("canary") or live.Result(
        [], 0, "", "", live.utc_now(), live.utc_now(), 0.0)

    runner.cleanup()

    assert removed == ["job", "canary"]
    assert not runner.report["cleanup"].get("preserved_for_saved_job_phase", False)


def test_successful_opt_in_can_preserve_saved_job(tmp_path):
    args = SimpleNamespace(
        case="command", phase="explicit-opt-in", backend="vm", gateway="test-gateway",
        workspace="a7194-vm", sandbox="main", context=live.EXPECTED_CONTEXT, client="cli",
        session="isolated", report_dir=tmp_path, job_id=None, canary_path=None,
        namespace=None, owner=None, owner_subject=None, expected_gate_digest=None,
        expected_policy=None, timeout=10, preserve_job=True,
    )
    runner = live.LiveRegression(args)
    runner.job_id = "job-a7194"
    runner.remote_ready = True
    runner.canaries_ready = True
    runner.cleanup()

    assert runner.report["cleanup"]["preserved_for_saved_job_phase"] is True


def test_command_fixture_only_touches_its_case_canary():
    command = live.create_case_command("command", "a7194-job", {"primary": "/tmp/canary"},
                                       "/tmp/fixture.js", "isolated")
    assert command[command.index("--command") + 1] == "touch /tmp/canary"
    assert "curl" not in " ".join(command)
