# APPENG-7194 regression evidence

**Status:** Incomplete. The VM default-policy and owner checks passed. The
container matrix, opt-in and revocation phases, and saved-job case remain open.
**Evidence date:** 2026-12-08
**Implementation branch:** `codex/appeng-7194-regression`
**Current branch commit:** `87b37a19b49aa20e34925456c17249ff7cdde420`
**Base:** upstream/main at `f803a5f77d61f64dcc73c96a2f77a9f9204f3232`
**Cluster source pin:** `7044e5f77f31ce68f6fad2a9d53c3b249953c68d`

This report uses [APPENG-7194](https://redhat.atlassian.net/browse/APPENG-7194),
[PR 179](https://github.com/validatedpatterns-sandbox/secure-agent-workspace/pull/179),
and the T-33/T-34 records as the baseline. It does not claim that the ticket is
complete. The OpenClaw, RHDH, and installer chart files did not change between
the earlier live case revision and the cluster source pin. The current-pin
owner and default-policy reports use the latest test harness revision.

## Implementation

The regression runner is
[`scripts/ci/host_automation_regression.py`](../../scripts/ci/host_automation_regression.py).
The `test-host-automations-live` Make target runs one explicit case and writes
a JSON report and a Markdown summary. It requires an explicit cluster context,
backend, gateway, workspace, sandbox, phase, case, and report directory. It
checks the active Gateway policy before each case.

The runner records redacted commands, output, exit codes, UTC timestamps,
versions, image digests, job IDs, canary results, process evidence, and
cleanup results. It treats invalid listings, authentication errors, transport
errors, timeouts, invalid JSON, incomplete scans, and cleanup errors as failures.
They cannot count as kill-switch refusals.

The restart helper now accepts a `virtctl`-wrapped SSH exit 255 only as a
possible poweroff disconnect. It still requires a new Running VMI. The
regression test covers the wrapped disconnect. No production API or profile
schema change was made.

## Cluster and workspace

The supplied context resolves to `admin` on the requested API server:

```text
oc --context=default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin whoami
admin
```

RHDH created the dedicated **VM** workspace `a7194-vm`. The TaskRun
`saw-create-l2lb7` succeeded. The VM is Running in namespace `saw-a7194-vm`,
its root DataVolume succeeded, and the OpenShell workspace is `default` with
the `notebook` sandbox. The RHDH parent app is Synced and Healthy at
`1d7412121f42514039c6854a2b67826c906a98dd`. Its four child apps are Synced
and Healthy at the cluster source pin above:

- `portal-ws-a7194-vm`
- `saw-a7194-vm`
- `saw-a7194-vm-bom`
- `saw-a7194-vm-secrets`

The `a7194-ct` container workspace was not created. The container site has no
owner approval. No shared site approval was added. The full Pattern install
workflow was not run. The selected NVIDIA key value was sent through the RHDH
form; this report contains no key or password.

## VM default-policy cases

These reports use source commit `87b37a19` and the VM is pinned to
`7044e5f7`. The reported production chart code is unchanged from the earlier
case runs. Each successful blocked case returned the specific kill-switch
refusal, passed job-state inspection, and left its canary absent.

| Ticket criterion | Result and report IDs |
|---|---|
| CLI command and script payload | Pass: `command-8079807c92d8`, `script-72995c2f9a98` |
| Trigger and shell condition | Pass: `trigger-efd55eb2f2b5`, `condition-3ea05f62cedb` |
| Gateway-hosted stream | Pass: `stream-5b412bf6b18f` |
| On-exit action | Default-policy refusal passed: `on-exit-aa22d8c76a1c`. Opt-in fixture execution remains untested. |
| Ordinary agent-turn control | Pass for main, named, and isolated sessions: `agent-turn-4c74c98ee0c2`, `agent-turn-479eb6405ffc`, `agent-turn-dc5af32d496e` |
| Direct Gateway RPC command and script | Pass in the supported default command session and main script session: `command-443b3489c54e`, `script-827c50034c0f` |
| System-event control | Open. Two current-pin attempts failed with Gateway HTTP/2 transport resets: `system-event-d3fe61436f3b`, `system-event-a867ded70818`. Earlier report `system-event-673bf0f7a703` passed, but the current repeat is not stable. |
| Gateway RPC command with `main` session | Invalid request, not a refusal: `command-2baf391f3a25`. The supported default-session retry passed. |
| PR 179 shell `precheck` | Inconclusive. OpenClaw 2026.11.8 does not expose `--precheck`: `precheck-af6786bbbb1b`. The precheck did not execute. |
| Browser agent | Inconclusive. The runner has no authenticated browser UI adapter. |
| Explicit opt-in and revocation | Not run. |
| Saved host-command job after revocation | Not run. |

The current reports and preserved earlier reports are in this directory. The
failed system-event and invalid RPC reports remain in place. A tool or transport
error is not evidence of a successful refusal.

## VM owner-side checks

The controlled owner run passed at
[`appeng-7194-vm-owner-inspection-owner-checks-9b381689ff03.json`](appeng-7194-vm-owner-inspection-owner-checks-9b381689ff03.json).
Its controlled interval was `2026-12-08T18:03:26Z` to
`2026-12-08T18:10:54Z`.

- Before restart, the legacy fixture existed. Its marker and a process from
  that path were absent. The scan was complete and the Gateway policy was off.
- The VM UID and root PVC UID stayed the same. A new VMI reached Running.
- `saw-apply.service` exited with `Result=success` and exit status `0`.
- The post-start scan found one Gateway. Its parent PID chain identified the
  trusted supervisor. The completion sentinel was present and the scan had no
  unreadable `/proc` entries.
- The trusted volume was mounted read-only at `/sandbox/.saw/trusted`. Inside
  the sandbox, the volume and supervisor file were root-owned with modes
  `0755` and `0644`.
- The expected source/profile digest and the independently computed deployed
  tree digest both equal
  `sha256:e777a0d8aa4280344357d0976d90386304375c779c2bf2a8cffeba6a36ebf18b`.
- The host reported immutable image digests for OpenClaw
  (`sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686`),
  the supervisor
  (`sha256:c2c8e9d3d19a1612074df0f637078064cff45b92d35c74b116a72fb503b3c1bc`),
  and Nemoclaw
  (`sha256:28457eec59e71eca310cd72fc4b57c71506c3fce4c30f2636a237dca85725dbd`).
- After restart, the legacy file, execution marker, and process from the old
  path were absent.

The raw structured process scan is in
[`appeng-7194-vm-owner-post-restart.json`](appeng-7194-vm-owner-post-restart.json).
The host-side Podman mount, image, process, ownership, and digest evidence is in
[`appeng-7194-vm-owner-podman-after-restart.txt`](appeng-7194-vm-owner-podman-after-restart.txt).
The host view reports UID/GID `1000` for the rootless Podman volume source; the
container view reports the mapped files as root-owned. Both views show the same
tree digest and a read-only trusted mount.

One earlier owner run (`owner-checks-d11f4b37f373`) failed while the VM was
restarting and left a cleanup error in its report. The next SSH check confirmed
that its fixture, marker, and unique run directory were absent. The later
controlled owner run passed. The
“never executed” result applies only to the controlled interval above. No
historical process evidence is available.

## Open gaps

- Run explicit opt-in and revocation on the VM. Prove each fixture works while
  opted in, then prove the revoked Gateway refuses it.
- Create and validate `a7194-ct` after an approved container site is available.
  Use a fresh registration for each container policy transition.
- Create the host-command saved job during opt-in, then attempt one manual run
  under default policy.
- Repeat the system-event control until it completes with its unique response
  marker and no transport error.
- Add an authenticated browser-agent adapter or record that client path as an
  open gap.
- Keep the precheck case open until the pinned OpenClaw version supports it.

## Local validation

The latest affected Python suites passed on the host: 65 passed and 2 skipped.
The two skips need `/proc` and occurred in the macOS host run. The Linux
process-tree suite passed earlier with no skips. The restart-helper suite
passed: 8 tests. `bash -n` and `git diff --check` passed after the helper fix.

The `uv` command for the affected suites is:

```sh
uv run --locked --group dev pytest -q \
  tests/scripts/test_host_automation_regression.py \
  tests/scripts/test_vm_restart.py \
  tests/installer/test_gateway_host_automations.py \
  tests/kubernetes_runtime/test_host_automations.py
```

The cluster and VM remain available for the open test phases. This evidence
does not mark APPENG-7194 complete.
