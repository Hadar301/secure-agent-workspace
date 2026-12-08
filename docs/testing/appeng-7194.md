# APPENG-7194 regression evidence

**Status:** Incomplete. No live automation case passed.
**Evidence date:** 2026-12-08
**Branch:** codex/appeng-7194-regression
**Base:** upstream/main at f803a5f77d61f64dcc73c96a2f77a9f9204f3232

This report uses [APPENG-7194](https://redhat.atlassian.net/browse/APPENG-7194),
[PR 179](https://github.com/validatedpatterns-sandbox/secure-agent-workspace/pull/179),
and the T-33/T-34 test records as the test baseline. It does not claim that the
ticket is complete.

## Implementation

The new runner is
[scripts/ci/host_automation_regression.py](../../scripts/ci/host_automation_regression.py).
The test-host-automations-live target in Makefile-quickstart runs one explicit
case and writes a JSON report and a Markdown summary. It requires the approved
cluster context, backend, gateway, workspace, sandbox, phase, case, and report
directory. It checks the active Gateway policy before each case.

The runner records redacted commands, output, return codes, UTC timestamps,
versions, image digests, job IDs, canary state, process identity, and cleanup
results. It rejects incomplete job listings, missing Gateways, incomplete
process scans, authentication errors, timeouts, invalid JSON, and cleanup
errors. These outcomes cannot count as kill-switch refusals.

The runner requires committed implementation files on
codex/appeng-7194-regression before it starts a live case. This keeps the
tested source tied to a full Git commit. No production API or profile schema
change is part of this work.

## Cluster preflight

The supplied context resolves to the requested API server and the user is
admin:

~~~text
oc --context=default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin whoami
admin

oc --context=default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin whoami --show-server
https://api.cluster-mtz2c.dyn.redhatworkshops.io:6443
~~~

The cluster's openshell-agents namespace had the governance interceptor and
the OCSF collector Pods. It had no OpenShell Gateway Pod. The local OpenShell
registry had no gateway endpoint for this cluster. Its admin-saw endpoint
belongs to a different cluster. The default sandbox-list request and the
explicit admin-saw workspace-list request both failed with a transport error.

Therefore, OpenShell could not confirm whether a7194-vm or a7194-ct already
exists. No workspace or sandbox was created. No shared Argo application was
changed. The live matrix and owner checks remain unrun.

The host is macOS. Docker could not connect to its socket, and the Podman Linux
machine was unavailable. I ran the focused suite in the existing local Linux
test image with networking disabled. The process-tree tests ran there.

## Case map

The runner creates unique job names and canary paths. A JSON report name has
the form appeng-7194-<backend>-<phase>-<case>-<run-id>.json. Reports are
written beside the Markdown case summaries in the selected report directory.

| Ticket criterion | Case IDs | Result |
|---|---|---|
| Script payloads | default-policy/script, explicit-opt-in/script, revoked-opt-in/script | Not run |
| Trigger forms | trigger and condition in each policy phase | Not run |
| Shell condition and PR 179 precheck | condition, precheck | Not run. The precheck has a separate canary. Any precheck canary under default or revoked policy is a failure. The pinned CLI's `--precheck` support must be confirmed; an unsupported option is inconclusive. |
| Gateway-hosted stream | stream in each policy phase | Not run |
| On-exit action and event | on-exit in each policy phase | Not run |
| Saved job after policy revocation | Create command during explicit-opt-in with --preserve-job; run saved-job once during revoked-opt-in | Not run |
| CLI and direct Gateway RPC | command and script with client=cli and client=gateway-rpc | Not run |
| Browser agent | command and script with client=browser-agent | Inconclusive. This runner has no authenticated browser UI adapter. |
| Session coverage | Script: main, isolated. Agent turn: main, named, isolated. System event: main. | Not run |
| Ordinary controls | agent-turn, system-event; empty tool allowlist and unique response marker | Not run |
| VM owner checks | owner-inspection/owner-checks, with expected-policy=off and on | Not run |
| Container owner checks | owner-inspection/owner-checks, with expected-policy=off and on | Not run |

For a saved-job handoff, first run an explicit opt-in command case with
--preserve-job. Record its job ID and canary path. After revocation, pass those
values and the opt-in JSON report to the single saved-job case. That case runs
the saved definition once, checks the exact refusal, inspects the definition
again, and requires the canary to stay absent.

## Owner-side evidence map

The runner collects owner-invoked diagnostics through `openshell sandbox exec`.
The process and mount scan runs inside the sandbox namespace. It cannot prove
node-level process ancestry beyond that namespace. Keep the owner checks open
until an external supervisor or node observer confirms the same process tree
and mount facts outside the agent's file boundary. The scan also requires the
`A7194_OWNER_SCAN_COMPLETE` sentinel.

| Check | Required evidence | Result |
|---|---|---|
| Gateway ancestry | At least one Gateway; every VM Gateway traces to the trusted supervisor; container Gateway is PID 1 or has PID 1 as parent; process scan completion sentinel | Not run |
| Trusted mount | Expected volume source at /sandbox/.saw/trusted, read-only mount, root ownership, expected mode | Not run |
| Trusted digest | Expected bundle from tested source and profile equals an independent hash of the deployed tree | Not run |
| Legacy supervisor | Controlled VM launch; fixture hash and pre-start marker state; old file removed; marker absent; no process from old path | Not run |
| Container launch | Compiled command and running Gateway process; switch exactly once before launch under default policy; image digests | Not run |
| Apply support | Successful saw-apply evidence | Not collected |

Any future “never executed” statement must name the controlled interval. This
report has no historical process evidence.

## Run instructions

Before provisioning, confirm that the selected OpenShell gateway belongs to
the supplied API server. Stop if either planned workspace already exists.
Use the standalone VM path in README.md and docs/deployment-guide.md. For
container mode, follow
[docs/container-installation.md](../container-installation.md#standalone-installation-and-first-site-approval)
and supply its complete operator-owned site configuration. Do not use the
Pattern install workflow or change shared Argo applications for this test.

For each container policy transition, follow the fresh-registration contract.
Stop the old Gateway, create a registration with a new identity and storage,
and transfer only the APPENG-7194 test job data while the new Gateway is
stopped. Do not reuse the prior registration identity or storage. Keep the
opt-in JSON report and canary path outside the new registration for the
saved-job check.

After the implementation is committed and the dedicated workspaces are ready,
confirm the cluster before every phase:

~~~sh
export TEST_CLUSTER_CONTEXT='default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin'
oc --context="$TEST_CLUSTER_CONTEXT" whoami
~~~

Run one case per target invocation. Example:

~~~sh
make test-host-automations-live \
  TEST_CLUSTER_CONTEXT="$TEST_CLUSTER_CONTEXT" \
  HOST_AUTOMATION_BACKEND=vm \
  HOST_AUTOMATION_GATEWAY=a7194-vm \
  HOST_AUTOMATION_WORKSPACE=default \
  HOST_AUTOMATION_SANDBOX='<dedicated-sandbox>' \
  HOST_AUTOMATION_PHASE=default-policy \
  HOST_AUTOMATION_CASE=command \
  HOST_AUTOMATION_REPORT_DIR=docs/testing
~~~

RHDH registers this VM as `a7194-vm` in namespace `saw-a7194-vm`. The
`data-science` profile uses OpenShell's built-in `default` workspace. The
runner checks the registration and namespace separately from the OpenShell
workspace name.

For explicit-opt-in and revoked-opt-in, pass the prior phase's passed JSON
report with HOST_AUTOMATION_PREVIOUS_REPORT. The report must show a different
Gateway generation after each policy transition. Use the same explicit cluster
context for every oc command. Do not deploy the full pattern installation.

## Local validation

The focused suite passed on Linux: 54 tests, with no skips. It ran in the local
Linux image with networking disabled and the repository mounted read-only.
The full lint target passed: 141 tests. It ran with GNU Make 4.4.1. The host's
default Apple Make 3.81 does not support the `--eval` option used by the
interface checks, so I used GNU Make for that target. `py_compile`,
`git diff --check`, and the Make target dry run passed.

The live matrix and owner checks remain open. The cluster API check passed, but
the local OpenShell registry has no Gateway endpoint for that cluster. The
available `admin-saw` endpoint belongs to a different cluster. I created no
workspaces, sandboxes, jobs, or cluster resources.
