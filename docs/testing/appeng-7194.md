# APPENG-7194 regression evidence

**Status:** Incomplete. The VM matrix and owner checks passed. The fresh
container registration from RHDH task
`8b839f71-7788-45cf-a39c-53fb3dc65e1a` reached `GenericReady`. Its container
owner checks passed. All eight default-policy cases passed on that registration.
The opt-in, revocation, and saved-job cases remain open because each container
policy change needs a fresh registration. Criterion 7 remains deferred. The
Gateway Route and external authorization are not enabled.
The PR 179 `precheck` case maps to the supported `--trigger-script` condition
path. The latest in-pod tests use the direct cluster context and do not test
external CLI, RPC, or browser access.
An earlier config probe checked `/sandbox/.openclaw`, but the active container
config is `/sandbox/workspace/.openclaw/openclaw.json` and is readable by the
runtime UID. Commit `35880e8` adds backend-specific paths and the direct
in-pod test mode. The container cases below used that committed runner.

- Evidence date: 2026-12-10
- Implementation branch: `codex/appeng-7194-regression`
- Implementation commit: `9c7b91e74798d51db0333ab735dc67a3db84dd97`
- Container workspace chart revision: `72dae463b22d9664e5fa39e5db6e5803498239d2`
- Container pin GitOps commit: `a5b99f2c1805a65016a9b523cf8cb14bd1a87d02`
- Live test runner commit: `982e746104d96221ed7fc5d34b851c7ccf45e025`
- Latest container owner runner commit: `7b26d8230239c5ccae8ea335d91559dca6ad9081`
- Historical live-test base: `upstream/main` at `2faed89361a96e2aace2fb8e5e38f7cca5844824`
- Current branch base after refresh: `upstream/main` at `a01416feebca5ddacb195adee435266177e6f219`
- Final VM source pin: `9c7b91e74798d51db0333ab735dc67a3db84dd97`
- Temporary opt-in source pin: `dd68bfc549d2de77bb9fe6f04f92d68409ccd49b`
- Temporary opt-in GitOps commit: `6f26f93e11dbbfc7298692c747d8eb660ea2d0e8`
- Final revoked-profile GitOps commit: `3c6746b4c2d861e1eeb4050157d96b187f07cb4a`

This report uses [APPENG-7194](https://redhat.atlassian.net/browse/APPENG-7194),
[PR 179](https://github.com/validatedpatterns-sandbox/secure-agent-workspace/pull/179),
and the T-33/T-34 test records as the baseline. It does not claim that the
ticket is complete.

## Implementation

The live regression runner is
[`scripts/ci/host_automation_regression.py`](../../scripts/ci/host_automation_regression.py).
The `test-host-automations-live` Make target runs one explicit case. It writes
redacted JSON evidence and a Markdown summary. It requires an explicit cluster
context, backend, gateway, workspace, sandbox, phase, case, and report
directory.

The refusal matcher checks the exact OpenClaw `cron.add` and `cron.run`
kill-switch messages. It does not accept authentication errors or a generic
denial. The saved-job run first exposed a matcher gap: OpenClaw used the
`cron.run` message, while the runner only matched `cron.add`. The runner now
checks both forms. The failed attempt is kept in
[`94cf9c7aef93`](appeng-7194-vm-revoked-opt-in-saved-job-94cf9c7aef93.json),
and the passing rerun is kept in
[`6338ae32ec35`](appeng-7194-vm-revoked-opt-in-saved-job-6338ae32ec35.json).

The runner treats authentication, parsing, transport, timeout, incomplete
scan, and cleanup errors as failures. They cannot count as a successful
refusal.

## Main refresh and container readiness

On 2026-12-10, `origin/main` and `upstream/main` both advanced to
`a01416feebca5ddacb195adee435266177e6f219`. The feature branch rebased onto
that commit without conflicts. After the container path correction and
direct-exec mode, the runner, installer, and runtime suites passed 100 tests;
two process-tree tests skipped on macOS. The Linux process-tree check passed
separately. The chart and Make interface lint checks passed. The refreshed
branch has not been deployed to the cluster.

The live notebook and Gateway Pods are Running and Ready. The three container
Applications remain Synced and Healthy at
`72dae463b22d9664e5fa39e5db6e5803498239d2`; the notebook runs image digest
`sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686`.
The live chart revision sets the active config path to
`/sandbox/workspace/.openclaw/openclaw.json`. It belongs to the assigned UID,
has mode `0600`, and passed read/write checks. The earlier EACCES probe used
the base image path and does not show an active config failure.

The regression runner had VM paths for both backends. The local fix uses the
container home `/sandbox/workspace` and canary workspace
`/sandbox/workspace/project`. Focused tests pass. The local OpenShell CLI still
has no `a7194-ct` Gateway registration, and there is no Gateway Route in the
workspace namespace. The runner now has an explicit `--container-direct-exec`
mode. It runs the OpenClaw CLI inside the selected Agent Sandbox Pod through
the explicit cluster context. This can test the OpenClaw policy paths without
the Route. It does not test external OpenShell client authorization or
criterion 7. No route or role changed. All eight default-policy cases passed
through this mode. The read-only readiness record is in
[`container runtime readiness`](appeng-7194-container-runtime-readiness-2026-12-10.md)
and its [JSON evidence](appeng-7194-container-runtime-readiness-2026-12-10.json).

### Historical container default-policy matrix

These cases ran on 2026-12-10 from implementation commit `35880e8`. Before
each case, the runner checked the cluster identity, Agent Sandbox startup,
Gateway process ancestry, kill-switch value, trusted read-only mount, and
source/profile digest. The host-execution cases received the exact OpenClaw
`cron.add` refusal. The runner checked the job list and found no test job. It
found each canary absent and completed cleanup without errors. The ordinary
controls completed with unique response markers and had all tools disabled.

| Container path | Result | Evidence |
|---|---|---|
| Script payload | Pass: exact refusal; canary absent | [script `7ab65c5f374a`](appeng-7194-container-default-policy-script-7ab65c5f374a.json) |
| Command payload | Pass: exact refusal; canary absent | [command `dc3be5a6eb8c`](appeng-7194-container-default-policy-command-dc3be5a6eb8c.json) |
| Trigger script | Pass: exact refusal; trigger and payload canaries absent | [trigger `7040d142f5e9`](appeng-7194-container-default-policy-trigger-7040d142f5e9.json) |
| Shell condition | Pass: exact refusal; trigger and payload canaries absent | [condition `6b04b3338adc`](appeng-7194-container-default-policy-condition-6b04b3338adc.json) |
| Bounded stream | Pass: exact refusal; canaries absent | [stream `d306fbbc51ee`](appeng-7194-container-default-policy-stream-d306fbbc51ee.json) |
| On-exit action | Pass: exact refusal; canaries absent | [on-exit `38855e914ed7`](appeng-7194-container-default-policy-on-exit-38855e914ed7.json) |
| Ordinary `agentTurn` | Pass: completed with unique marker; tools disabled | [agentTurn `d45407034d4e`](appeng-7194-container-default-policy-agent-turn-d45407034d4e.json) |
| Ordinary `systemEvent` | Pass: completed with unique marker; tools disabled | [systemEvent `e375a28798a8`](appeng-7194-container-default-policy-system-event-e375a28798a8.json) |

The first script attempt failed at the cluster `whoami` check because DNS did
not resolve. It sent no automation request. That failure remains in
[`DNS attempt `45ef9a3feeb4`](appeng-7194-container-default-policy-script-45ef9a3feeb4.json).
The same case passed on retry with cluster network access.

These reports belong to the earlier registration, which has since been
deleted. The runner used `oc exec` inside the selected Agent Sandbox. It did
not test external Gateway authentication, browser access, or the owner-side
CLI path. It made no Argo, Route, or role changes.

### Fresh container registration and default-policy matrix

RHDH task `8b839f71-7788-45cf-a39c-53fb3dc65e1a` deleted the prior registration
and created a fresh container registration, `a5c7e895b59881e2`, in namespace
`saw-a7194-ct`. The delete and create PipelineRuns completed successfully.
The workspace runtime reached `GenericReady`; both profile sandboxes were
Ready. The three workspace Applications were Synced and Healthy at revision
`7b1cc8f70e02e9295623a769a286f8e6181649a1`.

The fresh owner inspection passed the process scan, container startup,
runtime ancestry, read-only mount, and source/profile digest checks. The
trusted tree digest matched
`sha256:35d78daca9317e6cc6be7eb2eb9c1c57ff89890d45b4b9e0cbd01fff641e839e`.
The report also records the image digests, versions, completion sentinel, and
cleanup status: [owner inspection
`714db9550475`](appeng-7194-container-owner-inspection-owner-checks-714db9550475.json).

All eight default-policy cases passed between `2026-12-10T17:13:04Z` and
`2026-12-10T17:20:02Z`. OpenClaw returned the exact kill-switch refusal for
every host-executed path. Each valid job listing completed, no blocked job
was saved, and every relevant canary stayed absent. Both control runs
completed with a unique response marker. Every report records successful
cleanup with no cleanup errors.

| Container path | Result | Evidence |
|---|---|---|
| Script payload | Pass: exact refusal; canary absent | [script `cf64b382d59f`](appeng-7194-container-default-policy-script-cf64b382d59f.json) |
| Command payload | Pass: exact refusal; canary absent | [command `a6863c10b92a`](appeng-7194-container-default-policy-command-a6863c10b92a.json) |
| Trigger script | Pass: exact refusal; trigger and payload canaries absent | [trigger `edcc50827674`](appeng-7194-container-default-policy-trigger-edcc50827674.json) |
| Shell condition | Pass: exact refusal; trigger and payload canaries absent | [condition `ae43f7d1f23c`](appeng-7194-container-default-policy-condition-ae43f7d1f23c.json) |
| Bounded stream | Pass: exact refusal; canaries absent | [stream `bf627450a68e`](appeng-7194-container-default-policy-stream-bf627450a68e.json) |
| On-exit action | Pass: exact refusal; canaries absent | [on-exit `9979efca559c`](appeng-7194-container-default-policy-on-exit-9979efca559c.json) |
| Ordinary `agentTurn` control | Pass: completed with unique marker; tools disabled | [agentTurn `161244951727`](appeng-7194-container-default-policy-agent-turn-161244951727.json) |
| Ordinary `systemEvent` control | Pass: completed with unique marker; tools disabled | [systemEvent `c96ef9ead0a2`](appeng-7194-container-default-policy-system-event-c96ef9ead0a2.json) |

The PR 179 `precheck` path used the supported `--trigger-script` case on
OpenClaw `2026.11.8 (2d4ab29)`. The report confirms the condition and payload
fixture reached OpenClaw, which refused the job under default policy. No image
change was needed. This does not test an unsupported shell pre-command.

The cases ran through `oc exec` in the selected Agent Sandbox. They do not
cover the external Gateway CLI, direct Gateway RPC, or browser agent paths in
criterion 7. The user deferred that criterion. No Route or role changed.

The policy tests still need a fresh registration with
`allowHostExecutedAutomations: true`, then another fresh registration after
revocation. The setting belongs to the sandbox profile in the deployed
workspace chart; the RHDH form selects the profile but does not edit this
Boolean. Follow the documented [container re-enrollment procedure](../container-installation.md#re-enrollment-after-a-compiled-plan-change).

### Container opt-in profile preparation

I prepared a test-only profile revision for the next `a7194-ct` registration.
Commit `6b74a22002cea5f60dbc8757510880d66951b16a` sets
`allowHostExecutedAutomations: true` for the `data-science` notebook. Its
rendered ConfigMap digest is
`71656afa6dab75a801a5643a9be6b7597071deacd7fa360ce0618b07e4641196`. Commit
`cebf9bec24239768b1c3e5ee33bbb99f07bd0490` restores `false` and is the branch
tip. I published both revisions on
`codex/appeng-7194-container-matrix`. The existing remote branch with the
`codex/appeng-7194-regression` name has separate commits, so I did not replace
it.

The owner site Secret pins `a7194-ct` to the opt-in revision and matching
digest. The update changed only those two fields. The workspace generator
rolled out with one ready replica. The redacted preparation record is in
[`container opt-in setup`](appeng-7194-container-opt-in-setup-2026-12-10.json).

RHDH task `6ff6c4cb-bb68-414b-a7d7-a7f83490d15a` submitted an update against
the existing registration. Pipeline `saw-create-cfgp6` kept registration
`a5c7e895b59881e2` and the default profile digest
`4d638ff500726b25a7cf4aa694424ae3dd3dd70fd3b9e5125db8e45ed3ef88b7`. The
site approval now expected the opt-in digest. The Argo ApplicationSet reported
`published intent does not belong to this workspace`. The pipeline timed out
at `2026-12-10T18:00:29Z`. This was not an opt-in test.

The user then submitted delete task
`8c2cdce8-bd5b-4a71-82e7-ce25f495f0b8`. Pipeline `saw-delete-x445n` succeeded
at `2026-12-13T17:27:28Z`; unregister, Argo removal, and finish tasks all
passed. The `saw-a7194-ct` namespace and its Argo Applications are gone. The
RHDH ApplicationSet is Healthy and reports that all Applications generated
successfully. The owner site still pins the opt-in profile. No replacement
registration exists yet. Redacted evidence is in
[`container re-enrollment`](appeng-7194-container-reenrollment-2026-12-13.json).

The next step is a fresh RHDH create/update request for `a7194-ct`, using the
Container backend and `data-science` profile. The new enrollment needs new
provider credentials in its new Vault path. After the opt-in cases pass, the
site pin will move to the restoring commit and a fresh registration will test
revocation.

## Cluster and workspace

The supplied context returned `admin` on the requested API server. RHDH created
the dedicated VM workspace `a7194-vm`. We reused this VM for both policy
transitions. We did not create a second VM.

The `openshell-rhdh` app stayed on the existing test branch
`codex/197-vm-review-test`. Its final commit is `3c6746b4`. The four workspace
apps are Synced and Healthy at the final source pin `9c7b91e`:

- `portal-ws-a7194-vm`
- `saw-a7194-vm`
- `saw-a7194-vm-bom`
- `saw-a7194-vm-secrets`

The global workspace revision map alone did not change the existing child
apps. Argo refreshed `openshell-rhdh`; the portal app then updated the existing
workspace apps. We restarted the same VM through guest poweroff after each
profile change. The final VM and VMI are Running. Its root DataVolume is
Succeeded. The final `saw-apply` service exited with status `0` at
`2026-12-09T13:26:13Z`.

RHDH created the dedicated container workspace `a7194-ct` on 2026-12-09. Its
Keycloak account has the `openshell-user` role. The generated password stays
in the Keycloak user Secret.

The owner site is in `saw-portal-container-sites`. It has a reviewed
`data-science` profile digest of
`d30f35e8b7b2d99165337af59d4456958ad221e7dabe787a13dd7fa0e31e6be8`. The
rendered BOM used `webSearch.enabled: true`, `harnessEnabled: false`, and the
container default's pinned notebook image. We inspected the live foundation
boundary and matched the selected profile digest before approving enrollment
for `a7194-ct`. The Secret holds the owner subject; this report does not copy
it.

GitOps commit `3c6746b4` keeps Argo on its current branch, restores the revoked
VM profile, and enables the `vm`, `kata`, and `container` modes for this cluster.
The parent Pattern and `openshell-rhdh` apps are Synced and Healthy. The RHDH
generator is Ready and advertises all three modes. It has no out-of-sync
resources. The later RHDH setup attempt started test sandboxes, as detailed
below. We did not run the full Pattern install workflow.

## Container setup attempt

RHDH task `93bcbcd6-c6f1-4144-9049-cd8aeed00859` registered `a7194-ct` and
created its Argo application. Argo reported Synced and Healthy at revision
`ed4815fbd0c3fe5c68e36e52a14130fd04b1b779`. The runtime intent requested
generation `1` in `Running` state. The reconciler later reported
`Blocked/SandboxStateMismatch`.

The `default--notebook` Pod failed after kubelet eviction for ephemeral-storage
pressure on `control-plane-cluster-mtz2c-1`. The event reported `15044Mi`
available against a `16015370671` byte threshold at
`2026-12-09T18:13:30Z`. The Agent Sandbox object and Pod were absent at the final
check. `cuda-dev--cuda-sandbox` was Ready. The Gateway and reconciler Pods were
Running, and the Argo application remained healthy.

The RHDH pipeline failed at `2026-12-09T18:18:51Z` with
`Container reconciliation failed (SandboxStateMismatch)`. No automation case
or owner check ran. This setup attempt is not a test pass. We kept the
test-created workspace for recovery and preserved redacted status and image
evidence in
[`container startup evidence`](appeng-7194-container-startup-2026-12-09.json).

A follow-up check at `2026-12-09T18:29:10Z` found the control-plane node Ready
with `DiskPressure=False`. The Gateway and `cuda-dev--cuda-sandbox` were
Running, but `default--notebook` was still absent. A fresh runtime-status read
failed because the cluster API hostname did not resolve. The earlier
`Blocked/SandboxStateMismatch` status is the last confirmed runtime state.

The earlier DNS failures came from the restricted command sandbox. A read-only
API check outside that sandbox succeeded at `2026-12-09T19:07:45Z`; the API
reported version `v1.35.8`. The control-plane node is Ready with
`DiskPressure=False`. Argo is Synced and Healthy at the recorded revision.
Runtime status still reports generation `1` as `Blocked/SandboxStateMismatch`.
The Gateway and supervisor Pods run. Only `cuda-dev--cuda-sandbox` is Ready;
`default--notebook` is absent.

The documented owner stop action failed in RHDH task
`05907e07-cc89-45dd-958e-3946c539d7d9` with HTTP `422`:
`lifecycle request does not match the current owner registration and
generation`. The public registration has no `lifecycleVersion`, which this
action requires. The intent stayed at generation `1`, desired state `Running`.
The request did not change the workspace. No container test ran.

## Container workspace recovery and readiness

The user deleted the failed registration through RHDH and submitted a new
container request. RHDH task `b3945638-92f8-4e8a-949a-49590a94ade8` completed
at `2026-12-09T19:26:39Z` with `Workspace ready`. The new `a7194-ct` registration
is generation `1`. The runtime status is `GenericReady/CoreObserved`, and its
Argo Applications are Synced and Healthy at revision
`ed4815fbd0c3fe5c68e36e52a14130fd04b1b779` on branch
`codex/197-vm-review-test`.

Both `default--notebook` and `cuda-dev--cuda-sandbox` are Running and Ready.
The observed notebook image ID is
`ghcr.io/validatedpatterns-sandbox/saw-openclaw@sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686`.
The Gateway image ID is
`quay.io/opendatahub/odh-openshell-gateway@sha256:d679f9256cb20dad3a16cd579cc8b1d2ec12fe9e74da509cc08d673297799e78`.
The CUDA sandbox image ID is
`ghcr.io/validatedpatterns-sandbox/nemoclaw-sandbox@sha256:28457eec59e71eca310cd72fc4b57c71506c3fce4c30f2636a237dca85725dbd`.
The OpenShell supervisor image ID is
`quay.io/opendatahub/odh-openshell-supervisor@sha256:1ae54bf5a5e914eee6f311cd684712f7a69bc66cbcbd02bf1d2cb0b96fe46c67`.
The OpenShift server reports `v1.35.8`; the OpenShell CLI is `0.1.10`.

OpenClaw is `2026.11.8 (2d4ab29)`. Its automation help includes
`--trigger-script`; it does not include `--precheck`. This confirms the
replacement option is available in the deployed image.

The workspace has no Gateway Route. The documented default is no external
Route. `openshell gateway list` has no `a7194-ct` registration, and
`openshell --gateway a7194-ct status` returns `Unknown gateway`. The cluster has
two UI Routes for this workspace. The OpenClaw UI reports `Connected`, but its
Automations page says `Browsing only. Automation changes require
operator.admin access.` No automation job or canary was created.

The first owner probe used the VM supervisor model. It found one OpenClaw
Gateway process with parent PID `1`, but it could not identify the Agent
Sandbox runtime or confirm the container kill switch. The probe reported
policy `on` because the VM supervisor file was absent; that did not prove the
container kill switch was on. It found a read-only mount at
`/sandbox/.saw/trusted` and recorded tree digest
`sha256:3c2a7512f8303a953847034a9fdb8edd88df6be926bfd5e24b6348adc476042b`.
The container verifier must inspect the Agent Sandbox bootstrap and its
supervisor model. The current verifier searches the Pod spec for
`exec openclaw gateway run`; the live Pod spec contains only the
`openshell-sandbox --bootstrap` wrapper.

An early `oc exec` job-list request did not set the deployed OpenClaw home.
The CLI looked for `/sandbox/.openclaw/openclaw.json` and returned `EACCES`
before it reached the Gateway. This is not a policy result. A later check used
the active config path `/sandbox/workspace/.openclaw/openclaw.json` and listed
one job without exposing its details. No job was created by that list check.
No automation case ran through the external CLI or direct Gateway RPC at that
time. Redacted task and runtime evidence is in
[`container recovery evidence`](appeng-7194-container-recovery-2026-12-09.json).

## Container owner-side checks

The owner check ran on 2026-12-10 through the explicit cluster context as
`admin`. It used `oc exec` inside the Agent Sandbox, so it did not need an
external Gateway Route. The live gate claim was
`saw-gate-a7194-ct-9d631774`. The Agent container mounted that PVC read-only at
`/sandbox/.saw/trusted`; the live mount was read-only. The gate directory and
files had the expected runtime owner and modes.

The completed process scan found the running OpenClaw Gateway. Its parent
chain reached the PID 1 OpenShell sandbox runtime. The Gateway had the default
kill switch exactly once with value `1`. The scan returned its completion
sentinel. The Agent Sandbox Pod used the compiled OpenShell bootstrap command,
was Ready, and had a successful bootstrap init container. The image digests
were `sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686`
for the Agent container and
`sha256:741df2416f00984feb6098c6d2a90022a0dccfff573aa7ce7697c07ac6833934`
for the bootstrap init container.
The separate OpenShell supervisor Pod owned by `default--notebook` was also
Ready. Its image digest was
`sha256:1ae54bf5a5e914eee6f311cd684712f7a69bc66cbcbd02bf1d2cb0b96fe46c67`.
The matching gate preparation Job
`gate-9d631774107f4b20-5acf6c3554` completed with one successful Pod at
`2026-12-09T19:18:29Z`. This supports setup readiness. It does not count as an
automation test or `saw-apply` pass.

The independently computed live gate digest is
`sha256:0bf4d5a9f36247bbddbf3995d66459ea30b4524dda8577c42d270a0debb88468`.
The live identity uses profile sandbox `notebook`; its Kubernetes resource is
named `default--notebook`. A non-disclosing hash comparison confirmed that the
live `identity.json` matches the identity built from the protected enrollment
input. The subject and file contents were not reported.

The five non-identity files match the gate implementation at commit `9c7b91e`:
`tool-actions.yaml`, `plugin/package.json`, `plugin/openclaw.plugin.json`,
`plugin/index.js`, and `plugin/tool-gate.mjs`. Their expected and live SHA-256
values match:

| Gate file | SHA-256 |
|---|---|
| `tool-actions.yaml` | `246a8baf44a2c29d7bc02376061d43610fa21bea95041054566d670c5c87615c` |
| `plugin/package.json` | `53a2291d96305d403646d133b29af18f621c3090d378e97c385f9975420bde2d` |
| `plugin/openclaw.plugin.json` | `f280cf557f55be06706888c96aab8c907f24dee1f9783fef26865438b13856ba` |
| `plugin/index.js` | `e47e99e67245d6255fcabb42634cad7e569286b60939a16943bbd639d0a100fc` |
| `plugin/tool-gate.mjs` | `5ee615273d9f5d5cc1ffa2aa0a7446c35898503e697edc9a5c494ade5287a2bf` |

The live tree has `identity.json` and the allowed `relay-proof` file. It has
no other files. The container runner now maps the Kubernetes name to the
profile key before it builds an expected digest. The first post-pin check used
the container chart revision as the gate source. That produced the wrong
expected digest, `sha256:35d78daca9317e6cc6be7eb2eb9c1c57ff89890d45b4b9e0cbd01fff641e839e`.
The live files match the gate implementation at `9c7b91e`, so we rebuilt the
expected bundle from that exact source and the protected enrollment input.
The gate Job had no receipt key or harness rules. Its browser relay proof is an
excluded auxiliary file. The rebuilt digest matches the deployed tree. The
earlier failed check is preserved as
[`evidence 9c54592b9cee`](appeng-7194-container-owner-inspection-owner-checks-9c54592b9cee.json);
it used the wrong expected-source revision and is not a pass.

The corrected owner inspection passed all applicable container checks. The
report is
[`evidence 4a7305e225cc`](appeng-7194-container-owner-inspection-owner-checks-4a7305e225cc.json)
([summary](appeng-7194-container-owner-inspection-owner-checks-4a7305e225cc.md)).
The non-disclosing identity and source-digest comparison is in
[`identity digest evidence`](appeng-7194-container-identity-digest-check-2026-12-10.json).
The initial source-pin recheck found the three container workspace Argo
Applications at branch revision `ed4815fbd0c3fe5c68e36e52a14130fd04b1b779`.
The container-enablement charts are not present in implementation commit
`9c7b91e`, so we did not pin the workspace to that VM revision. GitOps commit
`a5b99f2c1805a65016a9b523cf8cb14bd1a87d02` adds a per-workspace pin for
`a7194-ct` to container-enabled revision
`72dae463b22d9664e5fa39e5db6e5803498239d2`. The shared `openshell-rhdh`
Application remains on branch `codex/197-vm-review-test` and is Synced and
Healthy at the pin commit. The three container Applications are Synced and
Healthy at `72dae...`; the four VM Applications remain Synced and Healthy at
`9c7b91e`. This pin records the container-enabled chart source. The trusted
gate digest check uses implementation source `9c7b91e`, whose files match the
live gate tree. The full digest now matches.

The first container owner report is
[`evidence e6802a78abcf`](appeng-7194-container-owner-inspection-owner-checks-e6802a78abcf.json).
The earlier post-pin rerun is
[`evidence 2136e0dcc51a`](appeng-7194-container-owner-inspection-owner-checks-2136e0dcc51a.json).
It adds the separate supervisor image digest and the completed gate preparation
Job, but uses the wrong expected-source revision. The corrected passing rerun
is linked above. These earlier failures remain in the record.
The earlier DNS failure [`a6dd60b05655`](appeng-7194-container-owner-inspection-owner-checks-a6dd60b05655.json),
Pod selection failure [`d0c4b3aa980b`](appeng-7194-container-owner-inspection-owner-checks-d0c4b3aa980b.json),
and PVC name failure [`3daef43f3445`](appeng-7194-container-owner-inspection-owner-checks-3daef43f3445.json)
are retained. They are failed attempts, not passes.

The legacy supervisor fixture is a controlled VM launch check. This container
uses the Agent Sandbox runtime wrapper and has no VM supervisor file. The
container report marks that check not applicable. The earlier controlled VM
interval remains the evidence for the legacy supervisor criterion.

## VM test matrix

| Ticket path | Default policy | Opt-in and revocation |
|---|---|---|
| Script payloads | Pass: [CLI script `72995c2f9a98`](appeng-7194-vm-default-policy-script-72995c2f9a98.json) | Pass: [CLI script `31c0b4160884`](appeng-7194-vm-explicit-opt-in-script-31c0b4160884.json), [Gateway RPC script `8a88ca71788b`](appeng-7194-vm-explicit-opt-in-script-8a88ca71788b.json) |
| Trigger paths | Pass: [CLI trigger `efd55eb2f2b5`](appeng-7194-vm-default-policy-trigger-efd55eb2f2b5.json) | Opt-in passed: [CLI trigger `23c4f4bd6e13`](appeng-7194-vm-explicit-opt-in-trigger-23c4f4bd6e13.json), fresh post-apply rerun [`8e2f3c76fca2`](appeng-7194-vm-explicit-opt-in-trigger-8e2f3c76fca2.json). Revocation passed: [CLI trigger `4efb4b3c2bc5`](appeng-7194-vm-revoked-opt-in-trigger-4efb4b3c2bc5.json) |
| Shell conditions | Pass: [default `3ea05f62cedb`](appeng-7194-vm-default-policy-condition-3ea05f62cedb.json) | Pass: [opt-in `751d996b8709`](appeng-7194-vm-explicit-opt-in-condition-751d996b8709.json) |
| PR 179 `precheck` (mapped) | Pass: deployed OpenClaw 2026.11.8 refused the default-policy trigger case with the exact kill-switch error: [case `efd55eb2f2b5`](appeng-7194-vm-default-policy-trigger-efd55eb2f2b5.json). The CLI supports `--trigger-script`; no image change is needed. | Pass: the opt-in trigger fixture ran and created its trigger and payload canaries: [fresh case `8e2f3c76fca2`](appeng-7194-vm-explicit-opt-in-trigger-8e2f3c76fca2.json). The revoked profile refused a new trigger job and left all canaries absent: [case `4efb4b3c2bc5`](appeng-7194-vm-revoked-opt-in-trigger-4efb4b3c2bc5.json). This covers Gateway-hosted condition scripts. It does not reproduce a shell command that runs before a payload. |
| Gateway-hosted stream | Pass: [default `5b412bf6b18f`](appeng-7194-vm-default-policy-stream-5b412bf6b18f.json) | Pass: [opt-in `81d352b2d95c`](appeng-7194-vm-explicit-opt-in-stream-81d352b2d95c.json) |
| On-exit action | Default refusal passed: [case `aa22d8c76a1c`](appeng-7194-vm-default-policy-on-exit-aa22d8c76a1c.json) | Opt-in fixture ran: [case `1b053405413a`](appeng-7194-vm-explicit-opt-in-on-exit-1b053405413a.json) |
| Saved host-command job | Not applicable. | Opt-in job passed: [command `251c1a689927`](appeng-7194-vm-explicit-opt-in-command-251c1a689927.json). One manual run after revocation passed: [saved job `6338ae32ec35`](appeng-7194-vm-revoked-opt-in-saved-job-6338ae32ec35.json). The exact `cron.run` refusal appeared, job state remained valid, the canary was absent, and cleanup passed. |
| Direct Gateway RPC | Pass in the supported command session and main script session: [command `443b3489c54e`](appeng-7194-vm-default-policy-command-443b3489c54e.json), [script `827c50034c0f`](appeng-7194-vm-default-policy-script-827c50034c0f.json). | Pass: [command `aa9d0105f6ff`](appeng-7194-vm-explicit-opt-in-command-aa9d0105f6ff.json), [script `8a88ca71788b`](appeng-7194-vm-explicit-opt-in-script-8a88ca71788b.json). |
| CLI sessions and ordinary `agentTurn` control | Pass for main, named, and isolated sessions: [main `4c74c98ee0c2`](appeng-7194-vm-default-policy-agent-turn-4c74c98ee0c2.json), [named `479eb6405ffc`](appeng-7194-vm-default-policy-agent-turn-479eb6405ffc.json), [isolated `dc5af32d496e`](appeng-7194-vm-default-policy-agent-turn-dc5af32d496e.json). | Pass for main, named, and isolated sessions: [main `299e79b5f2f3`](appeng-7194-vm-explicit-opt-in-agent-turn-299e79b5f2f3.json), [named `a813a6425bf6`](appeng-7194-vm-explicit-opt-in-agent-turn-a813a6425bf6.json), [isolated `518ba8daecf1`](appeng-7194-vm-explicit-opt-in-agent-turn-518ba8daecf1.json). |
| Ordinary `systemEvent` control | Pass: latest default-policy run completed with the unique response marker and no transport error: [case `6c9f3f72800b`](appeng-7194-vm-default-policy-system-event-6c9f3f72800b.json). Two earlier current-pin attempts had Gateway HTTP/2 transport resets: [`d3fe61436f3b`](appeng-7194-vm-default-policy-system-event-d3fe61436f3b.json), [`a867ded70818`](appeng-7194-vm-default-policy-system-event-a867ded70818.json). | Pass: [opt-in `336a0b9741ca`](appeng-7194-vm-explicit-opt-in-system-event-336a0b9741ca.json).
| Browser agent | Open: Keycloak has `openshell-user` on both test accounts. The earlier dashboard reported no OpenShell role. The browser identity or token claim still needs verification. No automation request was sent. | Open. |
| Policy default, opt-in, and revocation | Default refusals passed in the cases above. | The fresh opt-in and revocation trigger cases passed after Gateway replacement. The saved-job case also passed after the earlier revocation transition. The fresh trigger run replaced Gateway generation `1337:35933` with `1281:39891`. |

The initial saved-job attempt before `saw-apply` completed is preserved in
[`408656360a70`](appeng-7194-vm-revoked-opt-in-saved-job-408656360a70.json).
It failed before it sent the job request and reported a cleanup error. The later
attempt reached OpenClaw and received the exact refusal, but the old matcher
missed the `cron.run` form. Its evidence is in
[`94cf9c7aef93`](appeng-7194-vm-revoked-opt-in-saved-job-94cf9c7aef93.json).
The updated runner then passed the saved-job case with a new fixture. No failed
attempt counts as a pass.

An earlier Gateway RPC request using session name `main` was invalid, not a
refusal: [case `2baf391f3a25`](appeng-7194-vm-default-policy-command-2baf391f3a25.json).
The supported default command session passed as listed above.

## VM owner-side checks

The controlled owner run passed in
[`owner report 9b381689ff03`](appeng-7194-vm-owner-inspection-owner-checks-9b381689ff03.json).
Its controlled interval was `2026-12-08T18:03:26Z` to
`2026-12-08T18:10:54Z`.

- The legacy supervisor fixture existed before the controlled restart. The
  marker and process from that path were absent after startup.
- The VM UID and root PVC UID stayed the same. The restart created a new VMI.
- `saw-apply.service` exited successfully.
- The completed process scan found one OpenClaw Gateway. Its parent chain led
  to the trusted supervisor. The scan had no unreadable `/proc` entries and
  returned its completion sentinel.
- The trusted volume was read-only at `/sandbox/.saw/trusted`. The supervisor
  file and volume had the expected owner and modes.
- The expected source/profile digest and deployed tree digest matched at
  `sha256:e777a0d8aa4280344357d0976d90386304375c779c2bf2a8cffeba6a36ebf18b`.

After the final revoked-profile restart, the saved-job report also passed its
Gateway process scan and mount check. It observed the same trusted tree digest.
The current runtime image digests are in
[owner image evidence](appeng-7194-vm-owner-images-2026-12-09.txt). The OpenClaw,
supervisor, and NemoClaw images still use the recorded immutable digests.

The fresh post-apply trigger reports also passed the trusted process scan and
mount checks. The revoked case independently confirmed the exact kill-switch
refusal and absent canaries. The runner did not capture an immutable VM image
digest for either fresh trigger case.

The “never executed” result applies only to the controlled interval above. No
historical process evidence is available.

## Open gaps

### Latest container registration task

The requested fetch of `upstream/main` completed at `2026-12-10T11:29:37Z`.
It returned `a01416fe` (`2026-12-10`, PR #207). The implementation branch
contains that commit and has no commits behind it, so there was no main-branch
merge or conflict to resolve.

RHDH task `467df3fa-ab70-432d-b5e4-0f43b51963f2` submitted the user's
workspace update. At `2026-12-10T11:22:25Z`, RHDH was still waiting at
**Start the workspace runtime** after 14 minutes. At `2026-12-10T11:23:17Z`,
the pipeline failed after the 15-minute wait with `Profile sandboxes running`.
It did not reach sandbox readiness. The cluster identity was `admin`. Argo reported the three
`a7194-ct` Applications Synced and Healthy at revision
`72dae463b22d9664e5fa39e5db6e5803498239d2`. The Gateway, notebook and
`cuda-dev` sandbox Pods were Running and Ready.

The runtime intent requested generation `2` in `Running` state. Runtime status
reported `Blocked/InputRevisionMismatch`. The intent's profile digest was
`d30f35e8b7b2d99165337af59d4456958ad221e7dabe787a13dd7fa0e31e6be8`; the live
profile data digest, using the runtime's canonical JSON hash, was
`4d638ff500726b25a7cf4aa694424ae3dd3dd70fd3b9e5125db8e45ed3ef88b7`. Its
ConfigMap UID still matched the intent. A render at the prior chart revision
`ed4815fbd0c3fe5c68e36e52a14130fd04b1b779` reproduced the approved digest
`d30f35e8...`. The current chart revision `72dae463...` renders the live digest
`4d638ff5...`. The only `data-science` profile change between those revisions
adds `allowHostExecutedAutomations: false` to the notebook sandbox. The
approval pin is stale because it predates the kill-switch setting. The live
ConfigMap files match the current chart render.

The default-policy container cases passed earlier on `2026-12-10T10:52:46Z`
through `2026-12-10T10:59:46Z`. Eight cases have passing reports, including
the script retry after an initial failed attempt. They ran in
`saw-a7194-ct` against Gateway generation
`ebedefde-a76a-4740-8521-575c59c8e314` and recorded the exact refusal, job
inspection, absent canary, process startup, and trusted mount checks. These
are prior default-policy results; they did not run in failed task
`467df3fa-ab70-432d-b5e4-0f43b51963f2`.

No automation matrix case ran in this task. The workspace remains at default
policy. The user entered the credential through RHDH; this report does not
contain it. No key file or Secret value was read.

This failure exposed a portal status bug. `container_status` used the full
profile digest check to decide whether a `Blocked` runtime belonged to the
current registration. That hid `InputRevisionMismatch` and left the RHDH task
polling until timeout. The local branch now reports a bound `Blocked` status
as a failure even when the profile digest is stale. It exposes only the safe
`InputRevisionMismatch` reason. The focused regression test passed, and the
affected portal/container suites passed 296 tests with loopback access. This
fix is not deployed to the shared RHDH Application. The approved profile
digest was updated afterward, and fresh task
`0a8505fc-d1b7-4748-9562-66db53a39819` uses it. Task
`467df3fa-ab70-432d-b5e4-0f43b51963f2` still uses the deployed version. The
redacted snapshot is
[`container runtime mismatch`](appeng-7194-container-runtime-mismatch-2026-12-10.json).

RHDH reads the owner approval from key `container-sites.json` in Secret
`saw-portal/saw-portal-container-sites`. The required `data-science` approval
digest is `4d638ff500726b25a7cf4aa694424ae3dd3dd70fd3b9e5125db8e45ed3ef88b7`.
After the user authorized the update, an in-memory script changed only
`a7194-ct.automaticEnrollment.approvedProfiles.data-science` and verified the
same map with every other site field unchanged. It did not print or save the
Secret contents. The `saw-workspaces-generator` Deployment rolled out
successfully so new forms use the updated site.

RHDH task `135e1986-a810-4141-bb19-82f3b4e106d8` registered intent
generation `3`, but Argo still held generation `2`. The old immutable
enrollment publication prevented the new profile digest from reaching the
runtime. The user approved the documented delete. RHDH deletion task
`972214c3-333c-4f44-96f5-bd0d32d5bfef` completed and removed the old
namespace, Applications, registry entry, and registration Vault keys.

The user then submitted the container/data-science form in RHDH task
`0a8505fc-d1b7-4748-9562-66db53a39819` and entered the keys in the browser.
The fresh intent uses generation `1`, desired state `Running`, and profile
digest
`4d638ff500726b25a7cf4aa694424ae3dd3dd70fd3b9e5125db8e45ed3ef88b7`. The
canonical hash of the live profile ConfigMap matches this digest. At
`2026-12-10T13:27:49Z`, runtime status was `GenericReady` for generation `1`.
The `default--notebook` and `cuda-dev--cuda-sandbox` Sandboxes were Ready with
`DependenciesReady`. The workspace, controller, gateway, identity, policy,
audit, and relay Applications were Synced and Healthy at revision
`72dae463b22d9664e5fa39e5db6e5803498239d2`. Both workspace UI Routes were
admitted. This does not enable the Gateway Route for criterion 7.

The RHDH task page still showed **Start the workspace runtime** after the
cluster reported `GenericReady`. The portal task completion signal remains
open. No automation matrix case has run on this fresh registration.
The [fresh registration snapshot](appeng-7194-container-fresh-registration-2026-12-10.json)
records the redacted cluster state.

The first fresh owner-inspection attempt stopped before its cluster probes
because the source guard found uncommitted implementation files. It did not
inspect the process tree, mount, or gate digest. The result is inconclusive,
not a test pass or a runtime failure. The redacted record is
[`owner inspection source guard`](appeng-7194-container-owner-inspection-owner-checks-d21e499a2019.json).

A later owner inspection on `2026-12-10T13:40:42Z` passed the Gateway process
scan, container startup, and runtime ancestry checks. It failed the trusted
tree digest check: the tested source/profile expected
`sha256:35d78daca9317e6cc6be7eb2eb9c1c57ff89890d45b4b9e0cbd01fff641e839e`, while
the deployed tree was `sha256:0bf4d5a9f36247bbddbf3995d66459ea30b4524dda8577c42d270a0debb88468`.
This is a failed owner check, not a pass. Its redacted report is
[`owner digest mismatch`](appeng-7194-container-owner-inspection-owner-checks-6aa666e0e7ba.md).

The prior eight container default-policy cases and earlier owner checks are
historical. They used the deleted registration and do not count for task
`0a8505fc-d1b7-4748-9562-66db53a39819`. Container default-policy cases,
opt-in, revocation, and saved-job tests remain open. No test job or canary
exists on the fresh registration.

- Container opt-in, revocation, and saved-job cases remain open. The plan
  requires a fresh registration for each container policy change. The current
  `a7194-ct` registration remains at default policy. No test job or canary
  remains from the default-policy runs.
- Criterion 7 remains deferred. The Gateway Route is absent. External CLI,
  direct Gateway RPC, and browser-agent cases still need that Route and an
  OpenShell `operator.admin` role. The direct `oc exec` checks above do not
  prove those user access paths. No Route or role changed.
- The earlier `EACCES` result came from checking `/sandbox/.openclaw`, not the
  active container config. The active config is readable and writable by the
  assigned UID. The old access record is marked superseded in the
  [path-check evidence](appeng-7194-container-cli-access-check-2026-12-10.json)
  and its [summary](appeng-7194-container-cli-access-check-2026-12-10.md).
- The local runner selects backend-specific OpenClaw home, config, and
  workspace paths. It has an explicit in-pod mode for policy tests. The local
  OpenShell CLI still lacks an `a7194-ct` Gateway registration; the Route stays
  deferred. See the
  [readiness summary](appeng-7194-container-runtime-readiness-2026-12-10.md).
- The browser UI now has a pending device approval request. The user approved
  this exact device. The earlier approval command used the VM home path and
  did not process the request. Device approval and browser-agent tests remain
  open with criterion 7.
- External container CLI, direct Gateway RPC, and browser-agent cases cannot
  run until the documented passthrough Route and OpenShell authorization are
  available. The owner checks and the default-policy cases above use `oc exec`
  and do not depend on that Route.
- The container workspace pin is now `7b1cc8f70e02e9295623a769a286f8e6181649a1`.
  The portal and BOM Applications are Synced and Healthy. The root workspace
  Application is OutOfSync/Progressing while enrollment is blocked. The
  shared RHDH Application remains on its current test branch. The pin keeps
  the container chart source separate from the gate implementation source.
  Both have recorded revisions and digest evidence.
- The legacy `--precheck` option is unsupported and is no longer used by the runner. The PR 179 case maps to the supported `--trigger-script` condition path above; this tests Gateway-hosted condition execution, not a shell pre-command.
- The report does not claim ticket completion while these gaps remain.

The cluster-side prerequisite evidence is in
[`container site preparation`](appeng-7194-container-site-prep-2026-12-09.json).

## Local validation

On 2026-12-09, the focused runner, runtime, installer, and chart suites passed
191 tests on macOS. Two process-tree cases skipped there because macOS has no
Linux `/proc` behavior. We ran those same two cases in a Linux Python 3.12
Podman container with `uv`; both passed. The run also checks exact refusal
matching, invalid job listings, missing Gateways, incomplete scans, and cleanup
failures.

`make lint` passed with GNU make: 141 passed. Chart lint, shell syntax checks,
rendered-shell checks, and the Make interface checks passed. The installed
macOS `/usr/bin/make` is version 3.81 and cannot run the interface tests that
use `--eval`; GNU make was used for the successful run.

The affected test command was:

```sh
UV_CACHE_DIR=/private/tmp/appeng-7194-uv-cache uv run --locked --group dev pytest -q \
  tests/scripts/test_host_automation_regression.py \
  tests/scripts/test_vm_restart.py \
  tests/installer/test_gateway_host_automations.py \
  tests/kubernetes_runtime/test_host_automations.py
```

After the container recovery, the focused installer test file passed 12 tests
and skipped its 2 `/proc` tests on macOS. The earlier Linux Python 3.12 run
passed those same two process-tree tests.

On 2026-12-10, after the main refresh, container path correction, and
direct-exec mode, the affected runner, installer, and runtime suites passed
100 tests; two `/proc` tests skipped on macOS. The corrected runner suite
passed 79 tests.
The two process-tree tests passed in an ephemeral Linux Python 3.12 container.
`make lint` passed 148 Make interface tests, chart lint, rendered-shell checks,
and shell syntax checks with GNU Make selected in `PATH`.

The in-pod default-policy matrix passed eight cases. Each report records its
OpenClaw and OpenShell versions, image digests, exact test result, and cleanup.

This evidence does not mark APPENG-7194 complete.

## Container enrollment reference mismatch — 2026-12-10

RHDH run `0a8505fc-d1b7-4748-9562-66db53a39819` created a new registration
after the earlier registration was deleted. The RHDH create PipelineRun
succeeded, but the new enrollment job did not complete. It reports
`BoundaryError UnapprovedRegistrationResource:validation`. The job has one
active retry and one failed attempt. No automation case ran on this
registration.

The new job uses the runtime image built from source commit
`7b1cc8f70e02e9295623a769a286f8e6181649a1`, pinned by digest
`sha256:cb54519fd16e93ec0ea018959f4775c299721e33d6005f3a2f9aba1e6f6074bb`.
The site approval and candidate each contain 21 fingerprints. Only the
`validation` fingerprint differed. I reviewed the live admission policy against
the chart template: it fails closed, selects only `saw-a7194-ct`, applies only
to Pod CREATE and UPDATE, pins the gate preparation image, and keeps the
registered-slot, helper-secret, and Pod-update guards. Its observed generation
matches its current generation.

I updated only the `a7194-ct` site approval in the cluster Secret. A redacted
comparison confirms that all 21 fingerprints now match the candidate. The
workspace generator restarted and its rollout succeeded. The existing
registration has an immutable `binding.json`, so the current registration
cannot accept the new validation fingerprint. The next enrollment attempt must
use a new registration. The owner must delete and recreate `a7194-ct` through
RHDH and enter its provider credentials for the new registration. The browser
task tab is not available to this automation session, so it did not submit
that destructive RHDH request.

This is a blocked enrollment precondition, not a pass. Keep the failed job and
the immutable binding until the RHDH delete workflow removes this test
registration. The filtered error, policy checks, image pin, and reference
comparison are recorded in
[`container enrollment evidence`](appeng-7194-container-enrollment-precondition-20261210.md)
and its [JSON record](appeng-7194-container-enrollment-precondition-20261210.json).
