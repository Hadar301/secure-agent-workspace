# APPENG-7194 regression evidence

**Status:** Incomplete. The VM matrix has evidence. The PR 179 `precheck`
case now maps to the supported `--trigger-script` condition path. The container
matrix and browser agent remain open.

- Evidence date: 2026-12-09
- Implementation branch: `codex/appeng-7194-regression`
- Implementation commit: `9c7b91e74798d51db0333ab735dc67a3db84dd97`
- Live test runner commit: `5d276ec652779eac2d3a5abc8556194d3800c8a1`
- Base: `upstream/main` at `f803a5f77d61f64dcc73c96a2f77a9f9204f3232`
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

The container workspace `a7194-ct` was not created. On 2026-12-09, we created
its Keycloak account and verified the `openshell-user` role for both
`a7194-ct` and `a7194-vm`. The generated password stays in the Keycloak user
Secret.

The owner site is in `saw-portal-container-sites`. It has a reviewed
`data-science` profile digest of
`d30f35e8b7b2d99165337af59d4456958ad221e7dabe787a13dd7fa0e31e6be8`. The
rendered BOM used `webSearch.enabled: true`, `harnessEnabled: false`, and the
container default's pinned notebook image. The Secret holds the owner subject;
this report does not copy it. Enrollment remains disabled until the live
foundation boundary passes review.

GitOps commit `3c6746b4` keeps Argo on its current branch, restores the revoked
VM profile, and enables the `vm`, `kata`, and `container` modes for this cluster.
The parent Pattern and `openshell-rhdh` apps are Synced and Healthy. The RHDH
generator is Ready and advertises all three modes. It has no out-of-sync
resources. No container workload has started. We did not run the full Pattern
install workflow.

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

- Create the container workspace only after the deferred OpenClaw work. Then
  inspect the live foundation, approve its boundary, and run the container
  matrix with a fresh registration for each policy transition.
- Recheck the browser login with the correct account. Confirm that its token
  carries `openshell-user`, then add and run the browser-agent adapter.
- The legacy `--precheck` option is unsupported and is no longer used by the runner. The PR 179 case maps to the supported `--trigger-script` condition path above; this tests Gateway-hosted condition execution, not a shell pre-command.
- The report does not claim ticket completion while these gaps remain.

The cluster-side prerequisite evidence is in
[`container site preparation`](appeng-7194-container-site-prep-2026-12-09.json).

## Local validation

The focused host-automation runner suite passed 66 tests on 2026-12-09.
It checks that the browser path remains inconclusive, the runner uses only the supported `--trigger-script` option for condition tests, and a missing option cannot count as a pass. The earlier broader affected suites passed after the refusal matcher fix:
93 passed and 2 skipped. The two skips require Linux `/proc`; the macOS run
does not replace the Linux process-tree run. That suite passed earlier with no
skips.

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

This evidence does not mark APPENG-7194 complete.
