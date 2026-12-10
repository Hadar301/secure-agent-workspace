# APPENG-7194 container runtime readiness

- Status: **partial**
- Captured: `2026-12-10T10:34:46Z` to `2026-12-10T10:59:46Z`
- Cluster identity: `admin`
- Workspace and namespace: `a7194-ct` / `saw-a7194-ct`
- OpenShell CLI: `0.1.10`
- Argo revision: `72dae463b22d9664e5fa39e5db6e5803498239d2`
- Notebook image: `ghcr.io/validatedpatterns-sandbox/saw-openclaw@sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686`

## Findings

- The Gateway and notebook Pods are Running and Ready.
- All three workspace Applications are Synced and Healthy at revision `72dae463b22d9664e5fa39e5db6e5803498239d2`.
- The agent runs as UID/GID `1001060000`. Its only supplemental group and its `fsGroup` use the same ID.
- The deployed startup sets `HOME` and `OPENCLAW_HOME` to `/sandbox/workspace`. It sets the config path to `/sandbox/workspace/.openclaw/openclaw.json`.
- That active config belongs to `1001060000:1001060000`, has mode `0600`, and passed read and write checks.
- The earlier `EACCES` check used `/sandbox/.openclaw`, the image home. It is not the active container config path.
- The workspace PVC mounts at `/sandbox/workspace`. It does not mount `/sandbox/.openclaw`.
- The runner used VM paths for both backends. Commit `35880e8` fixes the container config path to `/sandbox/workspace` and the canary workspace to `/sandbox/workspace/project`. VM paths remain unchanged.
- The local OpenShell CLI has no `a7194-ct` Gateway registration. The namespace has no Gateway Route. `sandbox list` returned `Unknown gateway` before it reached the cluster.
- The runner has an explicit `--container-direct-exec` mode. It runs OpenClaw commands inside the selected Agent Sandbox with `oc exec` and the deployed config environment. This tests OpenClaw policy. It does not test external OpenShell authorization.

## Container default-policy matrix

Eight cases passed on 2026-12-10 from source commit `35880e8131710b96be4d91ff3b67e8c2b803da9a`. Each case checked the Gateway process ancestry, startup policy, trusted read-only mount, source/profile digest, job state, canary state, and cleanup.

| Case | Result | Evidence |
|---|---|---|
| Script payload | Exact refusal; canary absent | [script report](appeng-7194-container-default-policy-script-7ab65c5f374a.json) |
| Command payload | Exact refusal; canary absent | [command report](appeng-7194-container-default-policy-command-dc3be5a6eb8c.json) |
| Trigger script | Exact refusal; canaries absent | [trigger report](appeng-7194-container-default-policy-trigger-7040d142f5e9.json) |
| Shell condition | Exact refusal; canaries absent | [condition report](appeng-7194-container-default-policy-condition-6b04b3338adc.json) |
| Bounded stream | Exact refusal; canaries absent | [stream report](appeng-7194-container-default-policy-stream-d306fbbc51ee.json) |
| On-exit action | Exact refusal; canaries absent | [on-exit report](appeng-7194-container-default-policy-on-exit-38855e914ed7.json) |
| Ordinary `agentTurn` | Completed with unique marker; tools disabled; test job removed | [agentTurn report](appeng-7194-container-default-policy-agent-turn-d45407034d4e.json) |
| Ordinary `systemEvent` | Completed with unique marker; tools disabled; test job removed | [systemEvent report](appeng-7194-container-default-policy-system-event-e375a28798a8.json) |

The first runner attempt failed at `oc whoami` because cluster DNS did not resolve. It sent no automation request. The failed report remains at [DNS attempt](appeng-7194-container-default-policy-script-45ef9a3feeb4.json). The retry used cluster network access and passed.

The earlier config access blocker was a wrong-path diagnosis. The active container config is readable. The default-policy matrix passed through the in-pod CLI. Opt-in, revocation, and saved-job cases remain open because the enrollment contract requires a fresh registration for each container policy change. External CLI, Gateway RPC, and browser-agent checks remain deferred with criterion 7. No config content, credential, or Secret value was read. No permissions, Routes, registrations, or Argo resources changed.

The JSON file beside this summary records redacted commands, outputs, exit codes, and immutable image digests.
