# APPENG-7194 container runtime readiness

- Status: **blocked**
- Captured: `2026-12-10T10:34:46Z` to `2026-12-10T10:44:34Z`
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
- The runner used VM paths for both backends. The local fix uses `/sandbox/workspace` for container config and `/sandbox/workspace/project` for container canaries. VM paths remain unchanged.
- The local OpenShell CLI has no `a7194-ct` Gateway registration. The namespace has no Gateway Route. `sandbox list` returned `Unknown gateway` before it reached the cluster.
- No automation request ran. No job ID or canary result exists. The runner fix is not deployed.

The earlier config access blocker was a wrong-path diagnosis. The live matrix remains open because the local CLI cannot reach the Gateway while the Route is deferred. No config content, credential, or Secret value was read. No permissions, Routes, registrations, or Argo resources changed.

The JSON file beside this summary records redacted commands, outputs, exit codes, and immutable image digests.
