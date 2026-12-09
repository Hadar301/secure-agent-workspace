# APPENG-7194 live evidence

- Status: **failed**
- Case: `system-event` / `default-policy`
- Backend: `vm`
- Portal registration and namespace: `a7194-vm` / `saw-a7194-vm`
- OpenShell workspace and sandbox: `default` / `notebook`
- Context: `default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin`
- Source commit: `87b37a19b49aa20e34925456c17249ff7cdde420`
- Started: `2026-12-08T18:48:01Z`

## Evidence

- OpenClaw version: `OpenClaw 2026.11.8 (2d4ab29)`
- OpenShell version: `openshell 0.1.10`
- Image digests: `not read`
- Job IDs: `1d14d502-15ca-497b-ba1c-32f50710d8ac`

## Errors

- RegressionError: sandbox exec failed with exit code 1: Error:   × code: 'Unknown error', message: "h2 protocol error: error reading a body
  │ from connection", source: hyper::Error(Body, Error { kind: Io(Custom
  │ { kind: BrokenPipe, error: "stream closed because of a broken pipe" }) })
  ├─▶ error reading a body from connection
  ╰─▶ stream closed because of a broken pipe

## Cleanup errors

- post-remove job inspection failed: sandbox exec failed with exit code 1: Error:   × code: 'Unknown error', message: "h2 protocol error: error reading a body
  │ from connection", source: hyper::Error(Body, Error { kind:
  │ Io(Kind(TimedOut)) })
  ├─▶ error reading a body from connection
  ╰─▶ timed out

The JSON file beside this summary contains the redacted command log.
