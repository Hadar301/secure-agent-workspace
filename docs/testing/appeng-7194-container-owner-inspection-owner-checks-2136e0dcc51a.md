# APPENG-7194 live evidence

- Status: **failed**
- Case: `owner-checks` / `owner-inspection`
- Backend: `container`
- Portal registration and namespace: `a7194-ct` / `saw-a7194-ct`
- OpenShell workspace and sandbox: `default` / `default--notebook`
- Context: `default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin`
- Source commit: `7b26d8230239c5ccae8ea335d91559dca6ad9081`
- Started: `2026-12-10T07:54:14Z`

## Evidence

- OpenClaw version: `OpenClaw 2026.11.8 (2d4ab29)`
- OpenShell version: `openshell 0.1.10`
- Image digests: `sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686, sha256:1ae54bf5a5e914eee6f311cd684712f7a69bc66cbcbd02bf1d2cb0b96fe46c67, sha256:741df2416f00984feb6098c6d2a90022a0dccfff573aa7ce7697c07ac6833934`
- Job IDs: `none`

## Supporting evidence

- The Agent Sandbox Pod `default--notebook` and its OpenShell supervisor Pod
  were Ready. The supervisor image digest was
  `sha256:1ae54bf5a5e914eee6f311cd684712f7a69bc66cbcbd02bf1d2cb0b96fe46c67`.
- Gate preparation Job `gate-9d631774107f4b20-5acf6c3554` completed with one
  successful Pod at `2026-12-09T19:18:29Z`. Its generation prefix matches the
  mounted gate claim. This is setup evidence, not an automation test pass.

## Errors

- RegressionError: owner-side checks failed: trusted tree digest does not match the tested source and profile

The JSON file beside this summary contains the redacted command log.
