# APPENG-7194 live evidence

- Status: **inconclusive**
- Case: `precheck` / `default-policy`
- Backend: `vm`
- Portal registration and namespace: `a7194-vm` / `saw-a7194-vm`
- OpenShell workspace and sandbox: `default` / `notebook`
- Context: `default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin`
- Source commit: `1e543494ea8455d115c6bd1cfff55b3c9b76c217`
- Started: `2026-12-08T17:05:52Z`

## Evidence

- OpenClaw version: `OpenClaw 2026.11.8 (2d4ab29)`
- OpenShell version: `openshell 0.1.10`
- Image digests: `not read`
- Job IDs: `none`

## Errors

- OpenClaw 2026.11.8 CLI does not expose --precheck

## Candidate version check

- Checked: `2026-12-09T12:36:26Z`
- Candidate: OpenClaw `2026.12.6`, the latest stable release listed on the official release page.
- Source: official npm package `openclaw@2026.12.6`.
- Package SHA-256: `e11bfa222fff442410151af0164e05ff792ef7508d57232a6c99bc835b6e3890`.
- Inspected the package CLI parser. It exposes `--trigger-script` and has no `--precheck` option.
- No image digest was built or pinned. The cluster image and Gateway were not changed. The test was not rerun.
- Status remains **inconclusive**. A version upgrade alone will not provide the exact option.

The JSON file beside this summary contains the redacted command log.
