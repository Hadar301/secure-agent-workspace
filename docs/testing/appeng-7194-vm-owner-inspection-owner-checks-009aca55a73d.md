# APPENG-7194 live evidence

- Status: **failed**
- Case: `owner-checks` / `owner-inspection`
- Backend: `vm`
- Portal registration and namespace: `a7194-vm` / `saw-a7194-vm`
- OpenShell workspace and sandbox: `default` / `notebook`
- Context: `default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin`
- Source commit: `b66dec730a1e10702aba0ae084985764000e6cd8`
- Started: `2026-12-08T17:48:44Z`

## Evidence

- OpenClaw version: `OpenClaw 2026.11.8 (2d4ab29)`
- OpenShell version: `openshell 0.1.10`
- Image digests: `sha256:06eb0e7985ecbd655befa8ce35c8b8e7746c9e609c4e28068403cadd7c956686, sha256:28457eec59e71eca310cd72fc4b57c71506c3fce4c30f2636a237dca85725dbd, sha256:c2c8e9d3d19a1612074df0f637078064cff45b92d35c74b116a72fb503b3c1bc`
- Job IDs: `none`

## Errors

- RegressionError: owner-side checks failed: no running OpenClaw Gateway was found; no trusted supervisor process was found; trusted tree digest does not match the tested source and profile; no running OpenClaw Gateway was found; no trusted supervisor process was found; controlled legacy supervisor test failed: RegressionError: legacy supervisor pre-start evidence failed

The JSON file beside this summary contains the redacted command log.
