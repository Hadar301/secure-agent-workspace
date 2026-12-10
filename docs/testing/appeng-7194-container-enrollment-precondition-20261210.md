# APPENG-7194 container enrollment precondition

- Status: **blocked; no automation case ran**
- Backend: `container`
- Context: `default/api-cluster-mtz2c-dyn-redhatworkshops-io:6443/admin`
- Workspace: `a7194-ct`
- Registration: `e6a601fdce9c49a2`
- Source commit: `7b1cc8f70e02e9295623a769a286f8e6181649a1`
- RHDH task: `0a8505fc-d1b7-4748-9562-66db53a39819`
- Enrollment job: `enroll-e6a601fdce9c49a2-66cd4affb502`
- Job image: `image-registry.openshift-image-registry.svc:5000/saw-component-builds/saw-kubernetes-runtime@sha256:cb54519fd16e93ec0ea018959f4775c299721e33d6005f3a2f9aba1e6f6074bb`
- Job created: `2026-12-10T13:48:40Z`
- Evidence checked: `2026-12-10T14:02:44Z`

## Result

The enrollment job reports:

```text
BoundaryError UnapprovedRegistrationResource:validation
```

The Job status had one active retry, one failed attempt, and no success. The
filtered log check found six matching error lines. The RHDH create PipelineRun
succeeded, but the enrollment precondition did not. No regression matrix case
ran for this registration.

## Review

- The current approval and candidate reference each contain 21 fingerprints.
- Only `validation` differed before the update.
- The candidate image is pinned by digest in the site configuration and the
  live policy.
- The live ValidatingAdmissionPolicy uses `failurePolicy: Fail`, selects only
  `saw-a7194-ct`, and matches Pod CREATE and UPDATE operations.
- The live policy has 27 validations. The helper Secret guard, registered-slot
  volume guard, Pod update guard, and pinned gate preparation image check are
  present.
- The policy's observed generation matches its generation.
- The site reference now matches all 21 candidate fingerprints.
- The workspace generator rollout succeeded after the site update.
- The current registration has an immutable ConfigMap containing
  `binding.json`. A new registration is required to use the updated policy
  reference.

## Next action

Delete and recreate `a7194-ct` through RHDH. Enter the provider credentials for
the new registration. Then verify that enrollment completes with the reviewed
reference before running any automation case.
