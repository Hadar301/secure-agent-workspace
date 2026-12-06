# Confidential Kata workspaces with Trustee

Status: implementation in progress. The real NVIDIA workspace is not yet
qualified.

## Latest continuation (2026-12-06)

This section records the latest read-only checks. It supersedes earlier
same-day status where paths or revisions differ.

- `upstream/main` at `df5f88514c585a6fdc48bbd3fecc0c44e10d94a9` is an ancestor
  of feature revision `861a4e7a023489a418db7f6faeffa26e1794b503`. No main
  changes need merging. The only file changed after the live Argo revision is
  this runbook.
- Argo reports `openshell-rhdh` Synced and Healthy at
  `e64e93eea7020dec5f5a4135c4b33c076d125c7f`. No sync was requested.
- The live `saw-hacohen` namespace is Active. It has no Pods or Jobs. Its
  three reserved PVCs are Bound.
- The owner Secret's filtered field-path check found only the approved
  `kata-data-science` profile and `kataRuntimeClass` name, UID, and digest.
  The confidential owner contract is not present.
- The qualification ConfigMap is in `trustee-operator-system`, not
  `saw-hacohen`. It exists with an empty data map. The Trustee KbsConfig is
  Ready. The Trustee bridge ConfigMap is present, but it is disabled and has
  zero registration resources.
- Four AMD64 image candidates exist only in local Podman storage. Their
  digests match the recorded local build results. They have not been
  published or signed. The source lock still says `blocked`; all qualified
  image and reference fields remain unset.
- No credentials, image signatures, owner contract, workspace, or VM were
  created or changed during this check.

The exact candidate digests and publication limits are in
[`confidential-image-publication-review-2026-12-06.md`](confidential-image-publication-review-2026-12-06.md).
The next action needs approval for those four exact payloads. Publication
alone will not qualify them. After publication, rebuild the owner contract
from current live object identities and candidate digests. Keep qualification
empty and the RHDH confidential template disabled until a fresh,
time-limited, credential-free initializer passes.

## Checkpoint (2026-12-06)

- The browser-proof source change is pushed in `c5530942`. `origin/main` and
  `upstream/main` are both `df5f8851`, which is an ancestor of the feature
  branch. No merge was needed. The current worktree is detached.
- The focused confidential preparation suite passed 38 tests. The suite
  checks approval of a privileged owner namespace, exact SCC and RBAC scope,
  policy identity and generation, and denial cases. The checker is a local
  preparation tool. Argo does not deploy it.
- A read-only check after the push found `openshell-rhdh` Synced and Healthy
  at `c5530942`. No workspace launch was
  triggered. The preparation checker remains a local tool and is not part of
  the running chart.
- Later runbook and source-lock documentation commits are also pushed. The
  latest read-only Argo check found the app Synced and Healthy at `db81f509`;
  it had not yet observed `bfa9d9be`. These changes do not alter deployment
  values.
- The owner namespace `saw-hacohen` is present with registration
  `db18e82a3701f9d5`. No Pod or Job is present. The `kata-remote` RuntimeClass
  has handler `kata-remote`, the attachable label, and canonical live placement
  digest
  `8e9def2db3b24635eca0de86999883a955f84585ee32bccde8a775e03e7aa1db`.
- The `saw-workspaces-generator` mounts the Secret
  `saw-portal-container-sites` for owner approvals; no ConfigMap is expected.
  The latest reviewed owner entry has only `automaticEnrollment` and
  `kataRuntimeClass`, with no complete confidential contract. The last
  GET-only RHDH readiness check returned `ConfidentialAttestationNotApproved`.
- A fresh read found the owner namespace Active, with no Pods or Jobs. Its
  workspace, gate, and audit PVCs are Bound. The qualification ConfigMap has
  zero data entries. The owner still has no live qualification record.
- The retained ARO denial does not include the rejected OCI field or Rego
  predicate. Normalized helper fixtures pass the source policy tests, but they
  do not match the captured ARO request. The deployed diagnostic labels have
  not been exercised by a new initializer. Do not retry without a fresh
  per-Pod approval and a new bounded, credential-free launch review.
- The saved local preparation values use a different registration and
  installation ID. A temporary copy was adjusted to the live reservation,
  RuntimeClass, cluster domain, and existing lab storage class. The
  read-only preparation check returned `PreparationChecked`,
  `enrolled=false`, and `qualified=false`. It validated the privileged
  namespace candidate, RuntimeClass, and three existing Bound claims. The
  `default-deny` server-side dry-run passed, but no policy or other resource
  was created. Do not use the saved values file for the live reservation.
- The API hostname does not resolve from this Mac. Read-only queries worked
  through the API IP with the correct TLS server name. No live resource changed
  during this continuation. No workspace, provider credential, initializer or
  VM was created.
- The RuntimeClass placement digest approval was later updated with explicit
  user approval. Next, finish the current image-source review and prepare the
  complete versioned attestation contract from current platform references.
  Then run read-only preparation and server-side dry-runs. Keep the initializer
  gate closed. Require a new per-Pod, time-limited launch approval before any
  credential-free VM. Do not submit a real workspace request until guest
  qualification and RHDH readiness pass.

### Read-only continuation (2026-12-06)

- The ARO API is reachable through its IP with the API hostname as TLS server
  name. The `saw-hacohen` namespace has no Pods or Jobs, and its event list has
  no current policy or launch events. The qualification ConfigMap remains
  empty.
- The owner entry in `saw-portal-container-sites` has only
  `automaticEnrollment` and `kataRuntimeClass`. It has no attestation object,
  stack approval, bootstrap egress, confidential storage contract, credential
  references, or Trustee bridge resources. Its profile approval and canonical
  `kata-remote` UID/hash are present.
- The live Trustee bridge ConfigMap is `saw-trustee-bridge`. The bridge is
  disabled and has zero registration resource mappings. Do not use the earlier
  guessed ConfigMap name `saw-trustee-bridge-29934095`.
- Argo reports `openshell-rhdh` Synced and Healthy at
  `bfa9d9be3a03fad51c347438dd21e936790c9b9e`. This is behind the current
  feature-branch revision. Changes after the live revision are documentation
  only; no manual sync was requested. They do not qualify an image or enable a
  workspace.
- The prior `azure-disk-helper` `CreateContainerRequest` rejection still has
  no exact OCI field or policy predicate. No Pod, Job, or event is available
  now to inspect. A sanitized query found 15 retained kubelet messages with a
  generic helper-policy denial and no `SAW_POLICY_CHECK` marker. The CRI-O
  query had no matching lines. Do not broaden the measured policy to make the
  helper pass. The full local CRI-O policy suite now passes: 156 tests with OPA
  1.23.0. I downloaded the official [OPA v1.23.0
  Apple Silicon binary](https://github.com/open-policy-agent/opa/releases/tag/v1.23.0)
  to `/private/tmp`, verified SHA-256
  `d20ed65d9aefffa419eb59a270f95f00104d98177649c292eb2761eaa1e03651`, and did
  not add it to the repository. The focused RHDH readiness test also passed;
  it confirms a missing owner attestation fails before Vault access. These
  fixture tests do not reproduce the missing ARO request. Capture the safe
  markers and matching request identity during the next separately approved
  credential-free initializer.
- No cluster resource changed. No API key was used, and no VM or workspace was
  created.

The next gate is a reviewed owner contract built from fresh live references,
followed by source-bound image approval and a new, time-limited per-Pod
initializer review. The owner contract is incomplete, so do not create a
workspace yet.

### Browser-proof helper isolation (2026-12-06)

The OpenClaw workload build now compiles a browser-proof-only helper. It no
longer copies the full credential-proxy binary, which also contains supervisor
and Secret-proxy commands. The runtime command now calls `saw-browser-proof`.
The focused Python suite passed 15 tests. The Go proxy, browser-proof, and CDH
packages passed. A Linux AMD64 binary compiled successfully.

Podman built the local image
`localhost/saw-confidential-workload:local-20261206-browser-proof-r2` from a
clean, 11-file allowlisted context and digest-pinned public bases. Its
canonical context-manifest digest is
`970b3c0fd4dc6faa49a1178156172d102c01df9537c4dd38807dcad46ebf450f`. The first
context included an empty registry-auth file outside the Containerfile's COPY
list. It contained no credentials. The clean rebuild excluded that file and
produced the same image ID:
`5190381381e4a4fec6e3c82ff6ebfd5753564e9bd12040f50ada86b9c7b8e508`. This
image is local only. It is not signed, published, deployed, or qualified in a
guest. No provider credential or cluster resource was used. The source change
is committed in `c5530942`; the image remains local and unqualified.
The image also ran as UID 65532 with no network, mounts, writable root, or
added capabilities. Malformed binding data returned the safe
`BrowserProofBindingRejected` error. This checks only the fail-closed command
path; it does not test a valid browser proof, Trustee exchange, or guest boot.

### Local AMD64 candidate image digests (2026-12-06)

These Podman manifest digests identify local candidates only. They are not
signed, published, deployed, or approved for a site contract. The gateway,
supervisor, and initializer also need their source inputs checked against the
current source lock before reuse.

| Component | Local tag | Manifest digest |
|---|---|---|
| OpenClaw workload | `localhost/saw-confidential-workload:local-20261206-browser-proof-r2` | `sha256:33887a6d7cb100d22a5044357a7c199c65b69023faa3bde286ce6708e7720bb9` |
| Gateway | `localhost/saw-confidential-gateway:local-20261206-c2775b8-311e1c79` | `sha256:2205f326259935a209334a7a42e448bd32be54f874fe723ca9d7872d9680470f` |
| Supervisor | `localhost/saw-confidential-supervisor:local-20261206-311e1c79-r1` | `sha256:1e89c18f382c1bc01d1f11b4313e263f928f9a43542183947a25fb81cfa0c01d` |
| Initializer | `localhost/saw-confidential-initializer:local-20261206-ac55901f-clean` | `sha256:81ab41c2e6d44f7eed0d0ba81ce5da90b4655310f3a02b7c40fdefe433c44b63` |

`deploy/confidential/source-lock.yaml` remains `blocked`, and all qualified
image and reference fields remain unset.

## Integration status (2026-12-03)

PR #178 and PR #180 are merged. The `feat/aro-confidential-kata` branch contains
the latest fetched `upstream/main` at `df5f8851`. At the latest read-only check,
`openshell-rhdh` and `saw-users` were Synced and Healthy at `e18f05ab`. The live
RHDH template ConfigMap contains only the standard create, delete, state, and
translation templates. The confidential Kata form is absent. The bridge remains
disabled. No synthetic or provider credential was staged. A sanitized scan of
the worker kubelet and CRI-O logs found generic helper policy denials with
`PermissionDenied` and `Unknown` codes, but no field path or rule ID. The exact
rejection remains unknown. The focused Trustee bridge, chart, and resource
policy suite passed 137 tests with OPA 1.23.0. The RHDH chart suite passed 87
tests. Four portal tests passed for Vault-reference requests and metadata-only
checks. The full repository suite is not complete.

One approved credential-free initializer ran on `kata-remote`. Azure created a
confidential VM matching the OSC PeerPod and attached the work, gate, and audit
disks. Trustee returned HTTP 200 for the public image-policy resource. The
guest then rejected the `azure-disk-helper` `CreateContainerRequest` by
policy, and the initializer timed out. No provider credential was used.

Normal foreground cleanup removed the Job and Pod. The verified cloud check
found no peer VM and all disks detached. The three PVCs remain Bound. Per-Pod
approval data was removed, and the temporary Trustee grant expired at
`2026-12-03T10:11:05Z`. Existing normalized fixtures do not identify the exact
ARO OCI field mismatch. Keep the bridge disabled and do not retry until the
rejection reason is captured safely and a regression test passes. The native
CDH resolver has 11 isolated tests, but its image is not signed, published,
deployed, or qualified. No confidential SAW workspace has passed end to end.

The live RHDH standard form currently offers only VM deployment. It includes
`kata-data-science` as a profile under VM mode; that profile does not select
Kata. The separate confidential Kata form is disabled and absent from the live
template ConfigMap. The portal site map has no owner entries. The chart tests
passed 225 profile, SAW users, RHDH, and catalog cases. A source change now
limits the confidential form to `kata-data-science`, uses `trustee-reference`,
and omits provider key fields. The RHDH chart suite passes 87 tests. This does
not enable the live form. Keep it disabled until the guest-policy denial is
diagnosed and the owner has a current `kata-remote` site approval.
The merged Trustee bridge, chart, and resource-policy tests pass all 137
cases, including executable Rego policy checks with OPA 1.23.0. No live bridge
credential has been staged.

Vault, External Secrets, Trustee, and OSC are running. The Vault
ClusterSecretStore is Ready. Trustee has its KbsConfig, TrusteeConfig, resource
policy, and RVPS configuration. The PR #180 provider bridge is not configured:
the Trustee namespace has no SecretStore or provider ExternalSecret. No
provider key was read or staged.

## ARO integration checkpoint (2026-12-01)

The next credential implementation uses OpenShell's native supervisor provider
bindings. Its source candidate ports the team's in-guest CDH resolver. It passes
11 resolver tests and the actual pinned supervisor's placeholder/endpoint test.
The candidate supports static bearer Authorization credentials only. Keep
the existing provider proxy until the replacement passes equivalent release,
isolation and placeholder tests. Browser relay proof handling remains separate.
Do not select the team's shared demo resource or permissive guest policy.

The latest initializer passed Azure startup-data validation and created
confidential peer VMs. It then failed at sandbox startup. Initializer completion,
hardware evidence and public Trustee release were not established. No provider
credential was used. Trustee default deny and per-Pod approval revocation were
verified. Recorded cloud cleanup found no peer VMs and all three disks detached.
One requested Pod triggered two internal sandbox VM attempts; this is not a
successful single-attempt test.

On 2026-12-02, a credential-free initializer passed Azure startup-data
validation but did not start its guest containers. The `azure-disk-helper`
exited with code 1. The `volume-wrapper` exited with code 2 while waiting for
its socket. No helper log identified the failing command. Normal cleanup
removed the exact Job, Pod and PeerPod. The three bound PVCs remain. No
VolumeAttachment or peer VM remains, and the per-Pod approval is revoked.

The helper command now writes fixed mount-phase and helper-exit markers to a
file in its existing `/tmp` volume. The approved Pod shape sets that file as
its termination-message path. This avoids the default path, which disappears
when the helper mounts devtmpfs over `/dev`. The storage-contract suite passed
125 tests, including shell syntax and simulated mount/helper failures. This
source change has not yet been enrolled or tested on the cluster. A retry needs
fresh source, Pod and measurement approvals. Keep the user-data payload
unchanged to isolate the helper failure. Use no provider key.

The next server dry-run tested the actual Job-created Pod shape. It reached
admission and failed with `ConfidentialStoragePodChanged`; no Job or Pod was
created. The previous admitted Pod showed API defaults that the measured helper
template had omitted: `fieldRef.apiVersion`, an empty helper `resources` map,
and termination-message path and policy values. The canonical helper generator
now includes these values, and the validator requires them. The focused
storage-contract suite passes 125 tests. The new boundary has not been applied.
No VM or provider key was used. A new exact boundary review is required before
replacing the live admission policies and boundary hash.

Normal cleanup completed at 2026-12-01T15:41:09Z. A server dry run identified
`ConfidentialStorageApprovalMissing` as the garbage collector's blocker. The
reviewed recovery permitted only its exact `foregroundDeletion` update for the
one Failed, deleting initializer. Normal controllers removed the Pod and Job.
The original policy was restored and type-checked. No force deletion or manual
finalizer patch was used. Post-cleanup checks confirmed loaded default-deny,
revoked Pod approval, empty qualification, no peer VMs and three detached disks.
The general source correction has not been deployed as a persistent policy.

Use `deploy/confidential/probe_watch.py` in the next guest observer. On the first
failure, request normal Job deletion with fresh ownership and UID/version
preconditions before waiting for cloud threads or collecting logs. Keep all VM
attempt identities. Deletion acceptance is not cleanup proof. Verify API and
cloud absence separately. Seventeen offline tests cover ordering, identity
changes, repeated failure and safe delete errors.

The native source candidate has one canonical resolver file. See
[its test and source preparation guide](../deploy/confidential/native-credentials-test/README.md).
The build preparation verifies the pinned OpenShell revision, clean state,
patch hashes and applicability. On 2026-12-02, the pinned source and patch
checks passed, the offline Cargo check passed, and one native CDH contract test
passed. The local AMD64 supervisor image built and passed no-network `--help`
and `--version` smoke checks. Its local image ID is
`afc7930a37a20fe58379593ecb838a438cc10102f377cadb0c8f96140529a2c8`. It is
not signed, published or deployed. The existing provider proxy remains active
until equivalent release, isolation and placeholder tests pass.

The authenticated Jira page showed APPENG-6909 as In Progress on 2026-12-02.
It requires the existing Confidential Inference service to use the supervisor
without exposing its credential to the agent. Jira still names the missing
upstream CDH client. The branch now contains a native resolver, but no
successful request through a deployed supervisor has been recorded. An NVIDIA
provider response does not close this separate acceptance gate.

OpenShell issue [#6139](https://github.com/ai-openshell/openshell/issues/6139)
was checked on 2026-12-02. It is in Backlog with `state:triage-needed`, no
assignee and no linked pull request. Its body describes a design proposal.
Keep SAW's resolver as a local carry patch while the upstream path is reviewed.

Matan's [Trustee prerequisite PR #178](https://github.com/validatedpatterns-sandbox/secure-agent-workspace/pull/178)
merged into upstream main on 2026-12-01. This branch includes that merge.
The optional bootstrap stays disabled by default. Reuse the existing installed
Trustee and OSC owners. Do not install a second Trustee owner. The new OSC check
requires the Subscription's installed CSV to report Succeeded; a leftover CRD
alone does not pass. The native supervisor and guest acceptance gates remain.

OpenShell issue #6069 affects application egress after startup. The pinned
sandbox carry contains its auxv warm-up workaround. Qualify allowed and denied
egress plus telemetry on the actual guest kernel before provider use. The
current sandbox startup timeout has not been attributed to that application bug.
Upstream closed #6069 in [PR #6076](https://github.com/ai-openshell/openshell/pull/6076)
and released the fix in OpenShell v0.1.11. SAW still pins the custom 0.1.10
sandbox carry; qualify a compatible v0.1.11 image set before replacing it.

## Current integration

The confidential driver is now ported to the OpenShell 0.1.10 source selected
by PR #173. The port keeps dedicated supervisor VMs, workload VMs, and
registration-specific measured init-data. The gateway uses the default runtime.
The source lock records build inputs. Its qualification fields remain unset.

Ordinary workspaces retain PR #173's native credential bindings. Confidential
workspaces send public credential markers to OpenShell. Their supervisor fetches
the real keys from Trustee through CDH and keeps them in process memory.
The existing credential helper tests pass. This does not qualify live release.

Standard audit uses three RWO claims. Signed receipts remain an optional
configuration with a separate history claim. The confidential notebook harness
uses its content-addressed directory in the read-only gate volume. Startup
checks its digest. It does not add a subpath mount. Harnesses that require the
separate briefing mount remain rejected.

A fresh Azure lab has one ready peer-pod worker and an imported confidential
guest image. Trustee runs with verified HTTPS. The first credential-free guest reached
the Kata agent. Its measured policy
rejected the infrastructure container: the pinned generator emits containerd
metadata, while OpenShift sends CRI-O metadata and a different pause process.
The probe was removed and its Trustee approval was revoked. An explicit
CRI-O 1.34 / OCI 1.2.1 profile now passes executable offline checks against the
captured request and public fixtures. Those offline checks did not qualify a real workspace or provider credential
release. Later guest results are listed below.

The pinned [guest image handler](https://github.com/openshift/kata-containers/blob/b17f640901e87e620ab74db428e8e0883cb91b81/src/agent/src/storage/image_pull_handler.rs)
uses the signed, measured guest's embedded `/pause_bundle` for sandbox storage.
It does not fetch CRI-O's host pause image inside the guest. Application pulls
use `storage.source`. The CRI-O profile binds that source and its metadata to
the approved application image. It rejects a change between sandbox and
application storage paths.

The next probe passed infrastructure startup. Its application request was
rejected before execution because CRI-O added an unapproved host subscription
mount at `/run/secrets`. The profile now models the verified runtime marker,
bind flags, and fixed `NSS_SDB_USE_CACHE=no` value. It still rejects the host
subscription mount and conflicting environment entries.

For a dedicated confidential worker pool, the reviewed
[host-mount configuration](../deploy/confidential/bootstrap/crio-host-mounts.yaml)
creates an override with no optional subscription mounts. Review the pool
selector before applying it. This changes all Pods on that pool and can cause
a drain and reboot. Keep this step separate from workspace creation. Verify
the pool and Trustee are Ready before another credential-free test. Removing
the MachineConfig restores the vendor defaults and can cause another reboot.
Do not allow an opaque host directory to satisfy the guest launch policy.

The earlier results below are historical component tests. They do not establish
qualification of this new cluster or the OpenShell 0.1.10 image pairing.

## Storage lab results (2026-11-29)

The isolated Azure lab passed both a three-volume seed test and a fresh-VM
verification test. The volumes have separate work, trusted-gate and audit
roles. The non-root application verified the whole ext4 data-disk mounts.

The seed VM wrote fixed public markers. A distinct Pod and Azure VM then read
all markers before writing. The fresh test proved writable work, a fixed audit
append and EROFS from a gate write attempt. It also verified the gate's read-only
mount. All three roots retained the exact initialized ownership without another
metadata change. Independent Azure checks matched every approved disk and LUN.
Work and gate received different LUN assignments in the fresh VM; the protected
CSI response mapping preserved their correct roles.

The measured helper changes only a fresh whole-volume root at UID/GID 0 and
mode 0755 to GID 65534 and mode 2770. It verifies an exact initialized root
without mutation. Unknown metadata, ACLs, changed identities, extra disks and
duplicate LUNs fail closed. Its private mode-0600 socket accepts only a root
peer. No host mount, capability or API permission was added by this extension.
Host-initiated execution received an explicit policy denial in both runs.
No inference or web-search key was used.

The pinned generator rejects PVC-source readOnly and emits writable PVC mount
data. The shared adapter removes only the unsupported API field from generator
input and tightens the final gate OCI mount from the closed admitted Pod.
The actual Pod keeps its read-only PVC and mount controls. The measured CSI
requirement stays read-only. Executable policy tests reject a writable gate.
The affected Python check set has 178 passing cases. Native Linux Go tests pass.

The seed cleanup completed without force or runtime restart. Its Pod, VM,
runtime records and attachments are absent; all three public-data claims are
retained. Fresh-VM cleanup also completed. Trustee's baseline policy is restored.

An earlier single-disk discovery rejection remains unexplained. Startup
reliability is not qualified. Peer-pod termination-file contents did not appear
in host kubelet status, so that message transport is also unqualified. The
application result uses the exact measured command, exit 0 and CSI completion.
Stop on a new failure and collect evidence before another request.

These results qualify the isolated storage component tests. Production SAW
integration, trusted bundle initialization, a real supervisor's attested
provider release, NVIDIA chat, full lifecycle, regressions and two owners
remain pending. Signed receipts are separate. Confidential enrollment stays
blocked. Do not add the lab helpers to a real profile through a values change.

## Experimental peer-pod storage gates

The [isolated storage lab](../deploy/confidential/lab-storage/README.md) is not
part of production enrollment. Its approved Pod has two storage helpers and one
non-root test application. Normal SAW launch validation does not accept this
multi-container privileged shape. Do not use a lab StorageClass as a workspace
qualification marker.

Compile a lab policy from the server-admitted Pod and actual volume identities.
The adapter accepts only the pinned peer-pod resource conversion and known API
defaults. It keeps the exact VM sizing, image, command, mount and role authority.
The lab infra-container privilege context is explicit. The normal CRI-O adapter
continues to reject privileged runtime contexts.

Before releasing the scheduling gate, call the shared lab `launch_input` check.
It imports the production init-data annotation constant and validates the bounded
compressed payload against its verified hash. Reject wrong keys, aliases and
admission-time payload changes. Local OPA success, a Bound claim, an attachment
placeholder or a running guest is not proof of measured policy enforcement.
Verify the live guest's policy decision and the actual application mount.

Keep provider credentials out of these component tests. A full workspace still
requires qualified audit storage, workload startup, attested supervisor release,
normal lifecycle, isolation and the Make, GitOps and RHDH acceptance cases.

## Latest lab results (2026-11-26)

The worker recovered from stale runtime state. CRI-O and kubelet passed the
service checks. A credential-free default-runtime control started, exited with
code 0, and passed normal deletion. The foundation had fresh Synced and Healthy
results. No inference or web-search key was used.

A replay of the signed three-second confidential control still reported
Running. A bounded `GetGuestDetails` query identified guest agent 3.31.0 with
host runtime 3.25.0. `StatsContainer` reported zero application processes.
A diagnostic `WaitProcess` request returned exit code 0. That request consumes
the completed process record; it is not a normal lifecycle acceptance result.
Normal Pod deletion still timed out.

The installed host shim was inspected offline. Its `readProcessStream` returns
`(0, nil)` for an empty successful stream reply. The guest's newer EOF behavior
uses that reply. I/O copying can therefore continue after process exit, before
the shim reaches its process-wait call. Upstream
[fix 41e8acb](https://github.com/kata-containers/kata-containers/commit/41e8acbc5e77604fc5c55ecae97b53b90fc342bd)
converts the empty reply to `io.EOF`. Verify the installed fix or qualify a
compatible host and guest pair before another real workspace request. A
version string alone cannot prove that a vendor backport is present.

Red Hat supplies the host Kata runtime through the RHCOS extension. An OSC
Operator update alone does not establish that the host runtime changed. See
[the runtime update procedure](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_openshift_sandboxed_containers_on_bare-metal_servers/update-osc-cc-overview_metal-osc-update).
The current lab will use a vendor-fixed runtime only. Obtain a compatible
host and guest pair and the supported update and recovery procedure. Do not
substitute a locally built shim.

The OSC 1.13 source pinned at `b17f640` contains the empty-response check in
[`readProcessStream`](https://github.com/openshift/kata-containers/blob/b17f640901e87e620ab74db428e8e0883cb91b81/src/runtime/virtcontainers/kata_agent.go).
That source is not proof that the installed RHCOS host binary contains it.
The tested guest image also matches the installed OSC CSV operand. Check the
host and guest as a pair; do not replace the guest with an unverified image.

The [ARO compatibility table](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_confidential_containers_on_microsoft_azure_red_hat_openshift/cc-discover_aro-cc)
lists `4.21.24+` in its 4.21 column. A public OCP 4.21.24 release exists, but
neither its EOF repair nor its availability as an ARO upgrade was verified.
Check the actual host package before selecting a release as the repair.

The AMD64 [OCP 4.22.22 package list](https://amd64.ocp.releases.ci.openshift.org/releasetag/4.22.22?from=4.22.15)
includes `kata-containers-3.31.0-6.rhaos4.22.el9.x86_64`. Its
[official Red Hat source RPM](https://ftp.redhat.com/pub/redhat/linux/enterprise/9Base/en/RHOSE/SRPMS/kata-containers-3.31.0-6.rhaos4.22.el9.src.rpm)
contains the empty-response EOF conversion. The three vendor patches leave
that handler intact. The RPM was obtained over HTTPS. Its RPM signature has
not been independently verified. Use normal release signature verification,
then verify the installed shim and normal lifecycle after the update.

For ARO, `az aro get-versions` lists new-install targets. Existing-cluster
updates follow the OpenShift update graph and the cluster recommendation.
Use the [Microsoft ARO update procedure](https://learn.microsoft.com/en-us/azure/openshift/howto-upgrade)
and review the 4.22 boot image management setting before a minor update.

The replay also exposed an undefined `GetMetricsRequest` policy query. The
canonical CRI-O adapter now returns an explicit denial for this request. It
retains the existing denied access and avoids an internal policy-evaluation
error. The executable regression checks both a defined Boolean decision and
its denied value. Regenerate launch policies and their measured approvals
before deployment; this source change does not qualify the EOF path.

The temporary public resource and measurement approval were revoked. The
original Trustee policy and reference inputs were restored. Provider release,
confidential storage, normal lifecycle and the real NVIDIA workspace remain
unqualified. Keep enrollment blocked until these gates pass.

During the approved 4.22.22 update, the canary installed the expected vendor
Kata 3.31.0-6 host package. Its shim content digest matched the RPM metadata.
Offline disassembly confirmed the EOF conversion in the installed binary.
Native CRI-O metadata now uses OCI 1.3.0. The canonical policy adapter adds
`crio-1.35-oci-1.3.0-v1` alongside `crio-1.34-oci-1.2.1-v1`. Each profile binds
one exact OCI version and the observed pause image. Rebuild measured policies
with the matching profile before another guest test. The focused executable
policy, contract and packaging run passed 435 tests.

The signed three-second public control then passed normal confidential
lifecycle. The host reported exit code 0, and Kubernetes reported Succeeded.
Normal deletion removed the Pod and PeerPod. An independent Azure query
confirmed VM absence. The shim exited, and kubelet removed the stopped CRI
record after its configured six-minute container retention. No direct process
wait, forced removal, runtime restart, or provider credential was used.
The temporary Trustee resource and measurement approval were removed. The
loaded default-deny policy was restored. All 12 foundation Argo applications
were Synced and Healthy.

This result resolves the observed process-exit blocker for the tested vendor
host and guest pair. A later credential-free test also started the signed real
supervisor image and completed its version command with exit code 0 inside a
confidential VM. This verifies image startup, not the running supervisor
service or credential fetch. Guest volume transport, workload image startup,
supervisor credential release, and the NVIDIA workspace remain unqualified.
Keep the source-lock qualification fields unset until those gates pass.

## Latest lab results (2026-11-25)

The Validated Pattern foundation install completed. All 12 foundation Argo
applications reported Synced and Healthy. The user list remains empty. The
`kata-data-science` profile is present. No real workspace has been qualified.

The Vault KV v2 → External Secrets → KBS bridge passed a generated-value test
with verified Vault TLS and Kubernetes authentication. The test role could read
its exact Vault path. A foreign path returned HTTP 403. The resulting provider
Secret existed only in the Trustee namespace. KBS loaded the expected value.
This verifies the storage transfer, not release to an attested supervisor.

A later Vault value did not reach KBS automatically. The controlled reload
below passed with generated values: ESO acknowledged the refresh, a replacement
KBS Pod loaded the new value, and the deny-by-default resource policy stayed
unchanged. The test removed its Vault data, role, policy, service account,
ExternalSecret, SecretStore, and KBS membership. No NVIDIA key was used.
The full supervisor rotation remains unverified.

A later credential-free guest produced hardware evidence with a 32-byte nonce
and received a Trustee token. Its PCR08 claim matched the reference generated
by Veritas. Azure reported ConfidentialVM with vTPM enabled. The earlier
64-byte evidence request returned HTTP 500; the successful 32-byte request
isolates that diagnostic input issue. The probe's `/version` check returned 404.

Process exit remains unqualified. A signed small program slept for three
seconds and returned. On the same worker, the default runtime reported
Succeeded with exit code 0. The confidential runtime continued to report
Running. This also occurred with production stream restrictions and CloseStdin
allowed. It narrows the failure to the confidential runtime path; it does not
identify a specific failing component or prove that an upgrade will fix it.

A preceding larger application image failed during layer unpacking. Guest
volume transport and audit file ownership also remain unqualified. Keep real
enrollment blocked until these gates pass. All guest tests used public image
policy resources and no provider credentials. After the tests, the previous
Trustee approvals were restored. The diagnostic VMs were removed and their
absence was checked independently in Azure. The original orphaned runtime
records were cleared during maintenance on 2026-11-26. The later replay and
remaining lifecycle failure are recorded above.

## Deployment integration (2026-11-25)

The shared preflight now checks the approved platform and Trustee endpoint
instead of rejecting all confidential deployments. It accepts schema version 2
launch bundles. Schema version 1 remains available only for isolated artifact
and probe checks; deployment rejects it with `AttestationLaunchPolicyRequired`.
Missing qualifications, changed object identities or hashes, and dependency
failures still block deployment. A passing local fixture does not qualify a
live platform or authorize credential release.

The projector generates public init-data placements before the first
enrollment. It derives them from the reviewed launch policies and registration
identity. This removes the dependency on a publication that enrollment has not
yet created. Confidential enrollment uses 31 approval entries, including the
Trustee objects and public provider policy, with no external proxy approval.
Set `bootstrapEgress` on a confidential site for trusted control-plane access.
The ordinary container and Kata paths retain their native provider configuration.

GitOps and RHDH readers get `get` access to named public approval objects. They
receive no Trustee Secret permission. For RHDH sites supplied through
`portal.containerSitesSecretName`, list those exact public API paths in
`portal.attestationPreflightRefs`. These permissions do not approve the objects;
preflight still verifies their UIDs, hashes, qualification, and readiness.

RHDH mounts site settings at `/etc/saw-sites/container-sites.json` and passes
only that path through `SAW_CONTAINER_SITES_FILE`. Large launch policies do not
enter an environment value. Inline values use a ConfigMap; Secret-backed sites
keep their existing Secret. The loader checks size and JSON structure, reads
file updates again, and reports safe errors. It does not fall back to another
source after a file failure. The legacy environment interface remains available
for existing direct callers, but the charts use files.

Enrollment reads KbsConfig again after changing membership and waits for the
Trustee Deployment to include the exact resource input and finish its rollout.
Approval hashing excludes only validated SAW Secret input volumes and their
exact `secret-converter` mounts under `/tmp/kbs-secrets/`. It also normalizes
only the resource-policy and reference-values counters in Trustee's
`kbs.confidentialcontainers.org/configmap-versions` annotation. The mounted
ConfigMap names, UIDs and full data stay approved separately. All other rollout
counters, operator code, commands, security settings, non-SAW volumes and
repository mounts stay pinned.
This fixes first-registration approval invalidation. Shared resource-policy
and RVPS approval scope, complete supervisor rotation, guest storage access,
and live workspace qualification still require verification.

The charts package one canonical Python preflight, one attestation module,
and one shared Helm gate through source links. No provider keys are embedded
in these assets. Build and pin an updated runtime image before live enrollment;
old controller images do not contain these integration fixes.

## Isolated experimental peer-pod storage lab

An optional [storage lab](../deploy/confidential/lab-storage/README.md) tests a
separate Azure Disk CSI wrapper and StorageClass. It is not installed by the
SAW pattern. It stays disabled by default and has separate inactive and active
stages. The inactive stage verifies admission rules without scheduling CSI Pods.

Activation needs review of the privileged host plugin, its Azure credential
location and an owned shared Kata mount marker. Only one lab registration can
own that marker on a worker. A measured guest helper and real guest-token tests
are still required. Do not use this component for provider keys or production
data. It does not qualify storage, two owners on one worker, or vendor support.

## Storage gate (2026-11-25)

A live check of a reserved Azure File audit claim failed the file ownership
precondition in `saw_kubernetes.prepare_audit`. The check created an empty file
under the configured workspace UID, but the filesystem reported a different
owner. File flag reads succeeded. Setting the append-only flag was not tested.
The check removed its temporary file and Pod. It used the default runtime and
no provider credentials. It does not qualify confidential guest volume access.

That check used the older sealed-log helper. Current enrollment sets
`localAudit: true` when signed receipts are disabled. This default path writes
a best-effort local log and does not call `prepare_audit.py`. Do not require
its inode-sealing check for the default canary. Verify the actual configured
UID/GID access, log writes, read-only gate access, and guest persistence.
Signed receipts require their own separate qualification.

A Bound claim is insufficient for enrollment. Verify the CSI transport inside
the confidential guest, UID/GID mapping, gate mount modes, the configured audit behavior,
and persistence. Keep enrollment disabled until these checks pass.
Use dedicated storage configuration for workspace UID mapping; do not change
the shared default StorageClass to fix one owner.

The inspected [OSC 1.13 Azure CSI wrapper example](https://github.com/openshift/cloud-api-adaptor/blob/ab140f1932a6f369a422677f92bb4c47aee085f9/src/csi-wrapper/examples/azure/README.md)
targets AKS. It changes controller and node driver socket paths and adds
[root, privileged guest storage containers](https://github.com/openshift/cloud-api-adaptor/blob/ab140f1932a6f369a422677f92bb4c47aee085f9/src/csi-wrapper/examples/azure/file/nginx-kata-with-my-pvc-and-csi-wrapper.yaml).
It is not a drop-in configuration for managed OpenShift CSI drivers. Adding
such helpers changes the measured workspace boundary and requires review of
their pinned images, commands, mounts, privileges, and rollback. Do not enable
a driver flag or replace the guest policy and report storage as qualified.

## Latest verification (2026-11-24)

Credential-free Azure SNP image checks passed: a signed agent image ran,
an unsigned manifest was rejected by the guest's `sigstoreSigned` rule, and a
valid signed AMD64 manifest was rejected with a different public key. The same
canonical manifest ran after the correct key was restored. Trustee accepted
attestation and returned the public image policy in these cases. The events
expose rule rejection, not the verifier's inner error. An initial wrong-key
case resolved an unsigned cache alias and is excluded from the result.

The temporary public resource and measurement binding were removed. The
original default-deny policy is loaded, original KBS membership is preserved,
and no test Pods or PeerPods remain. No inference or web-search key was used. These
component checks used the public qualification guest policy. Restrictive
per-slot launch policies, the real NVIDIA workspace, and the complete
workspace matrix remain unqualified. Confidential enrollment stays disabled.

This operator reverts `rollout restart` annotations on its managed Deployment.
A resource update must reach the replacement Trustee Pod's init converter.
For the tests, recycling only that managed Pod loaded the new public policy;
the loaded file hash was checked before the next Pod started. Readiness alone
was insufficient. Do not expose resource contents during these checks.

AA and CDH use separate TLS clients. Generated init-data must set both
`token_configs.kbs.cert` in `aa.toml` and `kbc.kbs_cert` in `cdh.toml` to the
approved Trustee CA. Changing these settings changes the measured init-data.
Recompute and review reference values before a new enrollment.

The installed token exposes Azure SNP PCR08 at
`submods.cpu0["ear.veraison.annotated-evidence"]["az-snp-vtpm"].tpm.pcr08`.
Its `init_data` field in the same annotated evidence holds the verified PCR08
value, not the raw init-data SHA256. The token did not expose parsed
`policy_data.saw_identity`. Do not use a requested owner name or label as
attested identity.

### Administrator measurement binding

`scripts/trustee-resource-policy.py --approvals FILE` renders a default-deny KBS
resource policy. Run it through `uv run`. The input is a public JSON approval
record with `schemaVersion: 1` and a `bindings` list. Each binding has these
fields: `owner`, `registration`, `installation`, `slot`, `role`, `pcr08`,
`initdataSHA256`, `referenceSetSHA256`, `expiresAt`, and `resources`.

The administrator must derive PCR08 from verified platform inputs and the exact
approved init-data. The renderer checks format and consistency; it does not
prove measurement provenance or approve a release. Keep this approval review
separate from workspace-owner input. Use a distinct approved measurement for
each owner, registration, slot, and role. Duplicate measurements are rejected.

For the initial Azure SNP CPU path, the generated policy requires an exact PCR08
binding, matching verified `init_data`, affirmative measured-platform scores,
disabled debug and migration, and an unexpired approval. It compares the exact
KBS resource path array with `default/saw-<owner>-<registration>/<resource>`.
Supervisor bindings can permit named inference and web-search resources.
Workload bindings can permit only `image-policy`. Missing fields, other TEEs,
additional devices, foreign paths, and revoked bindings fail closed.

This is an administrator policy tool, not an enrollment integration. Review its
full policy before installation. It replaces a KBS resource policy and does not
merge rules for other applications. Revoke a registration by removing its
measurement bindings and reloading the policy.

A live synthetic-only probe passed its exact measurement check, retrieved its
own test resource, and received `PolicyDeny` for a foreign registration and the
legacy status path. This KBS version returns HTTP 401 with JSON `type` set to
its `PolicyDeny` URI. A generic 401 is not enough to prove policy isolation.
The test measurement and synthetic resources were removed after the run.
All 186 affected local tests passed, including 51 executable policy and
protocol cases.

Production credential release is not qualified. The current agent policy still
permits `CreateContainerRequest` broadly. Constrain the approved image, startup
command, and relevant container settings in the measured policy before using
provider keys. The synthetic result verifies the KBS measurement-to-resource
mapping; it does not complete the application launch boundary. Live changed-
measurement, debug-mode, and old-token revocation tests also remain open.

## Guest image-signature key format

The pinned OSC image-rs verifier reads `sigstoreSigned.keyData` as PEM bytes.
Use the public-key PEM text directly in the guest image policy. Host
containers/image tools use Base64-encoded PEM in this field; keep their policy
file separate. Do not copy a host policy into a Trustee resource unchanged.
The shared preflight rejects that encoding with `GuestImagePolicyKeyRejected`.
It also rejects private-key labels, malformed PEM, and simultaneous `keyData`
and `keyPath`. This is an encoding check. Registry verification and live guest
acceptance and rejection tests are still required.

## Guest image-signature artifact format

The pinned OSC image-rs verifier reads legacy Cosign Simple Signing artifacts
from the `sha256-<manifest-digest>.sig` tag. A successful default Cosign 3
verification can instead verify a newer bundle. That result does not prove
that the guest can find and verify the legacy signature.

For this pinned guest, publish and verify the legacy format explicitly. With
Cosign 3.1.4 and no Rekor entry, use the following flags. The deprecated
`--use-signing-config=false` and `--tlog-upload=false` flags remain required
for this legacy, offline signing path. Do not set `COSIGN_DOCKER_MEDIA_TYPES`;
Quay rejected the forced Docker media type for the Simple Signing layer.

```bash
cosign sign --key SIGNING_KEY --use-signing-config=false \
  --new-bundle-format=false --registry-referrers-mode=legacy \
  --tlog-upload=false IMAGE@sha256:DIGEST
cosign verify --key PUBLIC_KEY --new-bundle-format=false \
  --insecure-ignore-tlog=true IMAGE@sha256:DIGEST
skopeo inspect --raw docker://REPOSITORY:sha256-DIGEST.sig
```

The verification command checks the public-key signature and image claims. It
does not verify transparency-log inclusion. Cosign warns about this loss of
auditability. Use this only when the signature was intentionally created
without a log entry and the guest policy trusts the pinned public key.

Check that the signature manifest has a
`application/vnd.dev.cosign.simplesigning.v1+json` layer and the
`dev.cosignproject.cosign/signature` annotation. The tag check proves artifact
availability, not signature validity. Keep the public-key verification and
then test the pinned guest. `--registry-referrers-mode=legacy` alone does not
select the legacy bundle format in Cosign 3. The four confidential SAW
candidate images published on 2026-12-06 match their reviewed digests and pass
public-key checks. They remain unqualified: the source lock is blocked, and a
real guest launch with these signatures has not yet passed.

The credential-free CRI-O probe reached Trustee and passed Azure SNP
endorsement verification on 2026-11-25. Trustee released its public image
policy. Application launch then failed at the signature rule because only
the newer bundle existed. No provider key was used. The compatible artifact
was added without changing the approved image manifest or guest policy.
The corrected guest launch still requires a live retest. This result does
not qualify provider credential release or the complete workspace.

See the pinned [Cosign 3.1.4 signing options](https://github.com/sigstore/cosign/blob/v3.1.4/cmd/cosign/cli/options/sign.go)
and [image-rs Cosign verifier](https://github.com/openshift/confidential-containers-guest-components/blob/ba72d6d13db4bf66d21f407a90b62c8b890a7bb0/image-rs/src/signature/policy/cosign/mod.rs).

## Measured public bootstrap configuration

The confidential supervisor receives `SAW_CONFIDENTIAL_BOOTSTRAP_JSON`.
This value contains schema version 1, the public provider routing policy,
registration-specific KBS resource paths, and the public proxy CA file path.
It contains no provider credentials. The generated launch policy must pin the
complete JSON value. Duplicate values, the legacy file variable, a changed
bootstrap value, or wider environment rules fail validation.

The gateway driver passes this value directly to the supervisor Pod. The
confidential path no longer mounts a bootstrap ConfigMap into that Pod. A
separate immutable policy ConfigMap remains in the controller boundary for
comparison with the approved driver configuration. The credential proxy
parses its public policy once, fetches credentials from local CDH, and keeps
those credentials in memory. It has no file fallback in confidential mode.

This interface requires rebuilt gateway and supervisor images. Earlier lab
images use the file interface and are incompatible. Do not deploy a mixed pair.
The Go tests and chart contracts pass. The rebuilt gateway passed all nine
confidential driver tests on AMD64. Full workspace qualification remains open.

## Reserve storage before launch-policy generation

The measured policy needs the real namespace UID range and claim identities.
Do not generate it from preview IDs. Use the same public user values as Make,
with one Kata profile, `attestation.enabled: true`,
`automaticEnrollment.enabled: false`, the approved `kataRuntimeClass`, and
`stack.audit.values.storageClass` and `exchangeStorageClass`. No enrolled
intent is permitted at this stage. Keep provider key values out of this file.

```sh
export DEPLOYMENT_MODE=kata
export SAW_USERS_VALUES_FILE=/path/to/reviewed-public-values.yaml
export OPENSHELL_SAW_NAME=alice
export SAW_KUBE_CONTEXT=approved-cluster-context
make saw-prepare-confidential
make saw-prepare-confidential-apply
```

The first command reads the selected cluster and performs server admission dry
runs where the destination namespace exists. It reports `admissionPending` for
claims and policies whose namespace does not exist. It does not report full
admission success for these resources.

The apply command creates only the runtime and retained history namespaces,
default-deny NetworkPolicies, and the claims from the production audit chart.
Each new object gets a server dry run before creation. It starts no workload,
creates no credential object, reads no Secret, and makes no Trustee change.
It rejects foreign objects and changes to an existing claim. A repeat retains
the same object UIDs. The returned IDs and namespace ranges are public policy
inputs. Use `uv run scripts/confidential-prepare.py --output NEW_FILE` with the
same environment to save them. Add `--apply` only for the reservation step.

`StorageReserved` means the claims exist. It does not prove that claims are
Bound, that their CSI driver supports peer pods, or that a guest can mount them.
Qualify the selected storage transport before enabling enrollment. The command
checks the approved RuntimeClass identity and placement, storage-class
existence, ownership, permissions, and admission. It is not the full
confidential preflight. The enrollment and credential-release gates stay closed.

## Bounded diagnostic results

The measured policy denies `ReadStreamRequest`. Empty `oc logs` output does not
show whether a guest application ran. Keep this protection enabled. A
credential-free diagnostic image can write fixed status codes, booleans, and
public measurement hashes to its termination message. Never write a Trustee
token, TEE private key, raw credential response, or provider key there.

Set a diagnostic Pod's `activeDeadlineSeconds` to at most 300 seconds. The
shared input conversion accepts only an integer from 1 through 300. It removes
this Kubernetes lifecycle field only from generator input, because the pinned
generator rejects it. The deployed and enrolled Pod retains the deadline.
Guest launch permissions remain unchanged. A terminating Pod or an Azure VM
removal timeout is a failed lifecycle check, not successful completion.

## Preparing measured launch policies

`deploy/confidential/source-lock.yaml` pins the Red Hat tools image and the
Kata release rules and settings by revision and SHA256. Use these inputs;
do not enable the generator's unsupported-field suppression option.

Use the actual approved supervisor or workload Pod manifest, after admission
has resolved its nonzero UID. Keep this manifest as the deployment input.
Prepare a separate generator input with:

```sh
uv run --with pyyaml scripts/confidential-artifacts.py launch-input \
  --pod approved-pod.yaml --output generator-input.yaml
```

The conversion requires explicit `automountServiceAccountToken: false`, a
nonzero numeric UID, `runAsNonRoot: true`, and RuntimeDefault seccomp. It moves
inherited seccomp to container security contexts and removes only the redundant
nonroot flag and unsupported explicit automount field from generator input.
It rejects host namespaces, privileged containers, Secret environment imports,
and unsafe init containers. It also removes the stock Sandbox owner reference,
the exact `openshell.ai/bootstrap` scheduling gate, and `OnRootMismatch` volume
ownership handling from generator input. These API fields do not become guest
OCI fields. Numeric `fsGroup` remains, so additional groups stay constrained.
Other ownership shapes, scheduling gates, or volume ownership policies are
rejected. The conversion removes only an admission MCS label with the shape
`seLinuxOptions: {level: s0:c29,c19}` from generator input. The enrolled Pod
retains it. The pinned runtime clears host labels when guest SELinux is off,
and the locked agent rules require empty guest process and mount labels.
Custom SELinux user, role, type, or level shapes are rejected. Other unsupported fields remain for genpolicy to reject. The actual
deployment manifest is not modified.

The pinned generator models projected volumes as read-only shared mounts, but
its parser does not accept their `sources`. The conversion accepts only the
stock supervisor token: volume `sa-token`, mode `0440`, audience
`openshell-gateway`, path `token`, lifetime at most 3600 seconds, and one
read-only mount at `/var/run/secrets/openshell`. It retains the projected-volume
type for policy generation and keeps the full projection in the enrolled Pod.
It rejects other projections. This check does not measure the token contents;
the token provides gateway authentication and contains no provider credential.

Run the pinned genpolicy tool with the locked rules and settings, then validate
its raw output against the original Pod:

```sh
uv run --with pyyaml scripts/confidential-artifacts.py launch-policy \
  --pod approved-pod.yaml --policy generated-policy.rego \
  --output launch-template.rego
```

For the supported CRI-O format, provide an administrator-reviewed JSON file:

```json
{
  "name": "crio-1.34-oci-1.2.1-v1",
  "pauseImage": "registry.example.test/infra@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
```

Use the actual infrastructure image digest from the approved cluster release.
Add `--runtime-profile runtime-profile.json` to `launch-policy`. Include that
same object as `runtimeProfile` beside `pod` and `template` in each launch
bundle entry. The bundle digest enrolls this selection. Unknown profiles and
fields fail closed. Omit the flag only for the existing containerd format.

CRI-O can send a cold-cache pull reference or a warm-cache image configuration
ID in `io.kubernetes.cri-o.Image`. That field is a node cache hint. The profile
accepts the approved pull reference or the strict SHA256 cache-ID form. It
keeps `io.kubernetes.cri-o.ImageName` and guest `storage.source` bound to the
approved manifest digest. A cached ID cannot select different guest content.
Tests cover both cache forms and reject a changed pull source.

The canonical `crio_policy.py` validates native identity and guest-pull metadata,
then passes an equivalent request to the pinned vendor checks. It checks the
root infrastructure process separately. Application and supervisor processes
must remain nonroot with no privilege escalation. Host execution, policy
replacement, and diagnostic streams remain denied. Enrollment recovers the
original generator data, recompiles the complete template, and requires an
exact match. A change to the adapter or profile requires a new reviewed bundle.

The validator accepts only the exact locked rules code followed by JSON policy
data. It requires the Pod's image digest, command, namespace, UID, read-only-root
setting, and no-new-privileges flag to match. Exec, stream, and diagnostic
permissions must remain denied. A single measured SAW identity marker is added.
The commands write new private files and never print manifests or replace an
existing file. Generated mounts, environment, and all remaining policy data
still require administrator review against the actual Pod and image inputs.

A local generation check passed for the signed supervisor candidate. Normal OPA
compilation passed. Strict OPA lint rejects unused arguments in the upstream
rules; the rules were not edited to suppress that diagnostic. This result is
not a live launch qualification.

Attestation settings schema version 2 use `launchPolicies` instead of the
legacy `guestPolicy`. Map each `workspace/sandbox` slot to exactly two entries:
`supervisor` and `workload`. Each entry contains the original `pod` manifest
and its generated `template`. Set `policyDigest` to the canonical JSON SHA256
of the complete `launchPolicies` map. Both manifests and templates are enrolled.
The validator rechecks each template against its Pod and the locked generator
rules. Each supervisor must use the guest-local proxy wrapper. Init-data binds
the selected policy to its owner, registration, installation, slot, and role.
The placement contract rejects missing or extra slots and a changed RuntimeClass.

The original Pod manifest must come from the pinned driver and resolved site
configuration. The supervisor policy accepts only the driver's canonical
UUIDv4 runtime ID and its matching Pod-name annotations. It adds one fixed,
anchored environment rule after checking the locked generator rules. It
retains exact bootstrap JSON, namespace, image, command, and workspace identity.
The runtime ID does not grant Trustee access. Resource release uses the
enrolled registration measurement. Enrollment reverses and rechecks this
conversion, so broader patterns fail even if their digest is recomputed.

A driver-generated supervisor preview passed policy generation and validation.
Six executable Rego checks accepted a new UUID and rejected invalid IDs and
changed bootstrap JSON. These are offline checks.

The workload preview exposed two storage checks. The locked generator treats
PVC mounts as writable. The launch validator checks each PVC mount source,
destination and options, then narrows protected mounts to read-only. Enrollment
revalidates that narrowing. Strict supplemental groups and the stock low-port
sysctl must also match generated OCI values. The original Pod retains those
settings.

The pinned generator rejects `subPath` mounts. Confidential tool gates now
mount the full dedicated PVC read-only at `/sandbox/.saw/gate-volume` and
read the checked bundle from its `bundle/` directory. Audit exchange mounts
its full PVC read-write at `/sandbox/.saw/audit-volume` and uses `log/`.
The on-disk directories and atomic publication stay the same. The publisher
and compiler derive the path-bound bundle digest from one shared source.
Startup checks the mount roots and hashes only the nested approved bundle.
The gateway guard and admission policy restrict these fixed paths and modes.
Other workspace modes retain their existing subpath layout.

The actual driver rendered the workspace profile with its tool gate and with
optional harnesses disabled. The pinned generator and launch validator accepted
that Pod. Sixteen executable Rego cases checked mount modes, foreign sources,
user IDs, and denied exec and diagnostic requests. This preview used unenrolled
identities and test attestation inputs. It did not create a live workspace or
approve credential release. Optional harnesses still use subpaths and need a
compatible layout before confidential use. The input checker continues to
report `LaunchPolicySubPathUnsupported` for any remaining subpath; it never
removes one from generator input.

PR #173 adds shared ReadWriteMany storage provisioning, but its current compiler
still sets those subpaths. It does not resolve this generator incompatibility.
Its workspace Secret credential path also needs separate integration review
against the confidential Trustee-only release requirement.

The supervisor preview now encodes the exact compiled workspace command with
OpenShell's native `MainProcessConfig` encoder. The compiler checks that the
measured `OPENSHELL_MAIN_PROCESS_SPEC` matches the compiled command, TTY,
attachment mode, and workload image. A mismatch reports
`AttestationLaunchSpecMismatch`. Duplicate environment entries, duplicate JSON
fields, and Secret projections cannot replace this public launch value.
The native supervisor/workload pair passes schema-2 compilation and normal
OPA compilation. These checks use offline bindings and do not qualify release.
The compiler rejects optional confidential harnesses before plan publication
with `ConfidentialHarnessUnsupported` until their storage layout is supported.

The workload Pod and runtime mount paths still need live qualification. Do not
hand-edit a representative Pod and treat it as the live driver output. Schema version 1 remains available for
historical probes, but its broad launch policy does not qualify provider release.
The chart and preflight activation gates remain closed. Do not replace live
qualification with a manually asserted record or deploy a real provider key.

## Historical platform verification (2026-11-23)

At 2026-11-23T17:39:41Z, a read-only cluster check confirmed that the Kata
workers and Trustee components are ready. The Mac shell resolved the API host
for one read, then failed DNS lookups on follow-up reads. An approved read-only
API session succeeded. The `podman` CLI could not connect to its Linux socket
from this shell. Treat direct Mac API access as intermittent.

RuntimeClass `kata-remote` exists with handler `kata-remote` and selector
`node-role.kubernetes.io/kata-oc`. KataConfig `saw-confidential-kata` reports
`InProgress=False`. KbsConfig `saw-trustee-kbs-config` still lists only
`attestation-status`. The RVPS `reference_value` has no entries. The Trustee
deployment and operator Pods are Ready. No cluster resources changed during
this check.

The Pattern foundation is installed. All 10 Argo CD Applications checked in
`vp-gitops` report `Synced` and `Healthy`. `vault-backend` is `Valid`, the RHDH
OIDC ExternalSecret is Ready, and the RHDH bootstrap check passed. These checks
confirm the foundation only. The confidential feature branch is not deployed.

OSC and Trustee are ready for further qualification. All three Kata workers
report Ready. KataConfig `saw-confidential-kata` reports
`InProgress=False`. RuntimeClass `kata-remote` exists with handler
`kata-remote`, selector `node-role.kubernetes.io/kata-oc`, and overhead 250m
CPU and 120Mi memory. The Trustee deployment and operator Pods are Ready. The
Trustee KbsConfig still lists only `attestation-status`; no SAW credential
resource was added.

The read-only `make saw-init DEPLOYMENT_MODE=kata` check ran in the Pattern
container with Linux `uv`. It stopped before cluster checks because
`SAW_USERS_VALUES_FILE` is unset. The tracked `overrides/saw-users.yaml` has an
empty user list. The demo and CI files do not contain a live `containerSites`
approval or immutable registration identity. Do not use these files as live
approval. A complete, reviewed site values file is required to continue the
preflight. The check made no cluster changes, created no workspace, and read
no provider credentials. A cluster-independent regression run for the SAW
contract, portal, runtime, profile, Vault, and Make paths passed 576 tests in
the Linux container. This does not qualify attestation or secret release. The
confidential enrollment gate remains closed.

A credential-free PodVM probe on 2026-11-23 first showed the guest policy
rejecting `CopyFileRequest`. A second probe used the scoped shared-container
rule. It did not show that policy denial, but the Kata runtime logged
`CheckRequest timed out`, and the kubelet reported `CreateContainer failed:
create container timeout`. The container did not start. The cloud adaptor
deleted both probe VMs, including one retry created as pod deletion began. No
PeerPods or probe namespaces remain. A temporary `KataConfig.logLevel=debug`
update produced the same timeout and no guest-console lines. I restored
`logLevel=info`; all three Kata workers are Ready and the pool reports
`Updated=True`, `Degraded=False`. This does not verify attestation or Trustee
release.

A third credential-free PodVM probe on 2026-11-23 captured live worker and CAA
logs. At `2026-11-23T09:56:58Z`, CAA had assigned a VM IP, created the VXLAN
tunnel, and opened the guest TTRPC proxy. Kata failed its gRPC health check at
`09:57:28Z`. A kubelet retry failed at `09:59:35Z` because the agent connection
was not established. CRI-O reported a container-create timeout for both
attempts. CAA removed both VXLAN tunnels. The probe Pod, PeerPod, and namespace
were deleted. The captured logs contained no guest-console output. This
narrows the failure to guest boot or guest-agent transport after CAA set up the
tunnel, but does not identify which. Azure VM deletion was not independently
verified because this session had no Azure management login. The probe used no
credentials and returned no attestation evidence.

The first policy rejected all CopyFileRequest calls. A second policy allowed
the shared-container prefix but did not include the full Kata Agent defaults
or checks for .. traversal and unsafe symlink targets. A container-create
timeout followed. This evidence makes the incomplete policy a likely cause,
but it does not prove the root cause. The cluster has not run a probe with the
reviewed policy below.

Source update (2026-11-23): the reviewed policy is now stored at
deploy/confidential/kata-agent-policy.rego. The validator accepts only this
baseline and rejects changes that enable process exec, stream reads, guest
policy replacement, broad file copies, path traversal, or absolute symlinks.
The contract and affected chart tests pass: 292 tests. The Docker API is
unavailable in this shell, so the policy was not compiled with OPA. A new
read-only cluster check found all three Kata workers Ready, the approved
kata-remote RuntimeClass present, and no PeerPods. No PodVM or workspace was
created. Do not run another VM probe until the guest image and exact init-data
measurements are pinned and the RVPS reference values are approved.

Follow-up on 2026-11-23: existing shared Vault entries were copied inside the
Vault pod to owner-scoped paths for `hacohen`. The inference path is
`secret/data/hub/saw-hacohen/credentials/inference`. It contains the existing
inference key and model `nvidia/nemotron-3-super-120b-a12b`; the model's public
NVIDIA endpoint is `https://integrate.api.nvidia.com/v1`. No key value was
returned or used for an API call. The existing Brave path was left unchanged.
A mock, invalid Brave key is now the current value at
`secret/data/hub/saw-hacohen/credentials/web-search` (version 2). The shared
Brave source path remains unchanged. The draft values file disables web search
and does not reference the mock path. Use it only for a later secret-plumbing
test. Version 1 remains in Vault history. The temporary redundant mock path was
removed.

The shared preflight now accepts the approved `kata` and `kata-remote` handlers.
The `openshell.ai/sandbox-attachable=true` label is on the live `kata-remote`
class. Its observed placement digest is
`8e9def2db3b24635eca0de86999883a955f84585ee32bccde8a775e03e7aa1db`; owner
approval is still required. The draft is at
`local-docs/confidential-kata-hacohen-values.template.yaml`. It contains
placeholders and is not ready for `make saw-create`.

Trustee still has no SAW resource. Its live resource policy checks generic EAR
trust claims, not the SAW owner and registration. RVPS has no reference values.
Do not add even the mock resource until Trustee binds a verified SAW identity
to that resource and synthetic allow and deny cases pass. No workspace was
created. The confidential gate remains closed.

The 2026-11-22 platform details below are a historical snapshot. The 2026-11-23
checks above supersede their statements that Vault, External Secrets, and SAW
foundation services were absent.

The current Kata mode places the workload in Kata and leaves its supervisor on
the default runtime. The confidential design must place both Pods in confidential
VMs. The gateway stays on the default runtime. This design has not passed a live
workspace test.

## Implemented source components

Attestation logic has one source file:
`kubernetes-runtime/saw_kubernetes/attestation.py`. The `saw-users`,
`openshell-rhdh`, and `saw-portal-container` chart assets are relative symlinks
to that file. Edit the runtime source only. `make catalog` repairs missing or
incorrect links; its check mode rejects regular copies. Helm resolves the links
when rendering and writes regular files into chart packages, so packaged charts
do not require the repository checkout.


- `make saw-init` calls the existing read-only workspace preflight. It uses the
  same `SAW_USERS_VALUES_FILE`, `OPENSHELL_SAW_NAME`, and `DEPLOYMENT_MODE` inputs.
- Make, GitOps, and RHDH share confidential configuration and public-object
  checks. Each approval binds an object UID and its complete spec or data hash.
  The KBS attestation and resource policy ConfigMaps have separate references,
  so a policy edit invalidates the approval.
- Init-data generation uses supported `aa.toml`, `cdh.toml`, and `policy.rego`
  entries. deploy/confidential/kata-agent-policy.rego is the reviewed
  baseline, based on Red Hat's OSC 1.13 Azure guidance. It allows normal Kata
  Agent lifecycle requests, including CreateContainerRequest and
  CreateSandboxRequest. It denies ExecProcessRequest, ReadStreamRequest,
  SetPolicyRequest, and CopyFileRequest by default. Its copy rule allows only
  the Kata shared-container path, rejects .. traversal, and accepts symlinks
  only when their targets are relative and traversal-free. attestation.py
  accepts only this exact policy template with one
  policy_data.saw_identity: __SAW_IDENTITY_JSON__ marker. Init-data generation
  replaces that marker with the installation, owner, registration, slot, and
  role identity. A policy change alters the init-data and approval digests.
  The previous timeout remains unexplained until a credential-free live probe
  boots with this reviewed policy. The probe must not include provider
  credentials, and it does not qualify attestation or Trustee release.
  Trustee parses Kata `policy_data` from init-data only after it verifies the
  measured init-data. This creates a candidate verified identity claim. The
  deployed Red Hat Trustee claim shape and KBS policy path still need live
  qualification.
- The proxy can fetch JSON credential resources from the guest-local CDH REST
  API. Provider material and its private interception CA stay in process memory.
  The public CA file contains no private key. Startup has a 300-second deadline.
  A denial stops startup. OAuth refresh is rejected in this initial path.
- The supervisor wrapper requires the guest-local proxy. It rejects external
  proxy bypasses and never falls back to Kubernetes provider Secrets.
- The Trustee resource renderer emits only Vault references. External Secrets
  assembles credential resource JSON in the Trustee namespace. The referenced
  `ClusterSecretStore` must use a Vault policy scoped to the owner path.
- The generated confidential RHDH form omits credential fields and requests
  only the approved owner Vault references. The portal checks KV v2 metadata
  before registration. Its Vault role can create and update KV data and read or
  delete metadata; it cannot read KV data. The form is disabled by default and
  the confidential deployment gate remains closed.
- Trustee approval hashes cover stable KbsConfig settings and exclude the
  mutable `kbsSecretResources` list. Enrollment checks that its own
  `saw-<owner>-<registration>` ExternalSecret is Ready, then adds its name to
  `kbsSecretResources` with a resourceVersion-checked patch. The patch preserves
  all other resource names. The enrolled controller also rechecks the named
  public Trustee objects and resource membership on each reconcile. Its
  permissions use GET-only Roles in the referenced namespaces. GitOps creates
  the ExternalSecret; enrollment updates KbsConfig after the Secret is ready.
- Confidential enrollments carry the approved settings and owner, registration,
  and installation identity into the controller configuration. The compiler
  emits schema-version 2 placement contracts with separate measured init-data
  for each supervisor and workload slot. The controller recomputes that
  contract from the enrolled settings before it can proceed.

The KBS preflight now sends a TLS-verified empty authentication request to
the approved `/kbs/v0/auth` endpoint. It follows no redirects, sends no token,
and reports fixed failure codes. HTTP 400 or 401 proves only that the approved
endpoint answered; it does not prove attestation or resource release. Tests
cover accepted responses, rejected responses, and transport failures.

The shared gate returns `AttestationIntegrationUnavailable` even after its
platform checks pass. Helm also rejects an enabled confidential site. These
controls prevent a partial configuration from using the existing external proxy
or provider Secret path. They are not a completed confidential deployment.

## Platform and dependency preparation

To render init-data locally, use:

```bash
uv run --locked python scripts/confidential-artifacts.py initdata \
  --values /path/to/public-user-values.yaml --owner alice \
  --registration 0123456789abcdef \
  --installation 11111111-1111-4111-8111-111111111111 \
  --slot default/notebook --role supervisor
```

To render the ESO bridge, provide a public values file with the approved
`credentialReferences` for the owner and selected profile. The values contain
Vault paths only, never credential data:

```yaml
containerSites:
  alice:
    credentialReferences:
      data-science:
        inference: secret/data/hub/saw-alice/credentials/inference
        web-search: secret/data/hub/saw-alice/credentials/web-search
```

Then run:

```bash
uv run --locked python scripts/confidential-artifacts.py trustee-resources \
  --values /path/to/public-user-values.yaml --owner alice \
  --registration 0123456789abcdef --profile data-science \
  --secret-store trustee-vault
```

These commands do not apply objects, register KBS resources, approve
measurements, or fetch credentials.

The `deploy/confidential` directory contains operator subscriptions, an OpenShell
source patch, a supervisor image recipe, and the source inventory. The operator
manifest starts from OSC 1.13.1 and Trustee 1.2.1 with manual InstallPlan approval.
A Subscription's `startingCSV` does not pin future upgrades. Review each resolved
InstallPlan and record the installed versions before qualification.

For a cluster where the Trustee operator is already installed, the reviewed
bootstrap command is:

```bash
bash scripts/install-confidential-trustee.sh
```

The script refuses to replace its named Secrets, TrusteeConfig, or local
certificate. It creates self-signed TLS certificates for a lab setup. Use
approved certificates and a rotation procedure before production use.

On 2026-11-22, the Azure test cluster had the OSC 1.13.1 and Trustee 1.2.1
operator CSVs in `Succeeded`. A Restricted `TrusteeConfig` named `saw-trustee`
is now installed in `trustee-operator-system`. The Trustee deployment has one
available replica. Its KBS route presents the generated certificate, and a
client verified that certificate. A request with an empty attestation payload
reached KBS and received HTTP 401. This checks TLS and route reachability only;
it does not prove attestation or resource release.

The Trustee operator generated a `KbsConfig` and its default policy
ConfigMaps. The generated resource policy has `default allow = false`, but it
does not bind a verified SAW identity to a resource. The KbsConfig has only the
operator's `attestation-status` resource. No SAW credential resource was added.
The default reference values are not SAW image measurements. Do not add
credentials until the workspace-specific resource policy and verified
measurements are in place. The public KBS trust certificate is saved at
`local-docs/trustee-server-ca.crt`; the private TLS keys exist only in
Kubernetes Secrets and the installer’s temporary directory.

KataConfig `saw-confidential-kata` created the Azure PodVM image successfully.
The first configuration used `checkNodeEligibility: true`, but the Kata pool
had zero workers. Azure peer pods do not need host KVM hardware. The
reproducible Azure peer-pod configuration is in
`deploy/confidential/kataconfig.yaml`; it disables host eligibility filtering
and enables peer pods. After this approved change, all three workers entered
the Kata pool. At `2026-11-22T14:24:07Z`, a read-only check confirmed that all
three Kata workers were Ready, KataConfig had completed on all three nodes, and
RuntimeClass `kata-remote` existed with UID
`ee28c9d7-9eb2-4eca-96e2-01de7c9d2758`, handler `kata-remote`, selector
`node-role.kubernetes.io/kata-oc`, and overhead 250m CPU and 120Mi memory.
Trustee KBS and operator Pods were Running and Ready. The External Secrets API
was absent, and the `vault` and `saw-portal` namespaces had no Pods. A follow-up
API check from this Mac failed at about `2026-11-22T14:25Z` because the API
hostname did not resolve. The 14:24 values were the latest verified state on
2026-11-22. See the 2026-11-23 platform check above for the current foundation
status.

A separate job created the dedicated peer-pod network and verified both VNet
peering links. The worker subnet remains unchanged. The confidential feature
gate and Azure peer-pod ConfigMap are applied with `DISABLECVM=false`; `INITDATA`
remains unset until policy review. OSC's Azure identity path is not verified,
and no peer VM has been allocated. Guest DNS, image pulls, Trustee access,
worker communication, and return traffic remain unverified. Both deployment
probe Jobs and ConfigMaps were removed. SAW foundation services and confidential
workspace enrollment remain incomplete.

The OpenShell patch targets the revision in `source-lock.yaml`. It adds
administrator-owned confidential placement for both supervisor and workload
Pods. Each placement binds a RuntimeClass and measured init-data. Supervisor
entries also bind a read-only per-slot configuration ConfigMap. The ODH source
checkout matches the pinned revision. Its complete diff matches the saved patch,
and the reverse-apply check passed. The Kubernetes driver library tests passed:
287 passed, 0 failed, and 1 loopback telemetry test was skipped because this
environment denies local socket binding. Rust formatting passed. These checks
do not qualify the Linux gateway image, supervisor image, image signature,
attestation, or guest path. Build and sign the deployment images before using
the patch on the cluster.

The public ConfigMap is intended to contain `policy.json` and a per-supervisor
JSON file with this shape:

```json
{
  "policy": "/etc/saw-confidential/policy.json",
  "publicCAFile": "/run/openshell/saw-proxy-ca.pem",
  "resources": {
    "inference": "default/saw-alice-0123456789abcdef/inference"
  }
}
```

Build the patched gateway through OpenShell's normal release procedure. Build a
supervisor image with `supervisor.Containerfile`, supplying digest-pinned
`GO_BUILDER_IMAGE` and `SUPERVISOR_IMAGE` build arguments. Sign both images and
record the resulting digests. The source patch alone does not change any deployed
image. Admission and measured guest policy must constrain the command, environment,
public ConfigMap contents, images, and both role-specific init-data annotations.
Do not enable the path before those controls pass positive and negative tests.

## Azure administrator handoff

The peer-pod VNet and subnet are deployed at `192.168.240.0/24` with a Standard
NAT gateway, the existing NSG, and connected peering to the cluster VNet. This
does not prove peer VM traffic. The remaining platform work is to qualify the
OSC Azure identity and role assignments, outbound access, image-gallery access,
and confidential VM allocation. Prefer an approved DCasv5 SEV-SNP size for the
first canary. Use `kata-remote` and `DISABLECVM=false`. Host worker VMs do not
need nested virtualization for peer pods.

Once the image build and worker rollout complete, verify the supported guest
image and measured boot references. Keep all workloads blocked until the Trustee
policy, Azure identity path, and measured init-data pass synthetic tests. Install
the SAW foundation through the README Validated Pattern procedure. Keep all users absent until the
synthetic Trustee test passes.

## Credential release and the remaining integration

Vault remains the source of truth. First check whether the installed Red Hat
Trustee build supports the actual Vault engine, authentication method, and TLS
configuration. The upstream Vault backend alone does not prove that compatibility.
Use the namespaced External Secrets bridge if the installed build is incompatible.

For the bridge, the target Secret name is `saw-<owner>-<registration>`. Its
`inference`, `web-search`, and public `image-policy` keys become KBS resource tags.
Append only that Secret to `KbsConfig.spec.kbsSecretResources`, using a
resourceVersion check and preserving all unrelated entries. Reload KBS through
the installed operator's supported procedure.

The remaining work is required before removing the deployment guard:

1. Verify the installed Trustee token and evidence claim shapes. Confirm the
   parsed `agent_policy_claims.saw_identity` is present only for init-data that
   Trustee matched to hardware evidence. Bind it to one installation, owner,
   registration, slot, and role. Reject debug guests and unapproved measurements.
2. Generate deny-by-default attestation and resource policies. Only approved
   supervisor measurements may fetch provider credentials. Workloads may fetch
   the public image policy but cannot fetch credentials. Test cross-owner,
   cross-registration, and workload-to-supervisor denial.
3. The source now carries and verifies the confidential boundary. Validate it
   against the installed Red Hat Trustee objects and confirm that the approved
   object schemas match the live API.
4. Compose the patched gateway settings and both Pod annotations from the same
   enrolled data. Replace the external proxy and provider ExternalSecrets for
   this path. Update admission and network rules for confidential supervisors.
5. Qualify the generated confidential RHDH form and reference-only handler.
   The form omits key values. The portal checks only Vault metadata and stores
   approved references in the registry. Keep the form disabled until the full
   attestation, Trustee resource policy, and no-secret-isolation tests pass.
6. Publish reference values from verified build and platform provenance. Do not
   approve a new reference from an observed failed report without review.
7. Revoke resource access before deletion. Remove only that registration's KBS
   membership, ESO target, and Vault material. Test rotation with a controlled
   supervisor restart and a fresh fetch.

Provider plaintext may exist in Vault and, with the approved bridge, in the
Trustee namespace's Kubernetes Secret. Cluster administrators remain trusted in
this initial model. No provider Secret may exist in a workspace, controller, or
portal request namespace for the confidential path.

## Administrator-controlled credential rotation

Use this workflow only for an enrolled confidential RHDH registration that
already supports managed stop/start (`lifecycleVersion: 1`). Its existing model
and audit gates still apply. A fixed-model registration without that lifecycle
fails with `RotationManagedLifecycleRequired`. This command does not upgrade
its lifecycle or relax an audit requirement.

1. Update the credential through the approved Vault administration procedure.
   Do not put its value in Make arguments, manifests, or a shell command line.
2. Set these public selectors for the current registration:

   ```bash
   export SAW_CONTEXT='<kubeconfig-context>'
   export OPENSHELL_SAW_NAME='<owner>'
   export SAW_REGISTRATION='<16-hex-registration>'
   export SAW_TRUSTEE_SECRET_STORE='<trustee-scoped-store>'
   make saw-rotation-plan
   ```

3. Review the plan. Then run `make saw-rotate-confidential` during an approved
   maintenance window. A single-replica Trustee briefly stops accepting new
   attestations. The affected registration's supervisor and workload Pods also
   restart. Existing PVC data remains in place.

The command reads enrolled public configuration and the approved boundary.
It checks the RuntimeClass UID and placement digest, the measured supervisor
image and init-data, the Trustee identity, and the exact Vault resource scope.
It checks write permissions before changing resources. It never reads a
Kubernetes Secret or a Vault value. Its SecretStore must be restricted to the
Trustee namespace and use verified TLS with Vault KV v2 and Kubernetes auth.

A shared `saw-credential-rotation` Lease serializes these commands. A process
crash leaves the lock held. An administrator must confirm that no maintenance
command is active before clearing it. The workflow never takes over a held
lock automatically. The command forces an ESO refresh and waits for the exact metadata acknowledgement used by
ESO 1.3. An unknown acknowledgement format fails before Trustee is restarted.
It then evicts only the approved Trustee operand Pod. The eviction has UID and
resourceVersion preconditions and respects PodDisruptionBudgets. It does not
change the approved Deployment or policy. Multi-replica Trustee is rejected
until that topology has been qualified.

After Trustee is Ready, the command changes the selected portal source entry
to Stopped, waits for the controller barrier, then changes it to Running. It
waits for a complete set of new supervisor Pod UIDs under the same measured
placement. OpenShell requires this fresh sandbox generation when a dedicated
supervisor is replaced. The workflow keeps the gateway running.

The default timeout is 900 seconds. The CLI accepts `--timeout` from 60 to
1800 seconds. Any error stops the sequence with a fixed reason. A failed start
can leave the selected registration Stopped. Collect status before recovery;
do not bypass its enrollment or use a provider Secret as fallback. A killed
command can leave the maintenance Lease held. An administrator must verify
that no rotation command remains active before releasing that stale lock.

`RotationComplete` confirms the controlled restart and Pod placement. Verify
a fresh owner inference request separately. Provider-side key revocation and
release-denial tests remain separate acceptance checks.

## Verification sequence

| Check | Required result |
| --- | --- |
| Synthetic credential | Attested supervisor receives its own resource |
| Changed boot or init-data measurements | Release denied |
| Debug guest, host exec, guest-policy replacement | Denied |
| Foreign owner, old registration, workload role | Credential release denied |
| Both profile slots | Supervisor and workload Pods use confidential VMs |
| Guest evidence | Produced by the guest startup path, without enabling host exec |
| Owner chat and tools | Allowed operations work; denied tools and egress fail |
| Isolation | Provider keys absent from workspace Secrets, request objects, logs, and manifests |
| Lifecycle | Persistence, restart, stop/start, rotation, and deletion pass |
| Entry paths | Make, GitOps, and RHDH pass |
| Regression | Plain container and Kata pass; two owners remain isolated |

Stop after the first failure. Preserve the registration and collect safe evidence
before another request. AWS qualification follows the Azure acceptance run.

## References

- [Red Hat confidential containers on Azure](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_confidential_containers_on_microsoft_azure/configure-cc-overview_azure-cc)
- [Red Hat Trustee configuration on Azure](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_red_hat_build_of_trustee_for_workloads_running_on_microsoft_azure/configure-trustee-overview_azure-trustee)
- [Red Hat KB 7149016](https://access.redhat.com/kb/7149016): Trustee Secret resources and CDH delivery. Its KServe/model-serving installation steps do not apply to SAW.
- [Trustee KBS protocol](https://github.com/confidential-containers/trustee/blob/main/kbs/docs/kbs_attestation_protocol.md): KBS authenticates an attester before it releases encrypted resources.
- [Guest component REST API](https://github.com/confidential-containers/guest-components/blob/main/api-server-rest/README.md)
- [Trustee attestation token](https://github.com/confidential-containers/trustee/blob/main/attestation-service/docs/attestation_token.md): parsed `agent_policy_claims` are emitted only when the supplied init-data plaintext is bound to hardware evidence. The installed Red Hat build must still be checked.

## Init-data encoding

The Kata init-data annotation uses gzip-compressed TOML encoded as Base64. The
reported `sha256` is the hash of the uncompressed TOML. Keep this distinction:
OSC uses the TOML hash when it derives PCR 8, and it uses the compressed form in
the Pod annotation. See the [Red Hat OSC 1.13 Azure Red Hat OpenShift guide](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_confidential_containers_on_microsoft_azure_red_hat_openshift/configure-cc-overview_aro-cc).

The 2026-11-23 runtime smoke Pod reached `Running` with `kata-remote`. This
confirmed the peer-pod runtime launch only. A separate Trustee status probe did
not start its container and did not return an attestation result. Do not count
that probe as confidential-workspace qualification.

## Matched image and init-data probe (2026-11-23)

A credential-free UBI 9 baseline Pod without init-data reached `Running` and
`Ready` on worker `coco-azure-d5ft7-worker-eastus3-wzsl6` with RuntimeClass
`kata-remote`. Its resolved image digest was
`sha256:08d4c70f1baf6537a0728656cf7942d561e74a35916509d205b6519861266352`.

A second Pod used the same image digest, worker, and RuntimeClass with the
existing restrictive init-data annotation. CAA created a peer VM and tunnel,
and reported the TCP agent proxy ready on port 15150. CRI-O then reported
`CheckRequest timed out` and `CreateContainer failed: create container timeout`
at `2026-11-23T10:17:08Z`. The sandbox and container did not start. Kubelet
retried, and CAA started another peer VM at `2026-11-23T10:18:59Z`.

I deleted the temporary namespace to stop the retries. The namespace and
PeerPod object are gone, and the two node-debug Pods used for log capture were
removed. CAA did not report successful deletion of the second Azure VM by
`2026-11-23T10:21:29Z`; Azure-side cleanup remains unverified because no Azure
management login is available in this session. Do not start another VM probe
until cleanup is verified.

This matched test shows that `kata-remote` and the guest image start without
init-data. The failure occurs after the init-data case opens its network path,
but before the Kata Agent answers its health check. The init-data or guest boot
path remains the leading area to diagnose. No attestation report, Trustee
release, or SAW workspace was tested. Capture guest serial/console output and
verify Azure VM cleanup before another attempt.

## Init-data correction and current stop point (2026-11-23)

The API version endpoint reports Kubernetes `v1.35.9`. Later CAA logs confirmed
that the probe VMs were deleted. The probe namespaces and PeerPod objects are
also gone.

Review of the generator found that `aa.toml` placed the certificate under the
Attestation Agent token settings and omitted the `coco_as` URL. Red Hat's Azure
init-data example puts both `coco_as.url` and `kbs.url` in `aa.toml`; it puts
the certificate in `cdh.toml` as `kbs_cert`. The generator and its three chart
copies now follow this structure. The initial cluster-independent contract
suite passed 69 tests. The suite now also covers Trustee RVPS format validation;
it passed 79 tests on 2026-11-23.

This source correction has not been tested on a live peer pod. Do not retry
until platform qualification is complete. `deploy/confidential/source-lock.yaml`
still has no qualified guest image or reference set, and the live Trustee RVPS
ConfigMap contains no usable reference values. Generate and approve measurements
from the pinned guest image and exact init-data before another attestation test.
See the [Red Hat OSC 1.13 Azure init-data guide](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_confidential_containers_on_microsoft_azure/configure-cc-overview_azure-cc).

The pinned `coco-tools` image was inspected locally. Its Veritas command writes
Trustee BoT 1.2 data under the ConfigMap key `reference_value`. The value is a
JSON object keyed by TEE-prefixed PCR name. Each map value is base64-encoded
JSON with `name`, `expiration`, and `value` fields. The shared preflight now
validates this format, checks the Azure `snp_pcr03`, `snp_pcr08`,
`snp_pcr09`, `snp_pcr11`, and `snp_pcr12` entries, rejects expired values,
and compares the SHA-256 digest of the canonical JSON map (sorted keys,
compact separators) with the approved `referenceSet`.
The `referenceValues` object approval still pins the ConfigMap UID and complete
data content.

No measurements were added to Trustee. The pinned `coco-tools` image used an
old default Rekor hostname, which returned `NXDOMAIN`. Current Veritas source
lists a replacement Red Hat endpoint in its
[Rekor configuration](https://github.com/confidential-devhub/veritas/blob/main/src/veritas/container.py).
I passed that endpoint with `--rekor-url` and `--rekor-pub-key-url`. Cosign
then verified the image signature. Veritas resolved OSC image tag `1.13.1` to
`sha256:cd0bbdc464dfe0060b33a07474f30ed093a6efc839ba910a44915ef9f55b195b` and
generated `snp_pcr03`, `snp_pcr09`, `snp_pcr11`, and `snp_pcr12`.

The partial output is in
`local-docs/kata-confidential-veritas-azure-snp-1.13.1.partial.yaml`. It does
not contain `snp_pcr08`, which Veritas computes from init-data. The exact
approved SAW init-data is not available yet. Do not apply this partial file.
No cluster resources changed. The full reference set remains blocked until
Veritas measures the exact init-data for the approved SAW registration and
roles. Do not use test measurements or measurements from an untrusted probe
Pod as RVPS references.

## OPA policy validation and live gate (2026-11-24)

The reviewed Kata Agent policy now passes `opa check --strict` with OPA v1.22.4.
Nine OPA tests pass through `make saw-test-kata-policy`. They check normal
container lifecycle requests, denied process execution, denied stream reads,
denied policy replacement, allowed shared-container copies, rejected copies
outside the shared path, path traversal, and absolute symlink targets. Tests
use a synthetic SAW identity. The OPA binary and generated policy copy stayed
under `/private/tmp`.

Read-only checks on the Azure cluster confirm that `kata-remote` still uses
handler `kata-remote` and selector `node-role.kubernetes.io/kata-oc`, and the
KataConfig reports `InProgress=False`. No PeerPods exist. The Trustee RVPS
reference ConfigMap contains zero entries. The `qualified` gateway image,
supervisor image, guest image, and reference set in
`deploy/confidential/source-lock.yaml` remain unset. No cluster resource
changed during these checks.

This confirms local policy syntax and the listed policy decisions only. It does
not verify init-data parsing, guest boot, attestation, or Trustee release. Do
not launch another PodVM until the pinned guest inputs and exact approved
init-data have a reviewed reference set in RVPS. The next step is to produce
and review those measured build artifacts. The confidential deployment gate
stays closed.

## Local supervisor candidate (2026-11-24)

The supervisor build script now defaults to `PLATFORM=linux/amd64` and accepts
only Linux AMD64 or ARM64 targets. It passes the selected platform to Podman.
This prevents the ARM64 build host from selecting the wrong output architecture.

The local candidate `localhost/saw-confidential-supervisor:f2968dd` built with
the pinned supervisor base in `source-lock.yaml` and the Go builder
`docker.io/library/golang@sha256:d2d2bc1c84f7e60d7d2438a3836ae7d0c847f4888464e7ec9ba3a1339a1ee804`.
Podman reports Linux AMD64 and local manifest digest
`sha256:34d579d6eafe4c790839a5b33e9703f96d594f0f39f3ee43dbdfa57f2bb15d64`.
The supervisor starts with `--help`. The packaged proxy's `supervise` command
exits with `AttestationConfigurationRejected` when its public configuration is
absent. Both checks used a read-only filesystem, no network, and no credentials.
The base supervisor records source revision
`71b5bdbf4222b593e397609821726abaa229fa9d`; the patched driver targets the
separate OpenShell revision in `source-lock.yaml`. Their integration is untested.

This candidate exists only in the local Podman store. It has not been pushed,
signed, or qualified. Do not put its digest in the qualified source-lock fields.
At this checkpoint, the patched gateway image still needed a Linux build.
Its documented Konflux build needs Hermeto and Linux RPM tools; Hermeto was
absent from the Mac shell. A separate local gateway build completed later;
see the 2026-12-06 build record below.

A read-only cluster check found the Azure gallery image version ending in
`1104433989.0.1`, VM size `Standard_DC2as_v5`, and `DISABLECVM=false` in
`peer-pods-cm`. These are configuration observations, not attestation evidence.
No cluster resources changed. The next gates are a patched gateway build,
reviewed image signatures, and approved guest and exact init-data measurements.

## Kata canary profile

The `kata-data-science` catalog profile provides one default OpenClaw notebook
with NVIDIA inference. It does not request a web-search credential. It defines
workspace content only; the confidential RHDH template selects Kata separately.
The confidential form selects this profile by default.
For CoCo Peer Pods, select deployment mode `kata` and this profile. The
owner's reviewed site must pin the live `kata-remote` RuntimeClass by name, UID,
and placement digest. The default `saw-kata` class is not the CoCo runtime.
Choosing `kata-data-science` alone does not select a confidential runtime or
approve an owner. The ordinary RHDH form lists the profile, but the confidential
form stays disabled until the guest and Trustee release gates pass.
The profile does not qualify its image or prove confidential execution. Keep
workspace creation blocked until the approved site values, measured init-data,
Trustee resource policy, and live boot checks pass.

### Pod replacement dependency

The three-volume lab policy binds the actual Pod UID, the resolved helper
and wrapper environment, and all three kubelet mount paths. A replacement Pod
requires a fresh policy. Four executable regression cases verify rejection
of the old policy and generator output, and a changed policy digest after
regeneration. The targeted storage set has 182 passing checks.

OpenShell currently places fixed init-data on the Sandbox template before the
actual Pod exists. The bootstrap scheduling gate does not generate new storage
policy or approve its measurement in Trustee. Integration needs a two-phase
launch that reserves the Pod, validates its exact storage bindings, generates
and verifies its policy measurement, obtains the registration-specific Trustee
approval, and then releases the gate. Replacement must also revoke the obsolete
instance. The launch authorizer and its approval scope need review before this
mechanism can enter enrollment. The real SAW workspace test remains pending.

### Experimental administrator launch command

Run local commands through `uv run --locked python scripts/saw-confidential-launch.py`.
The command has four explicit operations. It requires `--context`, `--namespace`,
`--pod` and `--boundary-sha256` for every operation. The boundary digest comes
from the administrator-reviewed enrollment input.

1. `reserve --manifest <rendered-pod.yaml>` creates the reviewed Pod after a
   server dry-run. Its manifest must include the scheduling gate
   `saw.redhat.com/confidential-launch`. A diagnostic canary can set an
   `activeDeadlineSeconds` value from 1 to 300. Long-running workspace Pods
   omit that field. An existing `openshell.ai/bootstrap` gate is permitted.
   The command returns the actual Pod UID and admitted Pod digest. A name
   collision fails. It does not adopt or replace an existing Pod.
2. Generate and verify the exact policy and guest reference values from the
   admitted reservation. Include its actual UID and protected storage bindings.
   `stage --initdata-annotation <annotation.txt> --pod-uid <uid>
   --pod-sha256 <digest>` attaches the generated base64 init-data annotation.
   Both gates stay in place. Server dry-run and UID/resourceVersion tests
   protect the exact reserved object. The output is the request to review.
3. Complete reference-value verification, update the registration-specific
   Trustee approval, verify loaded policy hashes, and revoke the obsolete
   instance. These are administrator actions. Capture the final request with
   `capture` after all admitted inputs are final.
4. `release --approval <approval.json> --approved-sha256 <digest>` verifies the
   administrator receipt and live public references. It runs a server dry-run,
   checks again, then removes only the confidential launch gate with an atomic
   JSON Patch. The OpenShell bootstrap gate has its own existing lifecycle.

The receipt is a public JSON object with exactly these fields:

- `schemaVersion`, with integer value `1`.
- `request`, with the exact object returned by `capture` after staging.
- `checkedAt` and `expiresAt`, in UTC `YYYY-MM-DDTHH:MM:SSZ` format. The window
  must include the current time and span at most 600 seconds.
- `checks`, with exactly `referenceValuesVerified`, `trusteeLoadedHashesMatch`,
  `previousInstanceRevoked`, `storageBindingsVerified` and
  `admittedPodValidated`, each with boolean value `true`.
- `references`, with exactly `trustee`, `resourcePolicy` and `referenceValues`.
  Each reference has `path`, `uid` and `sha256`. Trustee identifies a Deployment
  and hashes its complete `spec`. The other references identify public
  ConfigMaps and hash their complete `data`. Use the canonical JSON digest
  from `saw_kubernetes.attestation.digest` for these objects and the receipt.

The administrator reviews the complete receipt and supplies its digest to
`release`. The checks record the administrator's verified observations. This
command checks their integrity, freshness, public object hashes and Trustee
Deployment readiness. Guest measurement verification and loaded-policy checks
must complete before signing off on the receipt. A replacement requires a new
capture and approval. Release does not approve measurements in Trustee.

These commands form an experimental manual launch interface. The driver,
enrollment placement and gateway charts carry the review gate as described
below. Workspace storage helpers, the initializer, the new storage boundary,
and the Make and RHDH acceptance paths remain pending. Public reference checks and the final Pod patch span separate
API operations. Cluster admission and administrator control must protect those
public policies from concurrent changes. The offline command tests cover the
reservation and release sequence, input changes, expiry, dependency failures,
admission changes and a Pod replacement after dry-run. Live qualification is
pending.

### Driver and enrollment launch integration

An approved launch Pod can include `saw.redhat.com/confidential-launch` in
`schedulingGates`. The canonical attestation contract preserves that declaration
in the enrolled Pod and derives `manual_launch_review: true` for its role.
The portal stack passes the flag through the gateway chart values. Admission
placement tables contain only their required string fields for CEL type safety.
The gateway TOML renders it for the exact supervisor or workload slot. Runtime
boundary verification requires the flag to match the approved placement.
Existing placements omit it and the driver defaults it to false.

The pinned OpenShell patch adds the confidential launch gate during Pod
construction when the role requires manual review. A reviewed reservation has
no init-data annotation. The compiler and driver keep it out of the Sandbox Pod
template. Only the administrator stages init-data on the actual reserved Pod.
Agent Sandbox propagates template annotations to an existing Pod on each
reconcile. A fixed template value would overwrite the per-Pod policy. Native
admission therefore requires the reviewed Sandbox template to omit both init-data
and per-Pod disk targets, and retain the launch gate. Automatic placement keeps
its fixed approved init-data.

The native compatibility test in
`deploy/confidential/agent_sandbox_launch_test.go` runs against the source-locked
Agent Sandbox controllers package. Run it with
`uv run --locked python scripts/check-agent-sandbox-launch.py --source /path/to/pinned/agent-sandbox`.
The command checks the source revision and test digest, then uses a Go overlay
without changing vendor source. It confirms that a template value overwrites
a staged value, while Pod-only init-data and disk targets survive repeated
metadata reconciliation. The launch gate also stays in place. This source test
does not qualify a deployed image or live admission enforcement. A gateway built
before this correction still has the template conflict and must be rebuilt.

Driver bootstrap removes only `openshell.ai/bootstrap`. Its patch includes the expected generation's
Pod UID and current resourceVersion. It retains other administrator/admission
gates. A conflict stops that bootstrap pass. A replaced or deleting Pod is
rejected. Repeated release of an already removed bootstrap gate is a no-op.

The policy generator adapter removes only the two recognized scheduling gates
from generator input. The enrolled original retains both. Unknown gates,
duplicate gates and extra gate fields fail validation. This conversion does
not grant a privileged storage helper or API token to an ordinary launch Pod.

Long-running workspace Pods retain their normal lifetime. The review option
adds no Pod deadline. An explicit diagnostic deadline must stay within 300
seconds. Startup retry/status integration remains a separate lifecycle task.

The driver library passed all 356 tests on the local host. The source patch
passed a reverse-application check against the pinned checkout. Python tests
cover the enrolled review flag, rejection of an unapproved flag, unchanged
existing placement, gateway TOML rendering and portable chart packaging. These
changes require a rebuilt gateway image before live use. No live workspace
has used this driver revision.

### Public guest initializer component

The controller image includes `saw_kubernetes.guest_initialize`. Its entry point
runs as UID/GID 65534 inside the initializer VM. It reads the measured public
`SAW_CONFIDENTIAL_INITIALIZER_JSON` value. The closed input contains exactly
`schemaVersion: 1`, `owner`, `subject`, `workspace`, `sandbox` and `gateDigest`.
The digest is the enrolled whole-volume tool-gate bundle digest.

Before writing, it recomputes the bundle with the shared SAW generator. It
requires three distinct, writable, whole ext4 roots at `/work`, `/gate` and
`/audit`, with the helper's approved root ownership and mode. CSI and launch
approval must separately bind those mounts to their exact disk identities.
The initializer publishes the verified gate under `/gate/bundle` and prepares
`/audit/log/tool-actions.jsonl` for standard local audit. It preserves existing
audit contents. Repeated publication of the identical gate retains its inode.
A bounded alarm reports `ConfidentialInitializerTimedOut` after 300 seconds.

The initializer role in the Trustee resource-policy renderer permits only its
registration's public `image-policy` resource. It rejects inference and web
search resources. The initializer entry point reuses the existing publisher.
A separate reviewed Pod manifest must bind its image, command, environment,
mounts and role-specific init-data before deployment. The storage boundary and
Pod orchestration still need to connect this component to workspace startup.
Signed audit receipts and harness/model-selection extensions remain outside
this initial component.

Generate the initializer's public JSON with the existing artifact command:

```bash
uv run --locked python scripts/confidential-artifacts.py initializer-input \
  --owner '<owner>' --subject '<owner-subject-uuid>' \
  --workspace '<workspace>' --sandbox '<sandbox>'
```

Bind the resulting JSON value and the initializer image digest in its measured
launch policy. It uses the same bundle generator as the compiler. The initial
component accepts the fixed-model standard-audit profile without harnesses.

### Matching controller SDK and initializer image builds

The gateway source and its controller SDK must use the same approved OpenShell
revision. `sdk_profiles.py` retains the ordinary stock profile as the default.
The explicit `confidential` profile follows the gateway pin in
`deploy/confidential/source-lock.yaml`. Its separate lock includes the extension
and credential-driver protobuf sources required by the newer upstream generator.
Both profiles verify source checksums before generating runtime bindings.

Build the confidential controller with `SDK_PROFILE=confidential` as a build
argument to `kubernetes-runtime/Containerfile`. The confidential profile uses
the upstream generator's runtime-only option. The pinned confidential SDK
passed 527 runtime and wire-contract tests using an in-memory gRPC channel.
These tests establish serialization compatibility. Live gateway behavior still
needs the workspace canary.

Use `deploy/confidential/initializer.Containerfile` for the dedicated public
initializer image. It pins the Python base and PyYAML, includes the canonical
SAW sources and checks bundle generation during the Linux build as UID/GID
65534. The initializer image built successfully in the existing build namespace.
Review and sign its resulting digest before adding it to a measured guest
image policy. Build outputs are recorded in the private acceptance directory.

The confidential Pod policy also prevents the gateway service account from
removing an existing administrator launch gate. The patched driver removes its
own bootstrap gate and leaves that gate for the administrator command. A server
dry-run accepted the rendered Pod policy. This check caught and corrected a
mixed-type CEL map caused by passing the boolean review flag into the string
placement table. Full actor/Pod admission tests remain part of live acceptance.

### Storage checks at the manual launch gate

Pass `--storage-approval <public-storage.json>` when reserving, staging,
capturing or releasing a Pod that uses the privileged storage helpers. The
launch command requires this input for known helper containers and privileged
containers. It adds the checked storage digest to the administrator request.
A changed digest requires a new receipt.

The read-only metadata snapshot has `schemaVersion: 1`, `role` (`initializer` or
`workload`), `namespace`, `transport` and `volumes`. It does not authorize a
privileged helper launch. Such a launch requires the complete schema-3 storage
boundary described below. The namespace contains its
exact `name` and `uid`. Transport contains `namespace`, `namespaceUID`, `driver`,
`storageClass` and `storageClassUID`. The three ordered volume entries have
roles `work`, `gate` and `audit`. Each contains exactly `role`, `claimName`,
`claimUID`, `pvName`, `pvUID`, `recordName`, `recordUID` and the full Azure
`volumeID`. Record identity and the full cloud disk identity remain separate.

The command rechecks named public namespaces, storage class, all three Bound
PVC/PV pairs and their protected storage records. It requires Retain semantics,
the approved CSI driver, unique identities, exact cloud disk handles and no CSI
Secret references. It rejects existing attachments for these disks and an
incomplete attachment inventory. Other owners' disks remain outside that check.
The pinned backend's omitted filesystem setting uses its ext4 default. Explicit
conflicting filesystem settings fail. The guest helper still verifies the
actual mounted filesystem.

The workload requires its read-only gate and writable work/audit mounts. The
initializer requires its three writable mounts. Both use the reviewed UID/GID
65534 application identity and whole-volume paths. These checks read public
metadata and do not grant transport access. The source-only schema-3 boundary
and native admission generator now cover the exact helper shape. Installing
its namespace grant and policies remains a separate reviewed deployment.

### Experimental workspace storage scope

The isolated Azure transport now has an optional exact workspace binding. It
preserves the original lab inventory. The public binding pins the workspace
and transport namespace UIDs, service account UID, API endpoint and CA, and
three claim names. The controller verifies current identities and PVC UIDs.
The guest verifies its Pod-bound API identity before reading storage records.
It gets no Secret, PVC, PV or namespace read grant. Admission rejects a changed
account UID, foreign Pod or changed disk request.

This is an off-by-default component. It does not enable real SAW storage
requests. Initializer/workload ordering, startup status, complete driver
integration and real inference tests remain required. The schema-3 storage
component below validates helper authority but does not enable the global
enrollment or reconciliation path. Keep production qualification disabled. See
[the storage component](../deploy/confidential/lab-storage/README.md) for its
source pins and checks.

### Manual launch approval users

The runtime policy accepts `confidentialLaunchApprovalUsers`, an explicit list
of administrator user names. It grants no Kubernetes RBAC. Those users still
need the reviewed scoped Pod patch permission. The default list is empty, so
no user can remove an existing confidential launch gate through this policy.
Service accounts and system controllers cannot act as approval users.

The composition derives `confidentialReviewSlots` from the enrolled manual
placement flags. Each such slot must have its gate at Pod creation. Rendering
fails if no approval user is configured. Changing the validation policy remains
an owner approval change. These admission checks have not enabled privileged
storage enrollment or qualified a real workspace.

The experimental `launch_authority.py` component builds public per-instance
approval records. It binds the complete captured request and measured init-data
to one Pod UID, slot, role and registration. Its patches test the approval
ConfigMap UID and resourceVersion. A new instance cannot silently replace an
existing role record. Revocation removes only the selected exact entry.

The component performs no API writes or attestation. A caller must verify the
administrator's measurement review first. The final release receipt binds the
resulting object separately. The disabled native parameter policy and command
integration have source tests. Live enforcement and the new storage enrollment
boundary must pass before real use.

Per-instance requests also seal the authority configuration, role, slot and
registration. The final release path requires a fresh receipt with the exact
approval ConfigMap UID and data hash. It rechecks the current namespace UID.
A measurement-only review returns a request and cannot produce a release patch.
Initializing a public authority header creates no Pod approval.

### Experimental administrator command sequence

The command interface implements the public approval protocol. A reservation
snapshot has `initdataPending: true` and no `initdataSHA256`. It cannot be used as
a measurement review or release receipt. Final `capture` still requires the
actual measured init-data annotation. The new storage
boundary, complete helper Pod validation and live qualification remain pending.
It does not enable real SAW provisioning by itself.

Use `uv run --locked python scripts/saw-confidential-launch.py`. Every operation
needs an explicit context, namespace and boundary SHA-256. Per-instance operations
also need `--authority` with the immutable enrolled authority JSON. Never put
provider keys in this file, the review receipt or init-data.

1. `initialize-authority` initializes only the header of an existing ConfigMap.
   The command verifies its enrolled UID and the actual namespace UID. It does
   not create the ConfigMap, approve a Pod or grant RBAC.
2. For native workspace storage, run `bind-storage` after the API creates the
   reservation. Supply `--storage-approval`, the actual `--pod-uid` and current
   `--pod-sha256`. It verifies all three retained volumes, then binds their exact
   kubelet mount targets to that Pod UID. Server preview and the real patch keep
   every scheduling gate. A create manifest must not contain target paths. A
   capture or stage request fails until this binding is complete. No wildcard
   or foreign target is accepted. This does not approve the full helper shape.
3. `plan-instance` returns the expected request for generated init-data. Supply
   the reserved Pod UID and current Pod digest after storage binding. This
   command writes nothing.
4. After the administrator verifies the image, measurements, storage and loaded
   Trustee references, prepare the measurement review receipt. Its request is
   the plan from step 3. Its references contain Trustee, resource policy and
   reference values. It does not yet reference the approval ConfigMap.
5. `approve-instance` requires that receipt and its explicitly approved digest.
   It verifies the review again after server preview, then publishes only the
   exact Pod entry. The actual Pod remains gated with its reservation init-data.
6. `stage` requires the measurement review digest and matching public entry.
   It attaches the generated init-data while preserving every scheduling gate.
7. `capture` returns the staged request and `instanceApproval` reference. Add
   that reference to a fresh final release receipt. Its data hash includes the
   published entry and the separate measurement review digest.
8. `release` requires the final receipt and its approved digest. It rechecks the
   namespace UID after reference reads and after server preview. It removes only
   the manual gate with Pod UID and resourceVersion preconditions.

The namespace UID check uses verified API reads. CEL checks the namespace name,
exact ConfigMap UID, Pod UID, approved record and named reviewer. The namespaceUID
header is bound public data; it is not a live namespace UID query from CEL.

`revoke-instance` removes only an exact public entry. It does not revoke Trustee
release or stop a VM. Revoke the old Trustee release and complete normal runtime
and disk cleanup before approving a replacement. Keep the same retained claims.
No command supplies an API-key fallback or grants itself measurement approval.


### Storage cleanup before a reviewed replacement

The read-only launch check rejects any of the three protected storage records
that still contains a Pod or VM identity, a mount/device path, a cached CSI
request/response, an active state or a failure reason. It also rejects unknown
record authority fields. Such records return `ConfidentialStorageStillInUse`;
the checker never clears them to make a launch pass.

The pinned wrapper source had a cleanup defect: it discarded backend detach
errors and then cleared the storage record. The supplementary source patch now
returns a fixed failure and retains recovery data on a failed detach. It bounds
the backend call, preserves the caller request and stops on API read/write errors.
If the spec clear succeeded but the status write conflicted, retry completes the
status update without sending an empty VM identity to the backend.

These source tests do not update the running transport. Existing images still
need rebuild and lifecycle qualification. Empty metadata or an absent Kubernetes
VolumeAttachment does not prove cloud detach. The administrator must separately
verify normal Pod/VM cleanup and all three cloud disk attachments before approving
a replacement. Initializer ordering and complete storage enrollment remain
required. No force deletion or metadata reset is a permitted substitute.


### Closed storage boundary and native admission

The experimental storage launch component uses schema 3. This is a storage
boundary component, not a switch that enables schema 3 in the shared runtime
compiler or reconciler. The ordinary schema-2 path still rejects privileged
storage helpers. Keep `confidentialStorage.enabled: false` until a separate
canary deployment review approves all rendered enforcement resources.

The boundary pins the owner subject, registration, namespace UID, slot, exact
three-disk snapshot, transport Node UID and RuntimeClass UID and placement
hash. It also pins the authority ConfigMap UID, named reviewers, native policy
and binding UIDs, parent-policy spec hashes, helper/application images, complete
admitted Pod specs, public bundle and Trustee configuration. The launch command
derives authority from this boundary. A separate conflicting authority fails.
A metadata-only snapshot cannot bypass these checks.

The initializer and workload use the disk helper and API wrapper as native
sidecar init containers with `restartPolicy: Always`. The application remains
non-root. The initializer has a 300-second Pod deadline. Its sidecars can stop
when its main process completes. The workload runs a non-root read-only volume
check before OpenShell bootstrap. It verifies the existing bundle and audit
file without creating or rewriting them. Mount polling stops after 240 seconds;
the process has a separate 300-second alarm. The read-only path reports fixed
errors and has no provider credential input.

Native admission checks the whole enrolled spec against a pinned Kubernetes
1.35 field inventory. It denies additional fields, changed commands, images,
mounts, API token scope and privileges. Separate checks bind the actual Pod UID,
target mount paths, creator identity, exact init-data and administrator gate
release. Old role and service-account values remain in scope during updates.
Only the default-off parent-policy exception delegates to this exact policy.
The launch checker verifies both policies and bindings before changing a Pod.
Missing enforcement, API type warnings or changed specs block launch.

Generate the public enforcement artifact without applying it:

```sh
uv run --locked python scripts/confidential-artifacts.py storage-admission \
  --storage-boundary reviewed-storage-boundary.json \
  --output reviewed-storage-admission.yaml
```

The output file must not exist. The command creates it with mode 0600. It does
not read credentials or contact the cluster. The artifact contains only a
ValidatingAdmissionPolicy and its binding. Check them with server dry-run and
review their exact scope before any installation.

Offline CEL decisions cover reservation, target binding, approved staging and
release, plus denied actor, identity, Pod and measurement changes. This is an
offline engine, not an API admission test. Server dry-run checks API validation and CEL compilation. It does not confirm
completed asynchronous schema type checking, live policy enforcement or image
compatibility.

Still required: native-sidecar guest-policy generation, full driver and
reconciler integration, sequential initializer teardown with cloud attachment
checks, workload startup failure reporting, image rebuilds and the concrete
canary review. Do not publish a qualification record or use a real provider
credential from these component results.


### Generator input from the actual storage reservation

The launch command can prepare generator input without cluster writes:

```sh
uv run --locked python scripts/saw-confidential-launch.py policy-input \
  --context "$CONTEXT" --namespace "$NAMESPACE" --pod "$POD" \
  --boundary-sha256 "$BOUNDARY_SHA256" \
  --storage-approval reviewed-storage-boundary.json \
  --pod-uid "$POD_UID" --pod-sha256 "$POD_SHA256" \
  --output reserved-pod-generator.yaml
```

Supply the exact current public Pod UID and Pod digest. The command checks the
complete boundary, current native admission, actual storage identities and
bound mount targets. It does not read Secret data, grant approval, stage policy
or remove a gate. It rejects stale reservations and existing output files.

The adapter preserves native helper sidecars and their `restartPolicy: Always`.
The pinned vendor parser models that field. It also preserves commands, images,
privileges, seccomp and mount propagation. It resolves downward API values from
the actual reserved Pod and enrolled worker. It removes only separately checked
API controls that the parser does not model. Deploy the original Pod, never the
generator input. Run the generator without unsupported-field suppression.

The workload contract now models the pinned driver's real bootstrap layout:
memory-backed runtime/state/run volumes, the read-only bootstrap input, exact
Pod UID projection and capability-free application defaults. It rejects debug
or kernel overrides and changed bootstrap mount permissions. It preserves
OpenShell's ordinary writable non-root application root filesystem when that
is the enrolled spec; helpers and initialization retain their exact settings.

The full schema-3 capture now passes through the existing administrator
measurement review, authority publication and final release receipt. Both
storage hashes enter the captured request. A different storage boundary digest
cannot be published. These are component tests, not live release tests.

OpenShell chooses a new immutable bootstrap Secret name per runtime generation.
The current exact storage boundary rejects a different name. The optional per-generation binding below now covers the exact public
bootstrap reference. Full controlled replacement still needs lifecycle
integration and live qualification.
No name pattern grants release authority. The experimental storage compiler below prepares policy for review.
Measured init-data integration, driver integration and live lifecycle
qualification remain incomplete.


### Per-Pod bootstrap reference binding

The optional schema-3 `bootstrapBinding` component implements the selected
per-Pod review design. It stays off when the field is absent. It has these
closed administrator inputs: `mode: per-pod`, `gatewayServiceAccount`,
`gatewayServiceAccountUID`, `policyUID`, `bindingUID`, `writerPolicyUID`,
`writerBindingUID` and `sourceSHA256`. The source digest covers the bootstrap,
storage, admission, launch, authority and attestation checker modules, the
storage compiler, both runtime adapters and the pinned vendor policy assets. A changed
source digest requires a new enrollment. It cannot silently change an approved
policy's meaning.

The checked request binds namespace, Pod and parent Sandbox identities, the
full runtime generation and the exact immutable bootstrap Secret name and UID.
The Secret must belong to that actual Pod. The parent must name the same Pod
UID and Secret volume. A second parent read must still show the same generation.
Labels and name patterns do not authorize release.

The launch reader uses a fixed `oc` Go template for the Secret query. It returns
only selected identity fields, type and `immutable`; it returns no Secret data,
stringData or annotations. It uses the administrator's existing get permission.
It grants no new Secret access to the gateway, controller or workload.

The native Pod policy permits a different generation name only in a reservation
that stays gated and has no init-data. Before staging or release, it requires
the exact name, UID and reference hash in the existing per-Pod public approval.
It also rejects a changed volume reference on an existing Pod. The rest of the
full spec stays sealed.

The artifact renderer includes a Secret guard and binding for this option.
The guard blocks updates, deletion and recreation of an approved Secret name.
Before trusting the protocol, the launch checker verifies that guard and the
existing Helm named-reviewer ConfigMap writer guard, including their exact specs
and UIDs. Missing guards, type warnings, a changed account or changed source
block the request.

After preparing the restrictive storage policy, bind its exact bootstrap
reference into the measured init-data without changing the cluster:

```sh
uv run --locked python scripts/saw-confidential-launch.py bind-bootstrap-policy \
  --context "$CONTEXT" --namespace "$NAMESPACE" --pod "$POD" \
  --boundary-sha256 "$BOUNDARY_SHA256" \
  --storage-approval reviewed-storage-boundary.json \
  --pod-uid "$POD_UID" --pod-sha256 "$POD_SHA256" \
  --initdata-annotation unbound-initdata.txt --output bound-initdata.txt
```

This command adds only a public Rego constant, `saw_bootstrap_reference`, inside
`policy.rego`. It keeps AA and CDH input unchanged, adds no allow rule and adds
no unsupported guest data key. The full init-data measurement changes. Generate
and verify the matching reference values and loaded Trustee mapping before
administrator approval. The binder does not qualify a policy or grant access.

The final launch capture rejects a missing or changed measured reference. The
public approval stores `bootstrapSecretName`, `bootstrapSecretUID` and
`bootstrapSHA256` with the existing full request hash. Reservations marked
`initdataPending` cannot be used as measurement receipts.

Cleanup must revoke the exact public entry before Secret garbage collection.
The guard intentionally rejects deletion while an entry is active. Revoke the
Trustee measurement/resource access separately before replacing a runtime.
Source tests cover the protocol; production lifecycle ordering, complete storage
policy compilation, driver integration and real workspace tests remain pending.
Do not enable the qualification record from these component results.


Native policy readiness requires `status.observedGeneration` to equal the
current positive metadata generation. The API can omit an empty
`status.typeChecking` result after warnings clear. A present result must be an
object with no expression warnings. Warnings, malformed results, absent status
or stale status block launch. Apply this check to the
storage policy, parent policy, bootstrap Secret guard and authority writer
guard. A successful server dry-run does not supply this completion proof.


### Read-only storage policy compilation

`compile-storage-policy` runs the pinned vendor generator for one actual gated
schema-3 reservation. It uses one runtime copy of the vendor rules and settings.
The test fixture links to that same rules file. The lab and storage compilers
use one shared CRI-O storage adapter. Ordinary schema-2 compilation still
rejects the privileged storage helpers.

Run the command on the administrator host with Podman available. Cache the
exact `GENERATOR_IMAGE` digest from `storage_policy.py` first. The command uses
`--pull=never`, a fresh temporary directory and the pinned assets. It mounts no
kubeconfig, registry login or provider credential into the generator container.
The checked Pod contains public configuration only. The tool can inspect the
approved public images over the network. Private-image authentication is not
implemented in this runner.

```sh
uv run --locked python scripts/saw-confidential-launch.py compile-storage-policy \
  --context "$CONTEXT" --namespace "$NAMESPACE" --pod "$POD" \
  --boundary-sha256 "$BOUNDARY_SHA256" \
  --storage-approval reviewed-storage-boundary.json \
  --runtime-profile reviewed-crio-profile.json \
  --pod-uid "$POD_UID" --pod-sha256 "$POD_SHA256" \
  --output prepared-storage-policy.json
```

The profile has the existing CRI-O profile name and a digest-pinned pause image.
The compiler validates generator provenance, fixed request defaults, exact
container roles, startup commands, numeric users, capabilities, declared
environment and volume destinations. It narrows the known generator group and
read-write PVC artifacts. Each disk mount binds the actual Pod UID and approved
PV name. It retains guest memory volumes and gives only the wrapper its
explicit projected API mount. The compiler re-reads the actual Pod and its
public dependencies after the tool finishes. Changed inputs block preparation.
Tool stderr and manifests do not enter failure messages.

The vendor tool rewrites only its scratch Pod YAML. The runner accepts that
rewrite only when the sole change is a generated policy annotation whose
content equals the returned policy. Rules and settings must stay unchanged.
The rewritten YAML is never applied or returned as a deployment manifest.

The output is a new mode-0600 local file. Its status is
`prepared-unqualified`. It contains a policy template, its hash and the exact
pending request. It does not contain a completed init-data measurement or a
launch receipt. It cannot qualify a guest, update RVPS, approve a measurement,
write cluster resources or release a scheduling gate.

Public-image component tests passed for both complete Pod shapes: initializer
and workload. These are local generator tests. They do not prove image
signature verification, hardware attestation, guest startup or disk access.
The measured init-data operation below completes source assembly. Driver
integration and controlled lifecycle ordering remain pending. A separately reviewed live canary is still
required before real provider keys or qualification changes.


### Measured storage init-data candidate

Use `compile-storage-initdata` with the same arguments as
`compile-storage-policy` to prepare the three guest components. This operation
runs the same checked generator path. It does not accept a caller-supplied
policy artifact. It binds the checked owner, registration, installation, slot
and Pod role into the measured policy. The initializer has role `initializer`;
it cannot reuse the workload identity. The measured storage boundary also
binds the subject and complete approved storage configuration.

The operation uses the existing AA/CDH configuration function and one shared
deterministic encoder. Ordinary schema-2 init-data and the bootstrap binder use
that same encoder. The only supported guest components remain `aa.toml`,
`cdh.toml` and `policy.rego`. The workload's exact public bootstrap reference
enters `policy.rego` when per-Pod binding is enabled. No credential enters any
of these components.

The new local file contains the final policy, annotation and uncompressed
init-data hash. Its status stays `prepared-unqualified`, and the associated
reservation request stays `initdataPending`. The artifact is not a Trustee
measurement approval or a final launch receipt. Generate and verify the exact
reference values, load the reviewed Trustee mappings and complete the existing
administrator review before any gate release. Source assembly does not enable
the schema-3 driver or prove hardware attestation.


## Gated storage integration source (2026-11-30)

The experimental schema-3 path now carries one exact storage template through
profile compilation, projection, enrollment, the gateway chart and the native
OpenShell driver. Its workload keeps both scheduling gates. The gateway stays
on the default runtime. The separate supervisor keeps its enrolled non-root
shape and receives no disk helper or storage API identity. The controller gets
named public read access only. This path remains off by default.

The schema-3 projector must use the same approved runtime image as automatic
enrollment. That image contains the canonical `saw_kubernetes` package. The
plain Python projector image cannot validate this storage contract. Helm
rejects that mismatch. RHDH also needs the canonical runtime package in its
approved portal image. The shared Make/RHDH attestation preflight checks the storage
contract before it reads attestation objects. This gate runs before registration.
It reports
`ConfidentialStorageRuntimePackageUnavailable` if the package is absent, and
`ConfidentialStoragePlanRejected` if its settings differ from the site approval.
Do not copy the runtime modules into chart scripts.

The native driver preserves the current generation's bootstrap Secret reference.
The existing administrator review still binds its exact name, UID, owner and
Pod. The driver does not publish an approval or remove the manual gate. Native
source tests include the real stock Pod generator and the storage adapter.

For sequential initialization, `storage-initializer` prepares an inert Job.
After its approved launch and successful completion, `capture-initialization`
prepares a public completion record. An administrator must review fresh cloud
cleanup evidence before `approve-initialization` can record it in the existing
protected authority ConfigMap. The checks require the original Pod and Job to
be absent, the VM to be absent, all disks detached, and no active storage use.
The cloud evidence is an explicit administrator assertion; this command does
not query Azure itself. The workload cannot pass admission or launch review
without that record. Retirement requires revocation of outstanding Pod entries.
Revocation requires a fresh review of the currently loaded Trustee policy.

The measured storage policy uses an immutable launch-input digest. The complete
enrollment digest still pins the exact approved Trustee and RVPS snapshots.
This avoids making reference measurements part of their own preimage. Changed
images, commands, identity, storage, runtime or trust inputs still change the
measurement or fail validation. No exact snapshot check was removed.

The guarded public approval transition is implemented and tested. It changes
only the existing authority ConfigMap data with exact UID/resourceVersion
preconditions. It requires both full configurations, a fresh named administrator
review, no Pod approvals, inert reservations, no pending storage Job, detached
disks, exact current admission and Trustee/RVPS snapshots, and equal immutable
launch-input digests. The gateway can remain on its default runtime. The command
performs a server dry run and repeats all checks before the real write.

Initialization receipt version 2 records the immutable launch-input digest and
original enrollment digest. A permitted transition changes only its current
enrollment digest. It preserves its completion, attestation-review and cleanup
evidence. A legacy record can upgrade only after its exact previous full
configuration passes all checks. No transition can create initialization evidence
or carry a Pod approval. A source, image, identity, runtime, storage or trust
change requires normal re-enrollment. Image builds and source passes do not
qualify hardware attestation, provider release or lifecycle tests.

The source-only transition does not enable a live workspace. Prepare and review
the exact canary resources before activation or provider-key use.

```sh
uv run --locked python scripts/saw-confidential-launch.py transition-approval \
  --context "$CONTEXT" --namespace "$WORKSPACE_NAMESPACE" \
  --storage-approval "$NEXT_STORAGE_FILE" \
  --boundary-sha256 "$NEXT_STORAGE_SHA256" \
  --previous-storage-approval "$PREVIOUS_STORAGE_FILE" \
  --previous-boundary-sha256 "$PREVIOUS_STORAGE_SHA256" \
  --approval "$TRANSITION_REVIEW_FILE" \
  --approved-sha256 "$TRANSITION_REVIEW_SHA256"
```

The public review names both full digests, the shared `launchInputsSHA256`, the
previous record's `initializationSHA256` (the canonical digest of null when no
record exists), and a UTC review window of at most 600 seconds. All four checks
must be true: `immutableInputsReviewed`, `allWorkspaceVMsRemoved`,
`cloudInventoryComplete`, and `trusteeLoadedHashesMatch`. Its cloud snapshot
contains `removedVMs`, the complete `virtualMachines.items` list, and the three
exact disks with no attachment. This is an explicit administrator assertion,
not an automatic Azure query. An old review cannot authorize a changed input.


The broad regression run recorded 3228 passing cases. Three remaining failures
were Linux-only checks run on macOS. A fourth found drift between the cloud-init
and golden-image bundle-verification scripts. The image chart now links to the
canonical script. All four cases pass in a Linux source-validation build, and
15 applicable image-chart checks pass locally. The run also skipped 28 cases
and one unavailable test module. These results do not qualify the skipped cases
or the live confidential workspace.


### Measured notebook initialization

The experimental schema-3 initializer accepts a public publication document.
It verifies the inline harness digest and publishes the canonical tool gate,
content-addressed harness, and model selection inside the confidential guest.
The compiler rejects a publication that differs from the enrolled profile.
The ordinary gate preparation Job is omitted for this storage path. The
confidential controller receives no provider Secret read grants.

Public initialization never accepts browser proof or provider credentials.
These source checks do not qualify a confidential notebook or NVIDIA inference.
Use `confidential-artifacts.py initializer-input --publication <public-json>`
to prepare the measured harness/model publication through the same validator.


### Confidential browser proof source path

Schema-3 browser workspaces require a closed `browserProof` binding. It binds
owner, subject, registration, slot, and the exact registration-specific KBS
resource. The binding changes the measured launch boundary. An old supervisor
command or measurement cannot start the new wrapper.

The portal creates the internal proof in the registration's Vault path after
preflight and reservation. It uses KV v2 CAS zero and reads metadata only. The
registry contains only `browserProofReference`. Make and GitOps require the
same pre-provisioned public reference. Provider references remain separate.

External Secrets copies only this proof into the trusted UI namespace. The
Trustee bridge publishes a separate `browser-proof` resource. The UI identity
Job gets named read-only access. It cannot project the proof into a workspace
Secret. Trustee permits the approved workload measurement to fetch this resource.
It denies inference keys to the workload and denies the proof to supervisors
and initializers. The measurement, not the labels or public binding, supplies
identity authority.

The Go helper fetches through guest-local CDH with a 300-second bound. It
merges the proof into a sealed anonymous memory file. A Node preload replaces
the inherited descriptor with a read-only descriptor that closes on exec. It
removes its preload environment before OpenClaw starts children. The public
configuration file does not receive the proof. The wrapper disables compile-cache
process replacement to preserve this descriptor. This path requires the helper
in the reviewed workload image; `deploy/confidential/workload.Containerfile`
packages it using explicit pinned build inputs.

Local Linux tests used the pinned OpenClaw 2026.11.8 image. The installed helper
fetched one synthetic proof and the real gateway reached readiness. The tests
found no copy in captured output or writable test files. This does not prove
live Trustee attestation, confinement of tool processes, owner browser access,
or NVIDIA inference. Those checks remain in the live acceptance matrix.

No live Vault roles, credentials, release policy, image approval, or workspace
were changed for these source tests. The confidential qualification fields
remain unset. Signed image publication and the exact live canary need review.


### Prepared registrations in RHDH

For schema-3 storage, the administrator contract fixes the registration before
RHDH creates an entry. The portal uses the canonical storage validator. It
checks the approved owner, subject, exact profile slot, installation identity
and current prepared namespace UID. A deleting, replaced or unprepared
namespace fails before registration publication. An update must keep the same
registration. Ordinary VM, container and plain Kata creates retain their fresh
random generation.

The existing confidential request schema rejects owner-supplied registration
fields. The prepared namespace exception applies only to the exact UID in the
validated contract. It does not permit general adoption of a Git workspace.
The portal checks the reservation again before reserving credentials, creating
the internal browser proof and publishing the entry. All existing platform and
attestation preflight checks still run. This adds no measurement approval,
provider credential access or launch permission.

The portal image must include the canonical runtime package. Deploy the portal
script and matching runtime image together. Source tests do not qualify the
RHDH live path. Keep that acceptance case open until its real request, attested
supervisor, notebook and owner inference test pass.


Portal scripts mount at `/opt/saw-portal`. The generator, pipeline Task and
cleanup Job use that same read-only location. Mounting scripts over `/opt/saw`
would hide the runtime package and SDK included in the confidential image.
The credential-free native packaging test imports the rendered scripts and
catalog with the rendered mount path. This is a packaging check, not a real
workspace or attestation acceptance result.


### Portal runtime deployment checks

For confidential storage, pin `portal.image` to a runtime that contains the
canonical package and the matching portal source. Apply the image setting
through the parent Validated Pattern configuration. A direct child Deployment
change can be reverted by Argo CD.

The image is also used by RHDH bootstrap hooks and CA initialization. Check all
consuming namespaces and service accounts before rollout. An internal registry
reference that works in the portal namespace can still fail in the RHDH
namespace. If access across namespaces is required, limit image-layer read
permission to the named image and the actual consuming service accounts.
Do not grant Secret read permission for image pulls.

Verify the rendered script mount, the canonical package import, profile catalog
loading, the generator health endpoint, and all three portal consumers: the
generator Deployment, provisioner Task and cleanup CronJob. Check the RHDH hook
and frontend rollout separately. A completed runtime rollout does not qualify
a confidential workspace request or Trustee credential release.

On 2026-11-30, the updated runtime passed a credential-free image check and a
live RHDH rollout check. The source hashes, canonical package imports, Kata
catalog profile and prepared-registration function matched the selected source.
Both Argo applications were Synced and Healthy. The generator, provisioner
Task, cleanup CronJob and frontend CA initializer used the same pinned image.
The generator and frontend rollouts completed. The generator returned HTTP 200
for its health endpoint.

The reviewed initializer also passed a full Pod server dry-run under the Job
controller identity. The real Job then created one Pod whose complete admitted
specification matched the approved API form. Its confidential launch gate
remained held, with no node assignment, init-data or started container. Azure
checks found no peer-pod VM and no attachment of the three retained disks.
These checks establish a gated reservation only. Fresh Trustee measurements,
workload SCC compatibility and the real RHDH workspace request remain open.

The later notebook admission check also passed on 2026-11-30. The experimental
storage SCC needed two reviewed settings: permit a writable notebook root and
permit the existing OpenShell bootstrap Secret volume. The filesystem setting
alone did not solve admission. A nonpersistent SCC diagnostic isolated the
missing volume type before the corrected change. Helpers, the initializer,
readiness and bootstrap containers retain explicit read-only roots. No
Secret-read RBAC or provider Secret fallback was added.

The complete notebook server dry-run used the installed Agent Sandbox
controller identity. Its admitted specification matched the exact boundary,
including API defaults and the peer-pod allocation. The native guards and
public boundary header were updated together. The initializer's specification
and UID stayed unchanged, and its local measured artifacts were regenerated
for the shared boundary. No notebook Pod or VM was created. Trustee activation,
guest initialization and the full RHDH request remain unqualified.

The registration's public image-policy resource was then prepared through
`KbsConfig`, following the [Red Hat resource registration procedure](https://access.redhat.com/kb/7149016).
Only the public signature policy and verification key were stored in the
Trustee namespace. The existing resource reference was preserved. Trustee
completed its rollout, and the converted resource file matched the approved
content hash. The observed converter uses escaped flat filenames for repository
resources; the logical CDH resource URI still uses normal slash separators.

Post-rollout checks verified every public reference, the native guards and a
new exact notebook server dry-run. The canonical Trustee configuration and
deployment hashes stayed unchanged because the existing checks validate
registration resource membership separately. The measured policy, init-data
and unexpired vendor reference candidate were revalidated against the same
launch inputs. No boundary or measurement change was required. The resource
release policy still had no approved bindings. No RVPS value or qualification
record was published, no launch gate was released, and no guest or provider
request started. Resource presence alone does not qualify secret release.


### Prepare the exact process before launch-policy generation

The local `process-input` action prepares the supervisor's exact main-process
JSON before its launch policy exists. It uses the same BOM parser, provider
reference checks and process builder as normal compilation. It does not use a
legacy probe policy or create a temporary qualification record.

```sh
uv run --locked python scripts/confidential-artifacts.py process-input \
  --process-inputs reviewed-public-process.json \
  --output prepared-process.json
```

The input is a closed JSON object with `files` and `inputs`. `files` contains the
rendered BOM ConfigMap's public data. `inputs` has `schemaVersion: 1`, `identity`,
`bindings`, `credentialBindings` and `bundle`. The identity contains `owner`,
`subject`, `registration`, `installation`, `workspace` and `sandbox`. The bindings
contain only the selected slot and its observed PVC references. The bundle is
the canonical public initializer input. Add `browserProof` for the confidential
browser path. Optional `modelInputs` can select only the profile's declared
public inference inputs. `customInferenceURL` uses the existing provider checks.
Provider values and approval or qualification fields are rejected.

The result is a `ConfidentialProcessPreparation` with status
`prepared-unqualified`, the sandbox specification and `mainProcessSpec`. It has
no executable plan schema, placements, policy approval or qualification. The
command creates a new mode-0600 file and refuses to overwrite it. It makes no
API call, reads no credential and prints no process or manifest contents.

Use this output to prepare the exact supervisor template. Final policy and
init-data generation still use the actual gated Pod and its API identity.
Normal compilation still verifies the measured process and every enrollment,
placement and qualification gate. A prepared process cannot start a workspace.


The pinned OpenShell driver emits an empty `OPENSHELL_OCI_IMAGE_USER` with
explicit resolved UID and GID variables. The storage contract accepts that
empty form only when both resolved values are `65534`. The application security
context remains non-root with the same fixed numeric identity. Missing,
duplicate or changed identity fields and extra environment variables fail.
The complete Pod specification and environment still enter the native policy
and measured launch input.


### Quantity fields in native storage admission

The native static checker can omit resource Quantity fields from its resolved
OpenAPI declaration. A server dry-run of the policy can still pass before the
asynchronous checker reports `undefined field` for Pod `overhead` or
`emptyDir.sizeLimit`. Treat those warnings as a blocked deployment.

The storage walker keeps these fields in the closed inventory. For a Quantity
or map of Quantity values, it uses dynamic access only on that field's parent.
It still checks absence, presence, map size, allowed keys and exact values.
It does not skip these fields or cast the entire Pod. Kubernetes admission
compiles `object` dynamically; the separate status checker resolves its schema.
See the [Kubernetes CEL type-checking reference](https://kubernetes.io/docs/reference/using-api/cel/#type-checking).

The source regression uses a typed schema with omitted fields and separate
dynamic runtime cases. The full generated-policy decision cases reject added
Pod overhead and emptyDir limits. Exact declared values pass; changed, missing
or extra values fail. These source checks do not replace native API type
checking, guest measurements or a reviewed live reservation.


A completed native status may omit its empty `typeChecking` object after the
controller clears old warnings. Readiness requires a positive generation,
that exact integer `observedGeneration`, and no reported warnings. Missing or
stale `observedGeneration` still blocks deployment. Null or malformed `typeChecking`
results also fail. See the [Kubernetes status controller](https://github.com/kubernetes/kubernetes/blob/v1.35.2/pkg/controller/validatingadmissionpolicystatus/controller.go).


Before rendering the closed storage guard, obtain the API-defaulted PodTemplate
form. Bind RuntimeClass overhead and placement from the approved class. Check
the platform Pod mutators with dry-run input and verify TLS. Finish with a full
Pod server dry-run through the actual admission chain before creating a Job.
Use SCC subject reviews for authorization; do not copy an unapproved group or
security context from a review candidate into the enrolled Pod.

The validator accepts two equivalent API serialization forms: the driver can
omit the empty OCI image-user value only with both explicit IDs fixed to 65534;
and a writable readiness mount can omit `readOnly: false`. A read-only gate
mount still requires true. Value sources, changed IDs, missing gate protection
and malformed booleans remain rejected. The full admitted Pod form stays sealed
in the boundary and native guard.


### Trustee rollout counters and measured approval

The initializer-only activation stopped before guest launch. Updating the public
resource policy and RVPS ConfigMaps changed the operator's ConfigMap-version
annotation on the Trustee Pod template. The prior stable Deployment digest
included these counters. The measured init-data therefore depended on the
version of the policy and reference set that approved that same init-data.
The normal reload check reported `RotationApprovalChanged`.

The temporary public-resource release binding was revoked. The loaded
default-deny policy was verified. Fresh vendor reference values were retained.
The initializer stayed gated and unscheduled. No provider key or VM was used,
and no qualification was published.

The source fix normalizes only the two counters whose full ConfigMap data and
UIDs have independent approvals. It requires the exact mounted ConfigMap roles,
distinct source names and a complete, unambiguous version list. Unsupported
metadata fails with `TrusteeRolloutReferenceRejected`. Other counters and all
remaining Deployment fields still affect the stable digest. The final launch
receipt separately hashes the complete live Deployment specification. A rollout
after that receipt invalidates it even if its stable digest stays equal.

Cluster-independent tests cover counter updates, malformed metadata, changed
policy data or UIDs, unrelated Deployment drift, full launch receipts and the
controlled reload path. Local replay of the actual pre-update and post-update
specifications confirms that only this rollout metadata caused the mismatch.
A source test or server dry-run is not guest attestation.

This fix changes the enrolled checker-source hash. Deploy the tested host
runtime, refresh the exact public boundary and native guards through review,
and regenerate measured init-data and vendor references. Keep the existing Pod
gated. A prior frozen activation approval does not cover the changed source or
measurement. Require a new reviewed activation before any VM launch.


### Counter-fix deployment verified (2026-12-01)

The approved host runtime and shared script rollout completed. The live source
hashes match the tested source. The generator health endpoint returned HTTP 200.
The generator, workspace Task, cleanup CronJob and RHDH CA initializer use the
reviewed image. Argo reported Synced and Healthy.

Only the two reviewed native policy specifications changed. All six policy
and binding UIDs stayed fixed. Native type checking completed without warnings.
The public authority still has only five header keys. The complete notebook
Pod passed server dry-run under the actual Agent Sandbox controller identity.
The initializer kept its exact UID and specification, its closed launch gate
and its unstaged init-data.

The replacement policy and init-data were generated locally. The pinned vendor
verification passed for the unchanged Red Hat guest image and this exact
init-data. The fresh local SNP set contains PCR03, PCR08, PCR09, PCR11 and PCR12.
The four platform measurement sets match the prior verified set; the generated
PCR08 changes with the new init-data. These new records are local candidates.
This phase changed no Trustee release policy or live RVPS record.

The loaded Trustee policy still denies release. The registration's resource contains
only its approved public image policy. Qualification remains empty.
No guest or provider request started. A new initializer-only activation review
must approve the new measurements, temporary public-resource binding and one
bounded VM test before hardware or workspace acceptance can proceed.


### Initializer sandbox failure and cleanup (2026-12-01)

The reviewed initializer test passed the Trustee reload, exact measured-input
checks and final launch receipt. It failed during Pod sandbox creation before
the guest application started. All four corresponding cloud-adapter attempts
reported `base64 encoded userData is greater than 64KB`. The adapter rejected
the Azure request before VM creation. The generic container timeout did not
show that cause. No peer VM was observed. The measured init-data annotation
was 40,600 bytes; the raw TOML was 151,336 bytes. Those are artifact sizes,
not the complete rendered cloud-config size. Hardware qualification and
NVIDIA inference remain unverified.

Temporary Trustee release access and the per-Pod launch approval were revoked.
Normal Job cleanup then exposed an admission defect: removal of the terminal
Job-tracking finalizer still required the revoked launch approval. A reviewed,
one-Pod correction allowed only the existing Job-controller identities to
remove that finalizer from the unchanged Failed, deleting Pod. Seventeen native
CEL cases, server dry-runs and live type checking passed. The Job controller
and garbage collector removed the Pod and Job without force. The original
policy was restored and the temporary public flag removed.

Final checks confirmed loaded default-deny, no Pod approval, no peer VM and
three detached, retained disks. No provider key was used. The source now checks
the complete Azure user-data estimate before gate release. The terminal Job
rule and the new size check are not deployed. Keep guest launch gates closed
until the updated runtime and measured boundary pass review. Do not increase a
runtime timeout or remove measured policy checks to bypass this limit. Source
tests and admission dry-runs do not establish confidential guest or workspace
acceptance.


### Prepare an Azure user-data size bound

The experimental storage path uses TOML literal strings where they preserve
all component bytes. Other strings use escaped TOML strings. The administrator
review retains the complete generator-source snapshot. After the generated
policy passes its checks, the measured guest copy removes only the
`saw_crio_source` provenance field. It keeps all runtime data and rules. A fixed
JSON key order places repeated OCI data near each other for gzip. The ordinary
encoder retains its prior bytes.

Use the read-only artifact command before requesting a guest launch:

```sh
uv run --locked python scripts/confidential-artifacts.py azure-userdata-budget \
  --initdata-artifact prepared-initdata.json \
  --forwarder-max-bytes 3584 \
  --forwarder-max-lines 64 \
  --output azure-userdata-budget.json
```

The calculation matches the cloud-config renderer at the pinned OSC 1.13
cloud-adapter revision. It reserves the maximum included pull-auth JSON and
the optional scratch marker. It counts the complete outer base64 payload.
Oversized input fails with `ConfidentialAzureUserDataTooLarge`. Malformed
input fails with `ConfidentialAzureUserDataBudgetRejected`. The command reads
no API credential or Kubernetes Secret and applies no object. Vendor Go
renderer fixtures include the exact limit and the next rejected size.

The launch reviewer now recomputes this budget from the exact Pod annotation
for every confidential `kata-remote` launch. The approval receipt must include
the exact budget object and set `azureUserDataBudgetReviewed` to `true`. A
missing or changed proof fails closed. An estimate over 65,536 bytes returns
`ConfidentialAzureUserDataTooLarge` before the launch gate is removed.

The current Azure-first path pins candidate forwarder ceilings of 3,584 bytes and
64 lines. These limits came from the earlier replay. Platform verification is
still false. The calculation does not prove that the deployed forwarder stays
within those ceilings. A larger measured forwarder requires a reviewed source
change and new measured artifacts. Keep Make, GitOps and RHDH gates closed until
the runtime update, measured boundary and live preparation pass review. The
budget check is integrated in source, but it is not deployed. AWS needs a
provider-specific size check before it can use this launch path.

An earlier initializer replay shrank from 40,600 to 32,164 annotation bytes.
Its estimated payload was 64,868 bytes with the proposed candidate ceilings,
including maximum pull-auth data. This was a local replay, not a live launch.
Changed init-data and checker source require fresh measured artifacts and
vendor reference verification before another activation review.

The permanent terminal Job rule permits only the two existing Job-controller
identities to remove one tracking finalizer from an unchanged terminal Pod.
It preserves all other admission checks and foreign finalizers. Its source
tests pass. It has not been activated on the live cluster.

The source review and budget gate checks passed 296 tests. Two tests were
skipped. Two `ci_external` tests were deselected. One external Go test was
attempted earlier, but the Mac could not resolve its upstream toolchain host.
This does not verify the live OpenShift runtime or the current Pod.

#### Follow-up after compacting guest provenance (2026-12-01)

Commit `deb4f385` keeps the full CRI-O source snapshot in the administrator
review, then removes it only from the measured guest copy. The focused test
file passed 85 tests; two OPA checks skipped because OPA is not installed.
`git diff --check` passed.

The confidential source lock now records the updated hashes for
`storage_policy.py` and `launch_approval.py`, and the current aggregate source
digest. The runtime test suite passed 1,349 tests. Four tests skipped and nine
external checks were deselected. The Go check needs a public checksum service
that this Mac could not resolve.

A deterministic replay of the earlier 40,600-byte annotation produced a
31,036-byte candidate, a reduction of 9,564 bytes. The estimated complete
Azure user data is 63,364 bytes against the 65,536-byte limit. This estimate
still uses unverified forwarder bounds. It is not evidence that the live
payload fits or permission to launch.

The source digest is
`d74603e9bdf11ebcc458a04a80b0ed39bcc6a32a55e03f8267f37863ba2d1cf2`. The
confidential-profile runtime image built locally for `linux/amd64` from commit
`1b4d436b` with image ID
`c15ceaf569084106133294579af353367a587973ada14bf5213942bcbb64dc1a`. An
offline container smoke check imported the package and confirmed the
provenance field is absent from the guest copy.

The live Argo Application is Synced and Healthy at `deb4f385`. The generator
still runs internal image digest
`sha256:3925e4ca58d21bff306106a167c6d99dd781e9a2c5e2d3fcd8f2792079ac143e`.
The new image is local only; it is not published or deployed.
The current initializer Pod is Pending with its launch gate still set and no
node assigned. No guest VM has started. The old approval belongs to another
Pod and is expired. Rebuild and deploy the runtime, update the measured
boundary, prepare the current Pod again, and prove the pinned CAA forwarder
bounds before a new launch review.


### Completion bookkeeping and inert qualification refresh

Completion capture keeps the original approved Pod hash. After checking a
successful initializer exit and the exact completed Job, it can restore only
the Job-tracking finalizer and remove only the optional OVN/CNI runtime-status
annotations in candidate copies. It must recover the original hash. It keeps
foreign finalizers in order and rejects changed images, commands, init-data,
identity, network selection and other metadata. The completed Pod must be
ungated and assigned to the approved node. The search has a fixed limit.
Launch hashing, staging and gate-release checks keep their existing behavior.

An inert snapshot refresh has a separate platform check. It validates the same
approved public object identities, full content hashes, confidential peer-pod
settings, Trustee readiness and reference values. It can accept an exactly
empty qualification ConfigMap, including the API form that omits empty data.
Its approved digest must still match the logical empty map. Malformed values,
binary payloads and partial qualification records fail.

Only the existing inert transition uses that check. All transition checks for
cleanup, detached disks, unchanged launch inputs, native guards, expiry and
write conflicts remain required. The operation can update public headers and
carry a valid existing initialization record. It cannot create an initial
qualification or Pod launch approval. Standard deployment and the Make,
GitOps and RHDH preflight paths still require the full qualification record.
These source changes require a reviewed host-runtime and measured-boundary
update before they can be used on the live cluster.


Source validation for these lifecycle fixes: 1,998 tests passed and two were
skipped. The entire transition rejection matrix runs with qualified, explicit
empty and API-omitted empty qualification data. The live source/runtime and
approval boundaries have not been updated. A source push, host runtime build,
inert deployment and fresh measured artifacts remain separate reviewed steps.

### Credential-free initializer result (2026-12-03)

One reviewed initializer ran on the confidential `kata-remote` runtime. Azure
created one `ConfidentialVM` that matched the OSC PeerPod. The work, gate, and
audit disks attached. Trustee returned HTTP 200 for the registration's public
`image-policy` resource. No provider credential was used.

The guest then rejected the `azure-disk-helper` `CreateContainerRequest` by
policy. The initializer timed out before completion. The exact guest-policy
field mismatch is unknown. This run does not qualify guest storage mounts, a
synthetic Vault-to-Trustee credential, NVIDIA inference, or a full SAW
workspace.

Normal foreground cleanup removed the exact Job and Pod. Azure then showed no
peer VM and all three disks detached. The three PVCs remain Bound. The exact
per-Pod approval fields were removed, and the short-lived Trustee grant
expired at `2026-12-03T10:11:05Z`. Do not reuse it. Compare the actual generated
helper request with its measured guest policy and add a regression case before
another launch.

The retained Kubelet event identifies `spec.initContainers{azure-disk-helper}`
on worker `5w9zf`. It reports only the generic Kata policy denial and no Rego
predicate or OCI field. A filtered worker-journal query found no Kata policy
input trace. The existing helper-policy tests use normalized fixtures and do
not reproduce the ARO request.

The CRI-O adapter now replaces the pinned validator's full-request print in
`allow_create_container_input` with fixed `SAW_POLICY_CHECK` labels before each
existing check. It also marks the SAW identity, storage, environment, request
normalization, and vendor-validation stages. It does not change any allow or
deny expression. Enrollment revalidation restores the exact pinned source
before it checks the source hash. The generated policy no longer prints the
request object from this predicate. Source tests confirm the markers and source
round-trip for both CRI-O profiles.
The local run passed 120 tests; 116 tests were skipped because OPA is not
installed. The diagnostic labels are now deployed. No initializer has used
them. They have not identified which helper field the guest rejected, and they
do not justify another launch. The next approved run must collect the fixed
predicate labels and compare them with the actual helper request and measured
guest policy. The Kata Agent evaluates each guest API request against the
policy and rejects denied requests; see the
[Kata Agent Policy guide](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-the-kata-agent-policy.md).

### Live checkpoint (2026-12-03)

- Fetched upstream `main` at `888a9c01`. It is already included in the clean,
  pushed feature branch; no merge or reset was needed.
- Argo reports `openshell-rhdh` Synced and Healthy at `af4e914d`, and
  `saw-users` Synced and Healthy at `3af590f2`.
- The namespace has no initializer Pod or Job. All three retained PVCs are
  Bound. The `kata-remote` RuntimeClass exists and uses the expected handler.
- The storage and bootstrap admission policies report observed generations
  equal to their current generations. The runtime and runtime-writer policies
  also report observed generations equal to their current generations.
- The live approval ConfigMap still has boundary digest `13291b2d…`. The
  current pinned CRI-O adapter digest is `d9ae7909…`. Rebuild and review the
  measured boundary before any new reservation. Do not reuse the old
  per-Pod approval or expired Trustee grant.
- The saved December 1–2 boundary candidates fail current validation. Their
  Trustee bootstrap source hash is stale. Updating that field in memory still
  leaves launch-policy or storage-boundary validation failures. Rebuild from
  current canonical inputs; do not patch or reuse those candidates.
- The diagnostic source change has not been exercised by a new initializer.
  The exact `azure-disk-helper` rejection field remains unknown. No new Pod,
  VM, provider credential, or Trustee release was created in this checkpoint.
- A local DNS lookup failed during this check. Read-only access later worked
  through the API IP with the API hostname as the TLS server name. Keep
  certificate verification enabled.

### Storage-helper policy source update (2026-12-03)

Commit `c0bc1bef` adds separate schema-3 CRI-O policy rules for the exact
`azure-disk-helper` and `volume-wrapper` roles. The normal workload rule
excludes both names. Each helper rule binds the approved image, UID, command,
user, capabilities, `NoNewPrivileges`, root mode, and metadata to its
generated OCI record. Schema-2 attestation remains unchanged. The storage
contract still requires a RuntimeClass with the `kata-remote` handler, and the
CRI-O identity rule binds each request to the approved runtime profile.

The candidate adapter digest is
`751b1bce8bf5c8a25b3820c3fd47af4433d3b7be238b14fda11931b330d0d3f5`. Both
source locks match it. The focused OPA-enabled suite passed 872 tests with no
skips. This includes tests for both helper roles, changed OCI fields, the
existing lab policy, and the schema-2 boundary.

Read-only cluster checks at `2026-12-03T11:25Z` show `openshell-rhdh` and
`saw-users` Synced and Healthy at `e4478887`. The storage admission policy has
generation and observed generation `28`. The approval ConfigMap still has
boundary digest `13291b2d…`. No initializer Pod or Job exists. All three PVCs
are Bound.

This source update is pushed to `feat/aro-confidential-kata`, but it is not
deployed. The live guest-policy denial remains unexplained until a fresh
credential-free initializer runs against this policy. GitHub API access failed
after the push, so CI status is unknown. No live Pod, VM, Trustee value, or
provider credential was created or changed. The old per-Pod approval and
Trustee grant have expired.

### Argo deployment checkpoint (2026-12-03)

- Argo reports `openshell-rhdh` and `saw-users` Synced and Healthy at
  `248d2ce8`. Their target revision is `feat/aro-confidential-kata`.
- The live `saw-portal/saw-portal-scripts` ConfigMap contains CRI-O policy
  source hash `751b1bce8bf5c8a25b3820c3fd47af4433d3b7be238b14fda11931b330d0d3f5`.
  This matches the current adapter and both source locks.
- The `saw-workspaces-generator` Deployment has observed generation 23 and is
  ready at 1/1. Its script checksum matches the current chart sources.
- The storage, bootstrap, and runtime-launch-writer admission policies report
  observed generations equal to their current generations.
- The launch-approval ConfigMap still has boundary digest
  `13291b2db29f862181a86faa311ae7650905caad59e313bee44dfa0c92c16c9a`.
  No initializer Pod or Job exists. All three retained PVCs are Bound.
- This confirms source deployment. It does not confirm the guest accepted the
  helper rules. The old launch approval and Trustee grant expired. Rebuild the
  Pod-bound approval from current inputs and get a new time-limited launch
  review before another guest run. No live resource was changed in this check.
- GitHub API access remains unavailable from this shell, so CI status is
  unknown.

### CoCo profile and latest cluster check (2026-12-03)

- Upstream `main` remains at `df5f8851`. Feature HEAD is `bbbb4f2a`.
  `ffbd6e76` fixes the synthetic OCI environment fixture. `bbbb4f2a` clarifies
  the CoCo profile mapping. Neither commit changes a chart.
- A direct API request to `104.42.40.177:6443`, with TLS verification against
  `api.r7qdkbk9.westus.aroapp.io`, succeeded. Argo reports `openshell-rhdh`
  Synced and Healthy at `bbbb4f2a`, and `saw-users` Synced and Healthy at
  `ffbd6e76`. Both target `feat/aro-confidential-kata` and have automated sync.
  The API hostname still fails DNS lookup from this Mac.
- The live `saw-portal-sites` map has zero owner entries. The RHDH template
  ConfigMap has the ordinary create form and no confidential create form. The
  launch-approval ConfigMap has only header fields and no per-Pod approval.
  The `saw-hacohen` namespace has no Pod or Job. Its three 1 GiB claims remain
  Bound. `kata-remote` is present with its approved handler and Kata node
  selector.
- The `kata-data-science` profile is workspace content. CoCo also needs Kata
  deployment mode and an owner-approved `kata-remote` name, UID, and placement
  digest. Do not use the default `saw-kata` class for the CoCo path.
- No live resource changed. No provider credential was staged. The helper
  `CreateContainerRequest` denial still needs a fresh, credential-free guest
  run after a new Pod-bound review and a separate time-limited launch approval.

### Initializer readiness check (2026-12-03)

- The live projector configuration reports zero users. This matches the
  intentional empty `users` list. It contains no current owner storage
  contract for a new initializer.
- The launch-approval ConfigMap contains only its public header fields. It has
  no per-Pod approval. No initializer Pod or Job exists.
- Do not assume boundary digest `13291b2d…` is stale only because the CRI-O
  adapter source hash changed. The adapter hash is in the source lock and the
  generated guest policy. Validate the complete current owner contract before
  changing the launch boundary.
- The next test needs a fresh credential-free owner contract and Pod-bound
  approval. Do not reuse the rejected December 1–2 candidates. Use the RHDH
  registration flow or prepare a reviewed owner contract, then run preflight
  and server dry-runs before another launch review.


### Branch and RHDH status (2026-12-03T13:11:54Z)

- Merged upstream main at df5f8851 into feat/aro-confidential-kata in
  fbf5fff2 and pushed the branch. Argo reports openshell-rhdh and saw-users
  Synced and Healthy at this revision.
- The live ordinary workspace template includes the kata-data-science
  profile. The separate confidential template is absent because
  portal.confidentialWorkspaceTemplate.enabled remains false. The live site
  approval object has no owner entries. Do not treat the profile option as
  authorization to provision a confidential owner.
- kata-remote is present. The three owner PVCs remain Bound. No initializer
  Pod or Job exists. The previous credential-free guest run denied
  azure-disk-helper at CreateContainerRequest; the exact predicate remains
  unknown. The current helper-specific rules and diagnostic labels are deployed
  but need one fresh credential-free guest run.
- The merge-focused suite passed 441 tests with 4 skipped. The RHDH catalog and
  source-lock checks passed 114 tests. Storage-policy checks passed 93 with 2
  skipped. A fixture correction updated only the synthetic OCI environment
  sample; it did not change runtime policy. No provider credential was used.
- The next live action needs a fresh per-Pod approval and a separate
  time-limited guest-launch approval. Keep the confidential RHDH form disabled
  until the guest and synthetic Trustee gates pass.

### Live status refresh (2026-12-03T14:32:22Z)

- Argo reports `openshell-rhdh` and `saw-users` Synced and Healthy at
  `c743210d8439ba6a96334e77f6a67ba5887ed4ab`.
- The live RHDH template ConfigMap has only the ordinary workspace forms. The
  confidential Kata form is absent. The site map has zero owners. The
  `kata-data-science` profile name does not select Kata mode.
- `kata-remote` is present with the `kata-remote` handler, the approved
  `kata-oc` selector, and 250m CPU / 120Mi memory overhead. The owner namespace
  has three Bound 1Gi claims and no Pod or Job.
- The launch-approval ConfigMap has no per-Pod approval. Trustee has no provider
  SecretStore or ExternalSecret. The previous one-time launch grant has expired.
- The saved 2026-12-02 boundary fails current validation. It first reports
  `ConfidentialBootstrapSourceChanged`. Updating only the source digest still
  reports `ConfidentialStorageBoundaryRejected`. Rebuild the full boundary and
  measurements from current source and live inputs.
- No live resource changed. No VM launched. No provider credential was read or
  staged. Keep confidential RHDH enrollment disabled until current guest and
  Trustee gates pass.

### RHDH Kata profile wiring (2026-12-03)

- The branch now includes a display-only profile allowlist for RHDH. The Kata
  mode lists only `kata-data-science`; the VM profile list stays unchanged.
  The portal still checks each owner against the site-approval Secret.
- The site override enables the ordinary Kata form and keeps the separate
  confidential form disabled. The owner approval Secret contains the live
  `kata-remote` RuntimeClass identity and placement digest, plus the profile
  digest. It contains no provider keys. The `users` list stays empty.
- The RHDH chart suite passed: 88 passed. The latest `upstream/main` is already
  an ancestor of this feature branch.
- Argo is Synced and Healthy at `1ef52644bd58b3b7c2f62f2de7273caa73e4e06e`.
  The live form offers VM and Kata. Kata lists only `kata-data-science`.
  The confidential form remains absent. The old empty, unreferenced
  `saw-portal-sites` ConfigMap was removed after the Secret-backed site source
  deployed.
- This does not make a workspace ready. The portal still has
  `PROVISIONABLE_MODES=("vm",)`. The owner site lacks the full current
  boundary, storage, pinned revision, and Trustee approvals. Do not submit a
  Kata request until those checks pass and the backend mode gate is changed
  after review.
- No workspace was registered. No VM launched. No provider credential was
  read or staged.

### Live checkpoint (2026-12-06)

- Fetched upstream `main` at `df5f8851`. It is an ancestor of
  `feat/aro-confidential-kata`; no merge was needed. Commit `02c5e376`
  contains the PR #180 bridge integration and is the current branch head.
- Argo reports the SAW applications Synced and Healthy at `02c5e376`. RHDH
  and the SAW portal are available. The RHDH home page shows no workspace.
- `kata-remote` exists with the approved handler and `kata-oc` selector.
  Trustee runs in Restricted mode and its KBS Deployment is Ready.
- Namespace `saw-hacohen` is a canary reservation. It has the three retained
  1 GiB claims in `Bound` state. It has no Pod, Job, or SAW workspace registry
  ConfigMap. The launch-approval ConfigMap has only its public header fields;
  it has no current per-Pod measurement approval.
- The owner site has the Kata RuntimeClass approval, but it has no confidential
  attestation approval, Vault credential references, or storage contract.
  `global.confidential.enabled` and
  `trustee.credentialBridge.enabled` remain false. Argo has no `saw-trustee`
  Application, and the Trustee namespace has no bridge `SecretStore` or
  `ExternalSecret`. The existing KBS resource is not the new registration-
  specific bridge resource.
- A source-only change added the PR #180 bridge mapping and readiness checks.
  The targeted suite passed 588 tests; the native resolver suite passed 13.
  Those results do not qualify a live credential release.
- The previous initializer Pod and its one-time launch grant are gone or
  expired. The previous guest run rejected the storage helper. The reviewed
  helper policy fix is now in the deployed source, but no new guest has tested
  it.

**Do not create a workspace yet.** The Kata profile is visible in RHDH, but
confidential enrollment is not approved for this owner. First prepare the
reserved owner contract and bridge mapping, deploy the SAW Trustee application,
stage a synthetic Vault value, and verify the ExternalSecret, KBS membership,
and Trustee rollout. Then run the read-only confidential Kata readiness check.
In parallel, rebuild the initializer boundary and measurement for a fresh Pod;
the prior Pod approval and launch grant cannot be reused. Request a new,
time-limited launch approval before starting that credential-free guest test.

### Live status refresh (2026-12-06)

- Upstream `main` remains at `df5f8851`, and it is an ancestor of the feature
  branch. Commit `a469ff46` is pushed to `feat/aro-confidential-kata`. Argo
  Applications `saw-users` and `saw-trustee` are Synced and Healthy at that
  revision.
- The RHDH backend allows `vm` and `kata`. The owner site approves
  `kata-data-science` and `kata-remote`, but auto-enrollment remains disabled.
  Its site record contains only profile/runtime approval fields. It has no
  stack revision pins, bootstrap egress, confidential attestation contract,
  Vault references, Trustee bridge references, or storage contract.
- The deployed shared defaults contain profile image overrides and enrollment
  settings only. They do not provide the policy and network inputs that the
  portal preflight checks. Do not treat a visible Kata option as a passed
  preflight.
- The last RHDH request, PipelineRun `saw-create-pfzgf`, failed in its
  registration task with the safe reason `NetworkPolicyRejected`. It created
  no workspace Pod or Job. The required CRDs are now Established, and the
  cluster serves AdminNetworkPolicy at
  `policy.networking.k8s.io/v1alpha1`. This current inventory does not prove
  which check caused the earlier failure.
- The Trustee Application now adopts the existing Trustee installation.
  `TrusteeConfig` remains Restricted and ClusterIP. Its TLS Secret references
  match the existing Secrets. The bootstrap NetworkPolicy denies all KBS
  ingress. The existing Trustee Subscription now uses Manual InstallPlan
  approval and remains at CSV 1.2.1. The bridge CronJob is suspended; there is
  no bridge SecretStore or ExternalSecret. KBS has no new registration-specific
  resource for this canary.
- The nine Trustee chart resources passed a live server-side dry-run before
  push. The parent clustergroup render check passed for enabled and disabled
  modes, including single-source and multi-source applications. The focused
  suite passed 92 tests. Argo then synced the foundation without a manual sync.
- A separate synthetic-only Vault policy, Kubernetes-auth role, and fake test
  value are now prepared for the bridge check. No real key was used. The
  synthetic GitOps mapping is not yet applied, so no ExternalSecret or KBS
  membership has been created. The bridge suite passes 82 tests, and the
  clustergroup check now covers disabled, configured, and staged bridge states.
- Reservation `saw-hacohen` still has the three Bound 1 GiB claims. It has no
  initializer Pod or Job. The launch approval ConfigMap contains only its
  shared header and has no per-Pod approval. No provider credential was read,
  copied, or staged.

**Next gate:** prepare and review the complete owner contract, including the
current stack revisions, network policy inputs, confidential measurements,
storage binding, immutable issuer/subject, and exact Trustee resource mapping.
Then configure the bridge for the reserved registration. First validate Vault
auth, service CA, and exact API/Vault egress with synthetic data. Keep KBS
ingress closed until the staged resource, KBS membership, and Trustee reload
pass. Rebuild the initializer approval from current live inputs and request a
new time-limited launch approval. Do not submit another RHDH workspace request
until the read-only confidential readiness check passes.

### Live Trustee bridge qualification (2026-12-06)

This checkpoint supersedes the earlier same-day bridge status above.

- Upstream `main` remains at `df5f8851`. The feature branch is pushed through
  `c7afb2ad` and remains based on the current `main` ancestor.
- The synthetic-only Vault-to-Trustee bridge passed its live staging and
  rotation check. Two random test values reached the exact synthetic Vault
  path. ESO reported Ready. The scheduled bridge reconciler updated the
  operator-owned KbsConfig, Trustee rolled, and the running KBS repository
  matched each expected value. No value or digest was printed.
- GitOps ownership checks passed. Argo restored the bridge CronJob's committed
  schedule after a temporary schedule change. A hard Application refresh and
  replacement of the single Argo application-controller Pod both recovered.
  `saw-users` and `saw-trustee` returned to Synced and Healthy. The bootstrap
  KBS ingress policy stayed closed.
- The test mapping was removed. The bridge detached its KBS resource and
  Trustee rolled. The synthetic repository file and volume disappeared. The
  ExternalSecret, retained Secret, SecretStore, and ServiceAccount were
  removed. The exact synthetic Vault data, Kubernetes-auth role, and ACL
  policy were also removed and verified absent. Existing KBS resources stayed
  attached.
- The bridge is disabled with an empty registration map. Its CronJob is
  suspended; its Role has no rules; both bridge-owned egress policies have
  empty allow lists. Trustee stays Restricted and Ready. No real provider key, SAW
  workspace, or confidential VM was used. Temporary token and test-value files
  were removed.
- The focused Trustee bridge suite passed 82 tests. The clustergroup checker
  passed disabled, configured, and staged renders for single-source and
  multi-source applications.

**Do not create a real workspace yet.** The synthetic bridge test qualifies
credential staging and GitOps behavior. It does not prove hardware
attestation, the confidential supervisor, or an RHDH workspace. The owner site
still lacks the complete immutable confidential contract and storage binding.
First investigate the earlier `NetworkPolicyRejected` registration using
current evidence, prepare the exact `hacohen` Vault resource mapping and
measured owner contract, and pass the read-only readiness gate. Then request a
fresh time-limited approval for one credential-free initializer test. Create
the real Kata workspace only after that guest passes and Trustee denies
changed measurements, debug guests, and foreign registrations.

### Live platform preflight (2026-12-06)

This checkpoint supersedes the earlier statement that the current Kata
platform preflight had not been repeated.

- A read-only check of the current cluster passed the OpenShift version,
  RuntimeClass structure, KataConfig, OSC Subscription and CSV, worker
  placement, Agent Sandbox API, External Secrets API, AdminNetworkPolicy API,
  and admission API checks. One eligible worker has Kata installed.
- `openshell-rhdh` and `saw-users` are Synced and Healthy at revision
  `1e16a84f`.
- The live `saw-rhdh-templates` ConfigMap contains the Kata readiness check,
  but it does not contain `create-confidential-kata-workspace.yaml`. The
  deployed RHDH cannot submit the confidential Kata request. The checked-in
  overlay still sets `confidentialWorkspaceTemplate.enabled: false`.
- The owner-site Secret exists. This check did not read Secret data. The
  current owner RuntimeClass digest, confidential attestation contract,
  Trustee resource mapping, and storage binding therefore remain unverified.
- The earlier `NetworkPolicyRejected` registration still has no proven root
  cause. The required AdminNetworkPolicy API now exists, but that does not
  prove which check failed in the old run.
- This check covers Kata platform readiness only. It does not qualify the
  full SAW preflight, confidential attestation, real Trustee credential
  release, or workspace lifecycle. No workspace or VM was created.

**Do not create the workspace yet.** First enable and deploy the confidential
RHDH template after the owner contract and all immutable approvals pass. Use a
supported owner-approval verifier that reports only safe pass/fail results.
Then diagnose the old registration failure and pass the credential-free
initializer test with a fresh, bounded launch approval.

### RHDH confidential readiness result (2026-12-06)

- The signed-in RHDH session ran the GET-only readiness template for
  `kata-data-science`. Task `50460443-1774-497f-9091-54a8ee6e0e71` returned
  `ready=false` with `ConfidentialAttestationNotApproved`.
- The portal checks the owner site's attestation approval before it checks
  the confidential platform, Trustee references, Vault paths, or registration
  reservation. This result proves the owner has no enabled confidential
  attestation approval. It does not identify later readiness results.
- A sanitized field check shows `kata-data-science` is approved and the owner
  entry names `kata-remote` with UID and digest fields. It has no stack policy,
  attestation contract, credential-reference map, or confidential storage
  contract. The readiness check has not verified the RuntimeClass digest or
  any later gate.
- The earlier read-only platform check still passes the general Kata
  prerequisites. It does not validate the owner's RuntimeClass digest or the
  confidential owner contract.
- No Secret data was read. No provider credential, workspace request, or VM
  was created.

**Do not enable attestation with a boolean-only change.** Prepare and review
the complete schema-v2 owner contract from current measurements and live
object references. It must include restrictive launch policies, Trustee and
KBS references, image-signature policy, reference values, qualification, and
the required driver images and revisions. The qualification ConfigMap is
empty, so the first credential-free initializer must produce the evidence
that completes it. Keep the RHDH template disabled for that bootstrap test.
After the measured guest and Trustee negative checks pass, publish the
qualification through the reviewed initializer flow. Then run the GET-only
RHDH readiness template and require `ready=true` before a real workspace
request.

### Live status after refresh (2026-12-06)

- Fetched `upstream/main` at `df5f8851`. It is already an ancestor of the
  feature branch. Fetched the current feature branch at `aa5c3653`, which is
  also the live Argo revision. No newer `main` commits need merging.
- Argo reports `openshell-rhdh`, `saw-trustee`, and `saw-users` Synced and
  Healthy at `aa5c3653`. The Kata runtime classes are present. `KataConfig`
  reports one installed and ready node.
- OLM reported Trustee CSV `Failed: TooManyOperatorGroups`. An older,
  unmanaged OperatorGroup duplicated the Argo-managed group. The old group was
  removed. Trustee CSV `trustee-operator.v1.2.1` then returned to `Succeeded`
  at `2026-12-06T10:48:32Z`; its controller is Ready 1/1.
- The RHDH GET-only readiness task
  `93e4a21f-55ee-4831-8eae-336f7543af4b` returned
  `ConfidentialAttestationNotApproved`. The site record does not enable
  attestation. This check stops before platform, Trustee, Vault, or
  registration checks. The RHDH confidential create form remains disabled.
- `kata-data-science` remains a profile option. This does not approve the
  owner's confidential site contract. Do not submit a workspace request.
- Namespace `saw-hacohen` has no Pods or Jobs. Its three 1 GiB claims remain
  Bound. No provider credential, workspace request, or confidential VM was
  used during this check.
- After rebasing the two local test commits onto `aa5c3653`, the portal suite
  passed 247 tests and the confidential launch CLI suite passed 15 tests.
  The first combined run exposed four fixtures that omitted the required
  `attestation.references` map. The fixtures were corrected and the full
  portal suite passed.

**Next gate:** build and review the complete schema-v2 approval for `hacohen`
from current public references and measurements. Do not enable attestation
with a boolean-only change. Prepare a fresh, gated credential-free initializer
and a bounded launch approval. The RHDH readiness check comes after that
initializer produces qualification; it must return `ready=true` before a real
workspace request.

### Live recheck (2026-12-06)

- GitHub reports `upstream/main` at `df5f88514c585a6fdc48bbd3fecc0c44e10d94a9`.
  It remains an ancestor of the checked-out feature revision.
- Argo reports `openshell-rhdh`, `saw-trustee`, and `saw-users` Synced and
  Healthy at revision `33748b4b2d76131528477cc46533f9256a918590`.
- The live RHDH Application reads `overrides/saw-container-defaults.yaml`
  and `overrides/saw-rhdh-site.yaml`. Kata is in the administrator's mode
  list, but the confidential workspace template remains disabled.
- The `saw-hacohen` owner entry contains only `automaticEnrollment` and
  `kataRuntimeClass`. It has no attestation, credential-reference, stack,
  storage-contract, or prepared-registration fields. Its RuntimeClass name
  and UID match live `kata-remote`, and the class is attachable. The old
  approval digest `8e9def2d…` was later updated, with explicit user approval,
  to the live placement digest `e790c994…`. This update approves placement
  only; it does not provide the missing attestation contract.
- `kata-data-science` is listed in the owner's approved profile set, and
  automatic enrollment remains disabled. The owner has no pinned enrollment
  revision.
- The live RHDH generator has Kata in `SAW_DEPLOYMENT_MODES`. Its shared
  `SAW_CONTAINER_DEFAULTS` contains only `automaticEnrollment` and
  `profileImageOverrides`. It has no stack, attestation, credential
  references, or bootstrap egress.
- This exposes a second readiness blocker after attestation: the shared
  preflight requires a stack policy. For an attested site it also requires
  top-level `bootstrapEgress`. Adding only the attestation contract would
  therefore move the GET-only check to a network configuration failure.
- The four owner admission policies are observed at their current generation.
  Their bindings still use `Deny`; no policy was relaxed.
- Trustee's `KbsConfig` reports ready and contains two existing resource
  entries. No `ExternalSecret` exists in the Trustee namespace, so the live
  cluster has no confirmed owner-specific Vault-to-Trustee bridge for this
  registration. The prepared registration is already listed in KbsConfig;
  preserve that membership and verify the resource object before changing it.
- There is no initializer Pod or Job to resume. The three existing 1 GiB
  claims remain Bound. No workspace request or VM was created.

**Current action:** prepare one complete, reviewed owner contract from live
Trustee, RVPS, RuntimeClass, storage, image, and network inputs. The
RuntimeClass digest update has been approved and applied. Include the shared
stack policy and bootstrap egress that RHDH preflight requires. Then prepare
a fresh, gated credential-free initializer and a new bounded launch review.
Do not create a workspace yet.

The qualification ConfigMap is empty. The RHDH preflight calls
`verify_deployment`, which requires a completed qualification record. The
initializer must produce the evidence that completes this record, so RHDH
readiness cannot be the gate before the first initializer. Keep the RHDH
template disabled during this bootstrap test. After the measured guest and
Trustee negative checks pass, record qualification through the reviewed
initializer flow, then require the GET-only RHDH readiness result to return
`ready=true` before submitting a real workspace request.

### Image and reference qualification checkpoint (2026-12-06)

This read-only check used feature revision `311e1c79`. Argo reported
`openshell-rhdh` Synced and Healthy at that revision.

- `deploy/confidential/source-lock.yaml` still reports `status: blocked`.
  The qualified gateway, supervisor, guest image, and reference-set fields
  remain unset. The native supervisor build is a local candidate, not a
  qualified image.
- The build namespace has gateway ImageStream tags
  `aro-v010` (`sha256:1735aa7e…`) and
  `launch-review-0199e67` (`sha256:d6113524…`). Their BuildConfigs use
  binary source, so the Build records do not bind the uploaded source context
  to a Git revision or context hash. The current gateway patch and chart
  configuration differ from the source at `0199e671`; these outputs cannot
  qualify the current branch.
- The initializer tag `launch-review-7ebbdff`
  (`sha256:ae7cad5b…`) also comes from a binary-source BuildConfig. The
  current initializer container and runtime files changed after
  `7ebbdffb`, and the build does not record an uploaded-context hash. Treat
  this image as an unqualified candidate.
- The `workspace-scope-13a6ca7` image
  (`sha256:66c302ec…`) is a storage helper built from Azure Disk CSI driver
  source. It is not the SAW OpenClaw guest image. The build namespace has no
  supervisor ImageStream or BuildConfig for the current native CDH image.
- Quay could not be checked anonymously from this Mac because `quay.io` DNS
  did not resolve. No registry credential was used. This tool session could
  not reach the Podman machine or Docker daemon, so this check did not build or
  publish images.
- The live per-registration qualification ConfigMap has no data keys. The
  Trustee RVPS ConfigMap exists, but this check did not read or print its
  measurement values. The `saw-hacohen` namespace has no initializer Pod or
  Job. There is no fresh guest evidence to qualify the current image and
  reference set.
- A later read-only validation ran the current branch's
  `verify_reference_values` against the live RVPS data. It passed the required
  SNP measurement names, canonical base64, SHA-256 value format, expiry, and
  canonical digest checks. The verified reference-set digest is
  `6ec5e99e14e5c4e2d091ea951873e3e1caeb2fb522f0ce4bfbe5efdc7c114d66` and
  includes `snp_pcr08`. The measurement values were not printed. This proves
  the RVPS data is structurally valid; it does not bind it to a fresh guest,
  current init-data, or a qualified image. The owner qualification record
  remains empty.
- The last RHDH GET-only readiness result still returned
  `ConfidentialAttestationNotApproved`. The approved RuntimeClass digest
  update did not enable attestation or complete the owner contract.

Do not reuse these internal image tags or historical measurements for a new
launch. Build each current image from a source-locked context with a recorded
revision and context digest. Verify the supervisor, gateway, initializer, and
guest images, then derive references from the exact init-data and image set.
Only after those checks pass should the owner contract and a fresh,
time-limited initializer approval be prepared. No image was built or
published, no Trustee policy changed, and no VM or workspace was created in
this checkpoint.

### Local native supervisor build (2026-12-06)

The current native supervisor source passed the source-lock check after the
`native-credentials.rs` hash was updated to match the pinned integration.
The AMD64 build completed from OpenShell revision
`c2775b8df05619cdd57cb354ea8cd829ec79ee40` using the pinned Rust builder and
runtime base. The local image is
`localhost/saw-confidential-supervisor:local-20261206-311e1c79-r1`, with local
image ID `c026ef3901aef534ee0aa0445930cab883111ee1603ea34958463bbcd68cc875`.

The image passed an isolated `--help` startup check in a read-only container
with networking disabled and all capabilities dropped. No registry login or
provider credential was mounted. This confirms the binary starts and parses
its command options. It does not qualify the CDH exchange, guest image,
attestation, or confidential workspace. The image remains local, unpublished,
undeployed, and unqualified. The source lock remains `blocked`; do not add this
local image ID to a qualified image field.

The image-build script did not build the gateway, initializer, or OpenClaw
guest. The existing binary-source cluster builds still lack a source-context
digest and cannot qualify those images. No qualification record, Trustee
release policy, owner contract, initializer launch approval, VM, or workspace
was created by this build.

### Native credential tests and initializer build (2026-12-06)

The documented SAW native credential tests passed: 13 passed, 0 failed. The
first run could not bind localhost mock servers in the restricted shell. The
same command passed after loopback access was allowed. OpenShell's
`confidential_provider_contract_tests` also passed in the disposable checkout
at the pinned source revision, with the SAW patches applied: 1 passed, 320
filtered out.

The initializer image was built locally for `linux/amd64` from an allowlisted
context. Its context manifest digest is
`1b7a15a3de449c0c7930064ff43fb0d67f981da7c29a5fd4bb35828d37595ecb`. The
local image tag is
`localhost/saw-confidential-initializer:local-20261206-ac55901f-clean`, with
image ID `52b843a4e6efbe5ae19a1fc6cca035ae686e81a64c792e03dad21b799f7dd477`.
The build-time configuration validation and a separate read-only, network-
disabled import check passed. The final context contained no Python bytecode
files. It excluded `.env`, kubeconfig files, Git data, and credentials.

This confirms local build and import behavior only. The initializer image is
unpublished, undeployed, and unqualified. The gateway candidate was built
later, but it also remains unqualified. The OpenClaw guest still needs a clean,
source-bound build. No launch approval or guest evidence was created.

### Local patched gateway build (2026-12-06)

The gateway binary compiled from OpenShell revision
`c2775b8df05619cdd57cb354ea8cd829ec79ee40`, with the source-locked SAW
patches and native credential resolver. The patch hashes are recorded in
`deploy/confidential/source-lock.yaml`:

- `openshell-confidential.patch`:
  `d936e886a1001995030c931b9ee1c41aabe02cbe050573366d4b23c985d828b2`
- `native-supervisor.patch`:
  `b326da85e323900ab9f6687191f567d1d86e91201e6b95801195fd2795948bf2`
- `native-credentials.rs`:
  `fe0d3626371b241db8d75136f20b9c014c916b6fd4e84c9bb4c03f3c524c8f98`

The build used the pinned AMD64 Rust 1.95 Trixie image
`docker.io/library/rust@sha256:f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3`,
CMake `3.31.6-2`, and OpenShell's documented
`defaults-without-telemetry,vendored-z3` features. The runtime uses pinned
Distroless base
`gcr.io/distroless/cc-debian13@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2`.
The gateway binary SHA-256 is
`709dac70cd4c083fbdf2e0d26c0bcb7564a2a4d5299539dbe2a124c9cd1ce647`.

The local AMD64 image is
`localhost/saw-confidential-gateway:local-20261206-c2775b8-311e1c79`.
Its Podman image ID is
`2d36c38e1fb05564c13d8e700398c315c4d7f32fcb835f584fcd743e741b9229`,
and its local image digest is
`sha256:2205f326259935a209334a7a42e448bd32be54f874fe723ca9d7872d9680470f`.
It passed `--help` in a read-only container with no network, no capabilities,
and `no-new-privileges`. The initial link failed because the default build
expected system Z3. The corrected build used the vendored-Z3 feature from the
upstream gateway Containerfile.

This is a local build and argument-parsing check only. The image is
unpublished, undeployed, and unqualified. It has not passed service startup,
cluster admission, confidential placement, attestation, Trustee release, or
workspace tests. `source-lock.yaml` remains `blocked`, and
`qualified.gatewayImage` remains unset. Do not use this image for an owner
contract or a live launch. The OpenClaw guest image and current complete owner
contract remain open work.

### Live ARO checkpoint (2026-12-06)

The current read-only check used the ARO API IP with the API hostname set as
the TLS server name because DNS lookup of the API hostname failed in this
shell. No Secret data or application logs were read.

- Argo reports `openshell-rhdh` Synced and Healthy at
  `ac55901f3d3d7fef984aa88b8e6bf7883b79945e`. This predates the local
  documentation-only commit `d4b6cfc3`; the commit changes no deployed image
  or Helm value.
- Namespace `saw-hacohen` has no running Pods or Jobs. Its workspace, gate,
  and audit PVCs remain Bound. No guest mounted them in this check.
- The owner qualification ConfigMap
  `saw-hacohen-db18e82a3701f9d5-qualification` has no data keys. The launch
  approval ConfigMap exists, but it does not establish completed guest
  qualification.
- Trustee's `saw-trustee-kbs-config` reports `isReady: true`. The
  `saw-trustee-bridge-29942471` Job completed successfully. No relevant
  ExternalSecret exists in `trustee-operator-system` or `openshell-agents`.
  These facts do not prove a registration-scoped Vault-to-KBS mapping,
  credential refresh, guest attestation, or credential release.

The local gateway image build does not remove these live blockers. The
qualification record and complete owner contract remain missing. Keep
`source-lock.yaml` at `status: blocked`; all qualified image and reference
fields remain unset. Before another guest launch, assemble and review the
owner contract, prove the registration-specific Trustee resource mapping, and
prepare a fresh bounded initializer approval. No workspace or VM was created
by this read-only check.
