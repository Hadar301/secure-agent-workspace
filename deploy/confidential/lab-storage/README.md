# Experimental Azure peer-pod storage lab

Status: **experimental and unqualified**. This component is not part of the
SAW pattern. It must not carry provider credentials or production data.

This lab tests an alternative to waiting for a documented Red Hat ARO storage
procedure. It does not establish Red Hat support. It does not replace the
ARO-managed Azure Disk CSI deployment, driver name, socket or StorageClass.

## Design and limits

The chart uses one registration, one test namespace and one canary worker.
Each release has its own CSI driver name, socket, RBAC and StorageClass.
The backend uses the installed vendor Azure Disk image by digest. The wrapper
uses the pinned Cloud API Adaptor source and the reviewed isolation patch.
See `source-lock.yaml` for the source and build inputs. A completed image build
is not proof that a guest can mount a volume.

The wrapper rejects foreign claim namespaces, foreign staging paths, CSI secret
references and credential-bearing CSI requests. The guest can update a volume
record only with a Pod-bound identity that matches its recorded Pod UID.
The node registrar and health probe use the wrapper socket owner UID. The
probe drops all capabilities and mounts only the socket, not the Azure config.
These controls supplement RBAC. They do not remove the trust placed in the
privileged host plugin or a guest helper with storage access.

The host plugin requires privileged access to the selected worker's kubelet
mounts, devices, CSI registration directory and Kata direct-volume registry.
The backend runs outside the confidential VM. It uses an Azure configuration
Secret in the lab control namespace. This is an infrastructure credential;
it must not contain an NVIDIA key. Neither the driver nor the guest receives
Kubernetes Secret read permissions through this chart.

An explicit init container creates the `/var/lib/kubelet` direct-volume marker.
The marker tool refuses foreign ownership, symlinks, changed contents and removal
while sandbox references remain. **Only one lab registration can own this marker
on each worker.** This design does not yet qualify two owners on the same worker.
Do not remove or replace an existing marker to bypass this check.

A guest helper is also required. Its image, commands, privileges, mount targets,
API identity and network access must be part of a reviewed measured policy.
The current chart does not deploy this helper or a guest Pod. Do not relax the
normal SAW launch policy to admit an unmeasured helper.

## Build and local checks

Build `Containerfile` with a repository-root build context. It fetches the exact
upstream revision, checks the patch hash, runs Go tests, and builds static AMD64
binaries. Its context needs only the public lab source files. Do not include a
local credentials directory or a values file with secrets.

```sh
uv run --locked pytest tests/charts/test_peerpod_csi_lab.py tests/test_peerpod_storage_admission.py
helm lint charts/saw-peerpod-csi-lab
```

Record the build UID, source hashes, test result and output digest in the private
acceptance record. Use a digest for each chart image. Keep site values, personal
registry names and live results outside Git.

## Install stages

1. Read the current managed driver UIDs and specifications. Save a hash baseline.
   Check that the proposed namespace, release, driver, StorageClass and policy
   names do not exist. Stop on a collision. Do not adopt an existing resource.
2. Prepare public site values from the chart defaults. Set `enabled: true`,
   `activate: false`, and `enforceGuards: false`. Pin all six images. Supply the
   exact API endpoint CIDRs and an ordinary lab Azure resource group.
   `wrapperBuildNamespace` can grant image pulls to the two lab service accounts.
3. Verify the `PeerpodVolume` CRD. If absent, create the supplied CRD after a
   server dry run. If present, compare its schema and ownership. Do not replace
   an existing CRD without a separate review.
4. Render the chart. For a new release namespace, create only its rendered
   Namespace with Helm release ownership metadata. Then install the chart.
   Both namespaces have Helm's `keep` policy. Do not copy the Azure credential.
   Confirm controller replicas and scheduled node Pods are both zero.
5. Wait for the four admission policies to pass server type checking. Enable
   `enforceGuards`, with `activate` still false. Run the checker:

   ```sh
   uv run --locked python scripts/check-peerpod-storage-admission.py \
     --context "$LAB_CONTEXT" --values "$LAB_VALUES" \
     --output "$LAB_ADMISSION_RESULT" --exercise
   ```

   The checker creates one public `PeerpodVolume` record. It tests claims,
   volumes and guest updates with server dry runs, then removes its own record
   with a UID precondition. It never reads a Secret. It verifies that dry-run
   resources and updates did not persist. Impersonation tests do not qualify
   the claims from a real guest token; test those separately inside the guest.
6. Prepare an exact activation and rollback proposal. Get review for the new
   credential location, privileged node plugin and shared mount marker. Do not
   set either acknowledgement to true before this review.
7. After approval, copy only the dedicated Azure identity's required fields into
   the lab configuration Secret. Do not print the value. Set both
   `acknowledgePrivilegedNodeAccess` and `acknowledgeGuestKubeletMarker` to true,
   then set `activate: true`. Verify only the selected worker runs the plugin.
8. Before a guest launch, verify the measured helper policy, image signatures,
   Trustee reference values, API identity and restricted network rules. Launch
   one credential-free guest. Stop after a failure and collect safe evidence.

No real workspace request is allowed until guest volume transport and normal
cleanup pass. The chart retains disks. Do not assume uninstall removes data.

## Actual Pod-bound API identity check

After the host stage is ready, run this check with the lab registration:

```sh
uv run --locked python scripts/check-peerpod-storage-identity.py \
  --context "$LAB_CONTEXT" --registration "$LAB_REGISTRATION" \
  --output "$LAB_IDENTITY_RESULT"
```

It creates a Pod with a scheduling gate and no runtime class. The Pod never
runs. The API issues a short-lived token bound to its UID. A SelfSubjectReview
must confirm that exact identity before the checker uses it. It then tests an
own-record update and rejects foreign Pod and disk updates with server dry runs.
The token stays in memory. Temporary objects are deleted with UID preconditions.
This does not qualify guest API connectivity or attestation.

`guest.Containerfile` can package the vendor driver tools and the lab wrapper
in one guest image. Supply only approved digest references for both build
arguments. It contains no cloud configuration, Kubernetes token or provider key.
Sign the resulting digest and verify it before admitting a guest. The resulting
image remains experimental until the measured launch and mount checks pass.

## Measured lab policy preview

`scripts/peerpod_storage_contract.py` defines one closed Pod shape. It is a
separate administrator tool. The normal SAW compiler still rejects this shape.
It does not add a portal option or enable confidential workspace enrollment.

The disk helper has guest mount authority. The wrapper runs as root with all
capabilities dropped and a read-only projected API token. The application runs
as a non-root user and has no API identity mount. Every role uses one signed
image digest and a fixed command. Unknown fields, extra roles, changed tokens,
foreign claims and new mounts fail validation.

The generator adapter removes only verified API-only controls and projection
sources that the pinned parser cannot read. It resolves the four known downward
fields to the reviewed Pod name, namespace, UID and worker. The original Pod
keeps those fields and all projection sources. Numeric UID, privilege,
capabilities, seccomp and mount authority remain in the generator input.

The lab compiler calls the canonical CRI-O converter. It then adds a separate
role-specific UID and no-new-privileges guard, an exact Pod UID, and direct mount
sources. Only the disk helper gets shared root propagation. The application
gets slave propagation. Host execution, policy replacement, stream access and
diagnostic requests stay denied. Its changed rule prefix cannot pass normal
SAW enrollment validation.

Before using it, verify the selected runtime has
`privileged_without_host_devices=true`. Do not permit host devices or loosen
that runtime setting. The reviewed generator settings permit CloseStdinRequest
for normal lifecycle handling. Record this one change from vendor defaults;
keep the other host-control defaults denied.

Generated preview identities are not reserved Kubernetes or volume identities.
They must never be used for a guest launch. The actual Pod must pass server
admission and be held by a scheduling gate while its real UID and volume name
are bound into the measured policy. Verify fresh reference values before release.
A preview that compiles is not proof of a guest mount or a complete workspace.

## Acceptance gates

- The managed CSI specifications and identities stay unchanged.
- Only the lab namespace can request its StorageClass.
- The driver rejects foreign claims, paths, disk records and CSI secret input.
- The actual guest token cannot change another Pod's record.
- Each mounted filesystem supports the configured UID/GID and a read-only mount.
- Three separate volumes support the SAW workspace and standard audit paths.
  Check actual log writes; do not apply the obsolete inode-sealing requirement
  to the default `localAudit` path. Signed receipts need separate qualification.
- A restart and a recreated VM preserve public test data.
- Normal Pod, PeerPod, Azure VM, volume attachment, CSI record and runtime cleanup
  completes. Allow for the configured kubelet stopped-container retention time.
- A second registration cannot use the first registration's disk or marker.
- Trustee, Argo CD and the SAW foundation remain healthy.

Keep `realCredentialUseAllowed: false` until these checks pass. A successful
admission dry run is not a successful mount or attestation test.

## Rollback

1. Keep the lab CSI components running while deleting the guest normally.
   Wait for detach, PeerPod and Azure VM removal. Do not force-delete or restart
   CRI-O to make a failed cleanup appear successful.
2. Confirm there are no live attachments, guest processes or runtime sandbox
   references for this registration. Save identifiers and safe status reasons.
3. Set `activate: false`. Wait for the controller and node Pods to stop.
4. Run the same pinned image's `/saw-lab-marker --mode=remove` in a reviewed,
   canary-only privileged cleanup Job. Mount only the direct-volume registry.
   Pass the same registration. Stop if the tool reports a foreign owner, changed
   marker or remaining sandbox reference. Never remove the registry recursively.
5. Uninstall only this release. The namespaces and disks remain. Confirm the
   managed driver baseline still matches. Remove the lab credential copy and
   pull binding after checking ownership; preserve the original OSC credential.
6. Review retained PVCs, PVs and Azure disk IDs before deleting test data. Remove
   only the lab's detached disks and empty namespaces. Do not delete shared
   Secrets, the original Azure identity, its roles or ARO-managed resources.
7. Remove the CRD only if this lab created it and no instance exists in any
   namespace. Preserve it if another application now uses it.

If normal detach fails, stop and diagnose it with the storage components still
available. Do not change host software or the confidential runtime as rollback.

## Admitted guest policy input

Reserve the test Pod behind its scheduling gate. Compile the launch policy from
the admitted Pod, with its actual UID and bound PV. The lab adapter accepts only
the pinned peer-pod webhook conversion and known OpenShift API defaults. It keeps
the admitted VM sizing and the one-VM resource allocation. Unknown fields or
changes to privileges, projections, placement and mounts fail closed.

The generator does not support the inherited Pod seccomp field. The adapter
removes that field only after it verifies each container's explicit profile.
The disk helper retains Unconfined; the wrapper and application retain
RuntimeDefault. The adapter does not change the deployed Pod. An offline preview
is not a launch approval. Production enrollment remains disabled for this lab.

The volume monitor must use a namespace-scoped informer. Filtering objects after
a cluster-wide list is insufficient with namespaced RBAC. The lab patch rejects
an empty or invalid namespace and scopes both the list and watch requests. Its
HTTP regression test checks the actual API paths. Do not grant cluster-wide
volume-record access to hide an informer configuration error.

A Bound claim or an attached VolumeAttachment does not prove guest access. The
wrapper returns a placeholder publish response before it attaches the disk to
the peer VM. Qualification requires the real VM identity, provider-specific device identification,
completed guest stage/publish operations, and an application write/read result.
Do not report the placeholder response as Azure disk attachment.

OpenShift adds public build name and namespace variables to each built image.
The compiler validates these two values as DNS labels and keeps their exact
values in the measured launch policy. A new build may change these labels.
All other base image environment variables retain their pinned hash. Missing,
duplicate, invalid or unknown environment values fail closed.

Before removing a scheduling gate, call `launch_input` on the actual Pod. This
check imports the production init-data annotation constant. It rejects a missing
key, a wrong key, duplicate aliases, malformed or oversized compressed data, and
a digest mismatch. Local policy generation and a healthy guest do not prove that
the runtime received init-data. Record fresh attestation evidence separately.

The reviewed helper makes CRI-O mark the infra container as a privileged runtime
context. The lab policy requires that exact pause annotation. Application OCI
requests must omit it or set it to false. This exception is confined to the lab
compiler. The production CRI-O policy still rejects privileged runtime contexts.
The handler must continue to exclude host devices.

The lab compiler also checks CRI-O's guest-local `emptyDir` representation.
The helper socket and temporary directory use the `local` storage driver.
Their paths must select the same sandbox ID. Their type, options, group and
storage count remain fixed. A foreign sandbox path fails the policy.

The privileged disk helper has a separate, fixed CRI-O mount and capability
layout. Only this role can use the bounded `container_file_t` MCS mount label.
The label does not prove workspace identity. The wrapper keeps all capabilities
dropped. Complete portable helper requests test the pinned vendor validator,
including rejected command, identity, capability and storage changes. These
checks do not qualify live storage or enable production enrollment.

Guest staging keeps one operation in flight per volume. The wrapper limits a
backend connection to 10 seconds and the whole operation to 90 seconds. It
retries only a missing backend or device, with a delay and at most 30 attempts
inside that same time limit. Other failures stop immediately. A failed operation sets
`status.state: nodeStageVolumeFailed` and a finite `status.reason`. The reason
can identify a backend connection, request, timeout, device or mount failure.
It never contains the backend error text. Before a status update, the wrapper
checks the current Pod, volume, VM and target identities with a fresh resource
version. A replacement registration receives no update.

These diagnostics do not grant access to provider credentials or host execution.
The live Azure test reached real disk attachment. Guest staging and an
application write remain unqualified.

A missing-device result can include bounded counts of visible SCSI devices,
devices on low-numbered SCSI hosts, and Azure virtual disks. It includes no
serial numbers, paths, device descriptions or other device identifiers. These
counts are diagnostics. They do not establish attested workspace identity.

## Azure guest data-disk links

The lab guest helper includes `saw-azure-disk-links`. It runs after the guest
`devtmpfs` mount and before the unchanged vendor Azure Disk driver. The startup
command is part of the measured launch policy. A previous guest policy cannot
admit the changed command.

The initializer uses the data-controller ID defined in Microsoft's
[Azure storage rules](https://github.com/Azure/WALinuxAgent/blob/master/config/66-azure-storage.rules).
It creates only `/dev/disk/azure/scsi1/lun<N>` links inside the disk helper's
existing guest device mount. SCSI host numbers alone cannot identify data disks.
Boot and unknown controllers are excluded. The initializer checks the vendor,
model, whole block device, sysfs containment, unique LUN and existing link target.
It refuses partitions, ambiguous devices, directory symlinks and foreign links.
This remedy accepts only SCSI host IDs 0–3. A different host layout is rejected
because the vendor scan runs before its Azure-link fallback.
It never formats, mounts or removes a disk. The vendor driver keeps those tasks.
Discovery ends after 90 seconds. Errors use finite codes without device names.

This addition changes the signed helper payload and measured startup command.
It does not add guest mounts, capabilities, API permissions or host changes.
A fresh image signature, measured policy, reference values and public-data
canary are required. This does not qualify real credential use.

## Bounded guest stage and publish

Both guest operations share one retry loop and one per-volume concurrency guard.
Each operation ends within 90 seconds, plus a bounded status update. Only backend
unavailability and device discovery failures receive transient retries. The guest
copies the actual controller publish context into both CSI requests.

Status updates read the latest resource version. They check the original Pod,
volume, VM, staging path, target path and expected protocol state. A late result
cannot overwrite another registration or a later operation. Publish failures use
`nodePublishVolumeFailed` with finite reasons such as `GuestPublishTimeout`,
`GuestPublishPermissionDenied` and `GuestMountFailed`. Backend text stays excluded.
These status checks do not prove a successful non-root write or persistence.

## Explicit primary and supplemental groups

Each role declares `runAsGroup` equal to its numeric UID. The Pod requires
`supplementalGroupsPolicy: Strict`; the selected worker must report support.
The application uses only its declared primary group and Pod fsGroup. It does
not receive image-derived membership in group 0.

The pinned generator still retains image group 0 in its generated group list.
The lab compiler accepts only this known artifact or the exact declared list,
then removes the undeclared group. It rejects unknown groups and mismatched
primary IDs. The measured policy compares the resulting numeric groups exactly.
The complete application OCI request joins the helper request fixtures. Tests
reject group 0, another primary group and undeclared supplemental groups.

## Application evidence without log access

The measured test command first runs the helper's read-only
`--verify-work-mount` mode. It requires a whole ext4 read-write `/work` mount
whose kernel device number matches the single Azure data-controller disk at
LUN 0. Boot disks, overlays, subdirectories, read-only mounts and extra data
disks fail. The verifier reads sysfs and mountinfo; it opens no block device.

The command then writes and reads a fixed public marker. Exit 0 means all
three checks passed. Exit 40 means mount verification failed, 41 means the
write failed, and 42 means the read check failed. The observer must also see
CSI publish completion. It does not depend on stdout, and the guest policy
continues to deny log streaming. This first-write test does not qualify
persistence across a replacement VM.

The guest wrapper reads the current volume identity and state before it acts.
After disk staging succeeds, it reads the record again and publishes the disk
in the same reconciliation. A second watch event is not required. Changed Pod,
VM, disk, request, resource UID or target inputs stop the handoff. Each storage
operation retains its own deadline. A passing unit test is not live proof of
publication, application access or persistence.

The shared socket volume is a Pod-owned emptyDir. Kubernetes can create its
root directory with mode 2777. The service checks its root ownership and type;
it does not change that directory's permissions. The closed Pod contract mounts
it only in the two root roles. The service creates its socket as 0600 and still
requires kernel-reported peer UID 0. A private, fixed startup-failure file lets
the wrapper report safe errors when the CSI backend never starts. Unknown,
foreign-owned, symlinked or oversized diagnostics are ignored.


## Three-volume lab development

The approved lab can bind exactly three public disks: work, gate and audit.
Both the seed and fresh-VM component tests passed on 2026-11-29. Production
enrollment remains blocked. The single-disk path remains available for
regression. Startup reliability and termination-message transport remain
unqualified; see the public confidential Kata runbook for the test limits.

The measured command pins the role, full disk ID, PV/PVC UIDs and storage-record
UID for each entry. The launch gate verifies PV and PVC UIDs. The guest uses
only its existing namespaced record permissions. It binds each protected CSI
response to the approved record, Pod, disk, target and unique LUN. It does not
request permission to read PVs, PVCs or Secrets.

The root wrapper publishes complete public plan bytes through the existing
private socket volume. It never replaces an existing plan path. The helper
accepts only a root-owned mode-0600 regular file with the approved identities.
It waits for the complete controller/LUN set before starting the unchanged
vendor driver. No extra host mount, capability or network listener is added.

The seed test uses three writable mounts and fixed public markers. A fresh VM
must read every marker before it writes. It then checks writable work, a fixed
audit append, and EROFS from a gate write attempt. EACCES is not sufficient.
The gate must also be a read-only ext4 data-disk mount. This does not establish
cryptographic disk integrity, signed audit receipts or production reliability.

## Approved lab filesystem ownership gate

The existing privileged guest helper can run a local ownership service beside
the unchanged vendor CSI binary. Its mode-0600 Unix socket accepts only UID 0
and one bounded request at a time. It has no API token or provider key and no
network listener. The measured command fixes the Pod, registration, full public
disk resource ID, PV and driver alias. The application has no socket mount.

After vendor staging, the wrapper requires this service before it reports
stage success. The service verifies the exact ext4 data-disk root through an
opened descriptor. It rejects symlinks, foreign devices, subdirectories, ACLs
and changed metadata. Only UID/GID 0 with mode 0755 can change to GID 65534 and
mode 2770. An exact initialized root is verified without mutation. No recursive
operation, formatting, application root privilege or permission fallback is
allowed. A partial or unknown state requires review.

The service reports finite ownership errors. A timeout stops the helper and its
backend. No new host mount, capability or Kubernetes permission is required.
This approval covers the isolated public-data lab only. It does not enable the
normal SAW enrollment schema or qualify three-volume or two-owner operation.

## Optional exact workspace binding

`workspaceBinding: {}` keeps the original lab scope. A non-empty binding is an
experimental extension for one administrator-approved workspace. It does not
install an SAW user or enable confidential storage enrollment. It preserves the
original lab namespaces, service accounts, claims and host plugin settings.

The closed public binding contains schema version 1, registration, workspace
namespace and UID, service account and UID, transport namespace and UID, API
URL and CA SHA-256, and exactly three ordered claim names: work, gate, audit.
Use the actual approved names. Do not derive authority from a label or an
unverified owner string. The guest's measured `--workspace-binding-json` value
and the controller's `SAW_STORAGE_WORKSPACE_BINDING` must agree with enrollment.
The guest also needs the existing exact `--volume-plan-json` identities.

The controller reads only the named namespace and service account identities
for this new check. Before provisioning, it binds the request's `pvc-<UID>` name
to the live PVC UID and requires the retained transport class, Filesystem mode
and ReadWriteOnce access. It rejects a replaced claim or an unknown claim name.

The guest checks the pinned API CA before it sends its projected token. It uses
SelfSubjectReview to verify the service account UID, Pod name and Pod UID. It
does not get Namespace, ServiceAccount, PVC, PV or Secret read permissions.
Its record updates remain subject to the exact Pod UID admission rule. The new
account rule also rejects a changed service account UID and a foreign Pod name.
The volume plan still checks all record identities, disk IDs, paths and LUNs.

The extension consists of `workspace-binding.patch`, `workspace_binding.go`
and `workspace_binding_test.go`. The build verifies their separate source
hashes. This keeps the original lab patch and inventory distinct. For native
macOS tests, use `TMPDIR=/tmp` so Unix socket paths remain within the OS limit.
The Linux build must also pass the root-only tests.

Before live activation, the new closed SAW storage boundary, exact helper Pod
shape, SCC, sequential initializer teardown, startup status and full gateway
integration still need verification. A source or image build pass does not
qualify the real workspace. Do not use provider keys to test this component.

The manual launch command requires `workspaceBinding` in its storage approval
for guest helpers. It compares that binding with the actual wrapper command,
all three exact volume-plan entries, the Pod service account and current UID,
and the current public API CA. It permits only the reviewed projected token,
CA and namespace files on the wrapper. It rejects extra identity environment
variables, alternate kubeconfig input, duplicate flags and foreign token mounts.
A workspace guest loads only its projected in-cluster identity. It does not load
an external kubeconfig. These checks still do not approve the full helper shape.


## Detach error handling in the workspace patch

The supplementary workspace patch fixes the inherited ControllerUnpublishVolume
error path. A failed backend call must not erase the Pod/VM/mount identities or
cached requests. It returns `ConfidentialStorageDetachUnavailable` and leaves the
record for retry. API failures also return fixed errors. Cleanup calls use the
caller context with a 30-second upper bound and keep the original request intact.
A conflict after spec cleanup can retry the status reset without an empty VM
detach. Unknown or missing active VM identity fails closed.

Native tests exercise real local gRPC and API handlers for success, backend error,
API denial, spec conflict, status conflict/retry, wrong VM identity, cancellation
and a cached state with a known VM. The deployment remains unchanged. Rebuild
and qualify normal cloud detach before updating any qualification marker.
