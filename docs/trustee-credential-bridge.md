# Registration-specific Vault credential staging

The optional bridge stages one selected Vault KV v2 field into one Trustee
resource for a declared installation, owner, registration, guest role, and
purpose. It also requests an operator-managed KBS rollout when that staged
Secret changes. It does not approve guests or release credentials to them.
Keep the bootstrap KBS NetworkPolicy closed throughout this stage.

## Configuration and identity

First install the [optional Trustee foundation](trustee.md), Vault, and
External Secrets using the normal pattern. Vault must be initialized,
unsealed, and reachable over verified HTTPS. Its Kubernetes authentication
mount must already be configured; Vault's server identity needs TokenReview
permission. The bridge does not change that shared authentication mount.

The enabled Trustee Application loads `overrides/trustee-registrations.yaml`
after the shared confidential values. This dedicated file defaults to disabled
and is the source of truth for the bridge's public settings. To stage a canary,
edit it using actual reserved IDs and the identity provider's immutable issuer
and subject. For example, the following IDs are illustrative:

```yaml
trustee:
  credentialBridge:
    enabled: true
    installationID: 802fe583-9329-54b6-b5b4-7be58ec171f3
    kubernetesAPI:
      serviceCIDR: 10.96.0.1/32 # example only; use this cluster's Service IP
      port: 443
    registrations:
      a8cb6cbd0eb62f31:
        owner:
          issuer: https://identity.example.test/realms/saw
          subject: alice-immutable-subject
        resources:
          inference:
            guestRole: supervisor
            property: api_key
          browser-proof:
            guestRole: notebook
            property: proof
```

`global.confidential.enabled` must also be true. An enabled bridge with that
capability off fails Helm validation.

Set serviceCIDR to the exact Kubernetes Service IP as /32 or /128. Read it
with:

    oc get service kubernetes -n default -o jsonpath='{.spec.clusterIP}'

The chart and bridge reject a broad CIDR. The bridge also checks that the
runtime-injected KUBERNETES_SERVICE_HOST and HTTPS port match this approval.
This network policy depends on the cluster network plugin's handling of
Service-IP egress. Verify that path on the target cluster before enabling the
bridge. The bridge uses the injected Service IP, so it needs no DNS egress.
Do not add general DNS or public egress to make this check pass.

Registrations accept the existing SAW
hex identifier format or a lowercase UUID. Owner names and Kubernetes labels
are not identity proofs. These are administrator-owned staging records;
enrollment reservation and attested identity binding are subsequent integration
work. Never accept this configuration directly from an untrusted workspace.
The reserved `inference` purpose requires the supervisor role; `browser-proof`
requires the notebook role. Other purposes require an explicit supported role.

Each resource name is `saw-cc-` plus 56 hexadecimal characters of SHA-256 over
the JSON array `[installationID, issuer, subject, registrationID, guestRole,
purpose]`. The 224-bit suffix fits the operator's 63-character volume-name
limit. Names do not depend on credential values or versions. Changing an owner
also changes the Vault path, preventing a new owner from aliasing an old entry.

With defaults, each mapping has:

```text
Vault mount:         secret (KV v2)
ESO relative path:   hub/saw-confidential/<installation>/<registration>/<role>/<purpose>/<name>
Vault HTTP ACL path: secret/data/<ESO relative path>
Selected field:      the configured property, for example api_key
Trustee Secret:      trustee-operator-system/<name>, data key value
KBS resource:        default/<name>/value
CDH resource URI:    kbs:///<KBS resource>
```

The exported mapping includes `vaultPath` and `kbsResource`; use those exact
strings rather than reconstructing or truncating names. The ESO key is relative
to the configured mount and deliberately omits its `/data/` API segment.
No provider keys, Vault tokens, or certificate private keys belong in values.

## Bootstrap Vault access and stage a value

Commit the public configuration and sync the Trustee Application. It creates
one ServiceAccount, namespaced SecretStore, and ExternalSecret per resource,
plus a scheduled reconciler. The SecretStores will remain unready until the
Vault policies and roles exist.

Export the public configuration:

```bash
oc -n trustee-operator-system get configmap saw-trustee-bridge \
  -o jsonpath='{.data.config\.json}' > /tmp/trustee-bridge-config.json
```

Run the administrator bootstrap helper with an authorized Vault token file
and the CA for the chosen endpoint. The example uses Vault's externally
reachable Route; the SecretStores continue using the configured internal
Vault service. Use the site's actual hostname and trusted CA:

```bash
uv run charts/saw-trustee/files/bridge.py bootstrap \
  --config /tmp/trustee-bridge-config.json \
  --token-file /secure/path/vault-admin-token \
  --ca-file /secure/path/vault-route-ca.crt \
  --vault-server https://vault-vault.apps.cluster.example.test
```

The helper creates an exact-path read policy per resource and a Kubernetes
auth role bound to that resource's ServiceAccount and the Trustee namespace.
It does not grant wildcard reads, KV listing/writes, or the default Vault
policy. ESO also receives the exact `auth/token/lookup-self` read and
`auth/token/renew-self` update permissions to inspect and renew its own token.
Tokens use the configured audience (`vault` by default), five-minute
TTL and ten-minute maximum TTL. The existing ESO controller must be allowed
to request tokens for the named ServiceAccounts, as with other Kubernetes-auth
SecretStores. The helper is idempotent and leaves unrelated policies alone.
Its token remains in the administrator's local file and memory; no bridge
workload receives that token.

Red Hat ESO 1.3 installs default-deny egress policies. The bridge adds a policy
in `external-secrets` allowing only the ESO controller to reach Pods labeled
`app.kubernetes.io/name=vault,component=server` in namespace `vault`, TCP 8201
(the pattern Vault's internal HTTPS listener).
Existing operator DNS and API rules remain in place. Configure
`trustee.credentialBridge.vaultEgress` for a different in-cluster deployment.
For an external Vault, set its `enabled` field to false and supply the site's
reviewed provider egress policy. No KBS ingress is added by this rule.

The bridge Pod has a separate NetworkPolicy. It denies ingress and permits
egress only to the approved Kubernetes Service IP and TCP port. The reconciler
does not use DNS. The rule has one host address, not a subnet. Confirm that the
network plugin enforces the Service-IP rule as expected before staging any
credential.

The chart keeps its ESO-to-Vault NetworkPolicy present when the bridge is
disabled or `vaultEgress.enabled` is false. It sets that policy to deny all
egress. This prevents an old SAW allow rule from remaining when Argo pruning is
off. NetworkPolicies are additive, so an external Vault needs a separate,
reviewed site policy to allow its exact path. Verify that policy before staging
a credential.

Using the normal Vault secret-management process, put a generated synthetic
value under the mapping's exact path and configured field. The bridge does
not copy the existing shared/user credential paths or create source credentials.
Initially use synthetic values for every mapping. Only the selected field
reaches the target Secret; an empty value makes ESO template evaluation fail.

Check progress without reading payloads:

```bash
oc -n trustee-operator-system get secretstore,externalsecret
oc -n trustee-operator-system get cronjob saw-trustee-bridge
oc -n trustee-operator-system get jobs
oc -n trustee-operator-system logs \
  -l saw.redhat.com/trustee-bridge=saw-trustee --tail=10 --prefix
oc -n trustee-operator-system get kbsconfig saw-trustee-kbs-config \
  -o jsonpath='{.spec.kbsSecretResources}'
```

## Reconciliation and automatic updates

The reconciler runs every minute by default, with concurrent runs forbidden.
It requires the Restricted profile, the correct operator-owned KbsConfig and
configuration ConfigMap, and the closed bootstrap ingress policy. Its Role can
read only the named SecretStores, ExternalSecrets, and Secrets. It checks the
actual SecretStore server, KV mount and version, CA reference, Kubernetes auth
mount, role, ServiceAccount, and audience. It then checks the ExternalSecret
source field/path and target, and the target Secret's ExternalSecret controller
ownership. Secret requests use the Kubernetes PartialObjectMetadata API:
credential payloads are not downloaded.
ESO also stamps a public source marker into the Secret metadata. The reconciler
requires it to match the configured Vault endpoint, mount, path, and field,
preventing a previously ready Secret from being accepted while ESO is still
applying a changed source mapping. This marker hashes public references, not
credential values.

It updates only its tracked entries in `KbsConfig.spec.kbsSecretResources`.
Unrelated resources, including the operator's demonstration resource, remain
unchanged. A missing, deleting, mismatched, or wrongly owned source is detached
and reported as a failed Job. If an already attached source remains correctly
owned but reports a temporary Ready=False, the reconciler keeps the last-good
KBS attachment only when the Secret's exact UID and resourceVersion match the
verified-version checkpoint in KbsConfig metadata. It reports a failed Job
and makes no write for that verified version. If ESO changed the Secret while
it is not Ready, the new version is detached until ESO reports Ready. It waits
for all configured sources to become Ready before requesting a reload.
It never replaces a value with an empty credential.

The installed Trustee 1.2.1 converter copies resource Secrets into KBS storage
only at Pod startup. Updating a Secret alone did not roll KBS in the live
probe. The bridge records the active Secret UIDs and resourceVersions in the
`saw.redhat.com/trustee-verified-versions` and
`saw.redhat.com/trustee-resource-revision` metadata annotations on KbsConfig.
The digest is a change marker, not a credential hash. A KbsConfig membership
change triggers the operator's normal resource update. For a value-only
change, the bridge also changes the revision annotation on the generated KBS
configuration ConfigMap to trigger a rollout.

The operator's existing ConfigMap resourceVersion tracking then changes its
Pod template and rolls KBS. The bridge does not patch the Deployment, edit
configuration data or policy, or run an init-container replacement. Optimistic
resourceVersion tests prevent concurrent changes from being overwritten; the
next scheduled run retries conflicts. With unchanged inputs, it makes no writes
and requests no further rollouts. Requalify this behavior on operator upgrades.

Allow for the ESO refresh interval, the reconciler schedule, and the actual
operator rollout time. A requested rollout or updated Secret alone is not proof
that the running KBS has the new bytes. For synthetic canaries, compare the
expected value with the converted file in the running KBS after rollout, without
printing the payload. This privileged storage check is not attested release.
For real keys, use provider-issued version identifiers and a separately approved
verification procedure; do not collect credential hashes or values as evidence.

## Failure, removal, and trust boundaries

Monitor ExternalSecret readiness, failed bridge Jobs, KBS rollout progress,
and the operator's readiness. Vault outages and missing properties surface
through ESO and the Job. Detachment takes effect through an operator rollout;
old Pods can retain earlier bytes until termination. This is not an immediate
revocation guarantee or end-to-end guest rotation qualification.

To retire mappings, remove them from `registrations` while leaving the bridge
enabled, sync its configuration, and wait for a successful reconciliation and
completed KBS rollout. An empty registration map is supported and does not
grant access to all Secrets. To disable the bridge, first retire its mappings.
Then set enabled: false while retaining the installation ID and sync the
Trustee Application. The chart keeps the CronJob rendered with suspend: true,
sets its own bridge egress policy to deny all, and removes the bridge Role
rules. Keep the installation ID until Argo confirms that suspension. This
only changes the bridge's own policy. Kubernetes NetworkPolicies are additive,
so other allow policies may still permit egress. Prefer a separate change for
the global confidential flag. The KbsConfig annotation
`saw.redhat.com/trustee-managed-resources` tracks only this bridge's names.
Retire all tracked mappings before disabling or removing the bridge.

The Trustee Application deliberately retains resources on disablement and has
automatic pruning off. Removing values does not delete retained ExternalSecrets,
Secrets, Vault roles/policies, or source data. After detachment, explicitly
remove retired ExternalSecrets/SecretStores/ServiceAccounts, retained Secrets,
and their exact Vault auth roles/policies using the site's retirement process.
KBS policy and active guest-session revocation remain separate qualification.

Trustee namespace administrators, Vault administrators, the ESO controller,
and the KBS supervisor boundary remain trusted. The reconciler has only named,
namespace-scoped get/patch permissions; it cannot create Secrets, administer
workspaces, patch Deployments, or modify resource/attestation policy ConfigMaps.
Kubernetes RBAC's named Secret `get` permission technically permits a payload
read, although this implementation requests metadata only. There is no Secret
mount or credential fallback for a confidential workspace. Kubernetes RBAC also
grants patch access to the complete named KbsConfig and configuration ConfigMap;
the code limits its patches to the resource list and metadata. Treat the bridge
code and its ServiceAccount as trusted configuration administrators.

The bootstrap NetworkPolicy remains closed. An overlapping administrator-created
allow policy could open ingress, because Kubernetes NetworkPolicies are additive;
the reconciler checks the bootstrap policy, not the absence of every overlapping
policy. The later attestation integration must establish exact measurements and
registration-specific authorization before adding any workload ingress.

## GitOps acceptance

For the staging milestone, a component deployment can use synthetic Vault
values and keep all confidential guests off. It must still reconcile the
Trustee Application through Argo CD: a Helm render alone cannot prove cluster
permissions, resource ownership, or coexistence with the vendor controllers.

On a disposable qualification cluster, use the generated Trustee Application
with a reviewed Git revision and public canary registration values. Restrict
the project and controller permissions to the required namespaces and resource
types. Keep `prune: false`, `selfHeal: true`, and bootstrap guest ingress closed.
Vault and ESO must already be healthy and their scoped roles bootstrapped.

Require the following before accepting that milestone:

1. The Application is `Synced` and `Healthy` at the reviewed revision. Its
   generated resources include the bridge and the ESO egress rule in the
   separate controller namespace. Existing certificate Secrets remain outside
   chart ownership; ESO owns target Secrets and Trustee owns generated KBS
   resources.
2. Change one synthetic Vault value and observe natural ESO refresh, scheduled
   bridge reconciliation, and a vendor-managed KBS rollout. Check the actual
   repository bytes without printing values, and verify other resources remain
   unchanged. Argo must accept the bridge's changes to vendor-owned resources.
3. Introduce harmless drift in an explicitly chart-owned setting, such as
   temporarily moving the bridge CronJob schedule to a future annual run, and
   verify Argo restores its configured minute schedule. Restore the schedule
   even if the check fails. A server-defaulted field omitted from the chart,
   such as `suspend`, is not a suitable ownership probe.
4. Hard-refresh the Application and replace the Argo controller Pod. Require
   successful reconciliation, preserved resource identities and reload marker,
   no unnecessary KBS rollout, and continued closed guest ingress.

These checks qualify GitOps credential staging. A full SAW deployment, exact
guest measurements, attested resource authorization, guest credential retrieval,
and provider inference remain later acceptance stages.

## Validation and sources

```bash
uv run --locked pytest -q tests/charts/test_saw_trustee.py tests/scripts/test_trustee_bridge.py
uv run scripts/ci/check_confidential_pattern.py --chart /path/to/clustergroup
make test-dependencies
```

Deployment validation includes the enabled bridge graph. The pattern check
resolves the generated child Application's actual values files and exercises
disabled, foundation-only, and staging configurations in both source shapes.

Red Hat documents adding resource Secrets through the generated KbsConfig in
[Customize TrusteeConfig autogenerated resources](https://docs.redhat.com/en/documentation/openshift_sandboxed_containers/1.13/html/deploying_red_hat_build_of_trustee_for_workloads_running_on_microsoft_azure/configure-trustee-overview_azure-trustee#customize-trusteeconfig-generated-resources_azure-trustee).
The [ESO Vault provider documentation](https://external-secrets.io/latest/provider/hashicorp-vault/)
defines namespaced Kubernetes authentication and CA configuration. The broader
[Trustee/ESO integration example](https://confidentialcontainers.org/blog/2026/03/31/integrate-trustee-with-the-external-secrets-operator/)
describes the bridge architecture; its broad sample ACL and HTTP development
Vault settings are not used here. Verify reload behavior against the installed
vendor versions rather than assuming the example proves compatibility.
