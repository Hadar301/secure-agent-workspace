# Native confidential supervisor candidate

Status: source candidate. No image or live workspace is qualified.

`../native-credentials.rs` is the canonical resolver. This crate compiles that
file directly. The source preparation command copies it into a disposable
OpenShell build checkout. There is no second maintained resolver implementation.
The implementation adapts the team's CDH design. It retains registration and
measured endpoint checks from SAW's stronger boundary.

## Source preparation

Use a clean checkout at the `base.openshell` revision in `../source-lock.yaml`.
Preserve other development checkouts. The default command checks source and pins
without editing. Add `--apply` only for the disposable build checkout.

```sh
uv run --locked python scripts/prepare-native-supervisor.py --source /path/to/openshell
uv run --locked python scripts/prepare-native-supervisor.py --source /path/to/openshell --apply
```

The command verifies the revision, clean state, source hashes and patch
applicability. It applies the existing confidential driver patch, then the native
supervisor patch and the canonical module. The Cargo lock changes preserve the
pinned dependency versions. No image build, publication or activation occurs.

## Tests

From SAW, run:

```sh
cargo test --locked --manifest-path deploy/confidential/native-credentials-test/Cargo.toml
```

From the prepared OpenShell checkout, run:

```sh
cargo check --locked -p openshell-supervisor --no-default-features --features defaults-without-telemetry
cargo test --locked -p openshell-supervisor --lib --no-default-features --features defaults-without-telemetry confidential_provider_contract_tests
```

Fixtures use synthetic credentials and example domains. No cluster is needed.

## Credential contract

The measured `OPENSHELL_CONFIDENTIAL_CREDENTIALS_JSON` value declares
`schemaVersion: 1`, the owner, the registration and the bindings. Each binding
maps a provider environment key to one registration-scoped KBS JSON resource,
one JSON field and the exact approved endpoint metadata. The binding table is
public. It never holds provider material.

The gateway's provider value must be `kbs:///<approved-resource>`. Only the
supervisor resolves it, through `http://127.0.0.1:8006/cdh/resource/`. It disables
HTTP proxies and redirects. Native v1 accepts only static bearer Authorization
placement. It rejects foreign registrations, changed endpoints, public-key
classification, dynamic grants and refresh declarations.

Release is atomic across bindings. Response bodies and keys have size limits.
All startup fetches share one 300-second deadline. A success remains in process
memory until the controlled supervisor restart. A failed startup is terminal
for that process. Errors contain fixed reasons and no response bodies.
OpenShell's existing endpoint-bound provider state supplies workload placeholders.

## Remaining integration

Do not enable this candidate through Helm or RHDH yet. Merge the Trustee
bootstrap prerequisite first. Then bind this exact public contract into the
measured launch policies and enrollment, build and sign the matching images,
and run the credential-free and Trustee release gates. Keep the old provider
proxy until those equivalent gates pass. Browser relay proof handling stays
separate. A passing source test is not attestation or NVIDIA qualification.
