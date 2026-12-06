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
pinned dependency versions. It does not build, publish or activate an image.

## Local image build

Build the candidate from a clean OpenShell checkout at the pinned revision.
The builder creates a temporary Git clone and applies the verified patches.
It uses the pinned Rust 1.95 AMD64 builder image on Linux AMD64 and Apple
Silicon. On Apple Silicon, Podman runs the builder with AMD64 emulation. The
builder copies `libgcc_s.so.1` from that pinned image into the Distroless
runtime, which does not include the library. The source checkout stays
unchanged. The builder installs the pinned CMake package and may fetch locked
public Cargo dependencies.

```sh
uv run --locked python scripts/build-native-confidential-supervisor.py \
  --source /path/to/openshell \
  --tag saw-confidential-supervisor:native-cdh-candidate
```

This creates a local image only. It does not sign, publish, deploy or qualify
the image. The candidate built locally on 2026-12-02, but it remains
unqualified. The builder needs a local OpenShell checkout at the exact revision
in `source-lock.yaml`. On Apple Silicon, it requires Podman and AMD64
emulation.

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

The measured `SAW_CONFIDENTIAL_BOOTSTRAP_JSON` value contains a
`nativeCredentials` object. Schema version 1 maps a provider environment key
to one registration-scoped KBS JSON resource and one JSON field. Schema version
2 maps it to a PR #180 bridge URI that returns the raw credential value. Both
versions bind the owner, registration and exact approved endpoint metadata.
The binding table is public. It never holds provider material.

The gateway's provider value must be `kbs:///<approved-resource>`. Only the
supervisor resolves it, through `http://127.0.0.1:8006/cdh/resource/`. It disables
HTTP proxies and redirects. Both versions accept only static bearer
Authorization placement. They reject foreign registrations, changed endpoints,
public-key classification, dynamic grants and refresh declarations.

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
