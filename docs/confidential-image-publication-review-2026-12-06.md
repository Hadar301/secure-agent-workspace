# Confidential SAW image publication review

Review date: 2026-12-06
Status: published and signed on 2026-12-06. The four remote digests match
the approved values. Anonymous pulls and public-key signature checks passed.

## Requested action

Publish four exact local AMD64 candidate images as new tags in the existing
public Quay repository `quay.io/hacohen/saw-confidential-gateway`. Sign each
remote digest with the existing lab signing identity. Verify each digest,
signature, and anonymous pull after publication.

These are new payloads. Earlier approval to make the repository public or to
publish older tags does not approve these image digests.

| Component | Local image | New public tag | Approved local manifest digest | Platform |
|---|---|---|---|---|
| Gateway | `localhost/saw-confidential-gateway:local-20261206-c2775b8-311e1c79` | `gateway-candidate-20261206-2205f326` | `sha256:2205f326259935a209334a7a42e448bd32be54f874fe723ca9d7872d9680470f` | `linux/amd64` |
| Supervisor | `localhost/saw-confidential-supervisor:local-20261206-311e1c79-r1` | `supervisor-candidate-20261206-1e89c18f` | `sha256:1e89c18f382c1bc01d1f11b4313e263f928f9a43542183947a25fb81cfa0c01d` | `linux/amd64` |
| Initializer | `localhost/saw-confidential-initializer:local-20261206-ac55901f-clean` | `initializer-candidate-20261206-81ab41c2` | `sha256:81ab41c2e6d44f7eed0d0ba81ce5da90b4655310f3a02b7c40fdefe433c44b63` | `linux/amd64` |
| OpenClaw workload | `localhost/saw-confidential-workload:local-20261206-browser-proof-r2` | `workload-candidate-20261206-33887a6d` | `sha256:33887a6d7cb100d22a5044357a7c199c65b69023faa3bde286ce6708e7720bb9` | `linux/amd64` |

The destination for each tag is
`quay.io/hacohen/saw-confidential-gateway:<tag>`.

## Publication result

Published all four images on 2026-12-06. Each remote manifest digest matched
the approved digest above. Each anonymous pull reported `linux/amd64`. The
legacy Cosign signature tag for each digest was also available anonymously.
Cosign 3.1.4 verified every signature with the approved public key and checked
the image claims.

The signatures have no Rekor transparency-log entry. Verification used
`--insecure-ignore-tlog=true`; it checked the public-key signature and claims,
but it did not prove transparency or audit-log inclusion. The signature
manifests use OCI image-manifest format and contain the expected
`application/vnd.dev.cosign.simplesigning.v1+json` layer and
`dev.cosignproject.cosign/signature` annotation.

| Component | Published tag | Remote digest | Anonymous pull | Signature |
|---|---|---|---|---|
| Gateway | `gateway-candidate-20261206-2205f326` | `sha256:2205f326259935a209334a7a42e448bd32be54f874fe723ca9d7872d9680470f` | Pass | Pass |
| Supervisor | `supervisor-candidate-20261206-1e89c18f` | `sha256:1e89c18f382c1bc01d1f11b4313e263f928f9a43542183947a25fb81cfa0c01d` | Pass | Pass |
| Initializer | `initializer-candidate-20261206-81ab41c2` | `sha256:81ab41c2e6d44f7eed0d0ba81ce5da90b4655310f3a02b7c40fdefe433c44b63` | Pass | Pass |
| OpenClaw workload | `workload-candidate-20261206-33887a6d` | `sha256:33887a6d7cb100d22a5044357a7c199c65b69023faa3bde286ce6708e7720bb9` | Pass | Pass |

## Source and test record

- **Gateway:** OpenShell revision
  `c2775b8df05619cdd57cb354ea8cd829ec79ee40`, with the two patches and
  native credential resolver hashes recorded in
  `deploy/confidential/source-lock.yaml`. The binary hash and pinned builder
  and runtime inputs are recorded in the runbook. The local check covered
  `--help` only.
- **Supervisor:** native CDH code from the same pinned OpenShell revision.
  The local check covered `--help` only. It did not test a CDH exchange or a
  confidential guest.
- **Initializer:** built from the pinned UBI Python base and repository-root
  context. The build context digest is
  `1b7a15a3de449c0c7930064ff43fb0d67f981da7c29a5fd4bb35828d37595ecb`.
  Build validation and a read-only, network-disabled import check passed.
- **OpenClaw workload:** built from an 11-file allowlisted context with digest
  `970b3c0fd4dc6faa49a1178156172d102c01df9537c4dd38807dcad46ebf450f` and
  the pinned SAW OpenClaw base image. Browser-proof Go tests and the isolated
  malformed-binding check passed. A valid Trustee browser-proof exchange was
  not tested.

The builds used no provider keys. The images remain candidates. The source
lock remains `blocked`, and its qualified gateway, supervisor, guest image,
and reference-set fields remain empty. A signature proves the published
digest; it does not prove confidential runtime, attestation, Trustee release,
or workspace readiness.

## Publication safeguards

1. Confirm that every destination tag is unused. If a tag exists, stop.
2. Copy the local manifest without format conversion. Stop if the remote
   digest differs from the digest in this review. A changed digest needs a new
   review and approval before signing or use.
3. Sign the exact remote digest with the existing lab identity. Do not expose
   key material or registry credentials in terminal output or Git. Cosign
   3.1.4 needs the legacy-format and no-log options for this guest verifier.
   Do not force Docker media types; Quay rejected that signature manifest.
4. Verify the signature with the approved public key and the format required
   by the installed guest verifier. Verify an anonymous pull for each tag.
5. Record the remote digest and signature result. Do not update the owner
   Secret, Trustee policy, RVPS references, source-lock qualification fields,
   RHDH template, or launch approval in this publication step.

This review requests publication and signing only. It does not approve a
workspace request, image qualification, Trustee change, provider credential
use, initializer Pod, VM, or launch-gate release. Those steps need current
inputs and separate approval.
