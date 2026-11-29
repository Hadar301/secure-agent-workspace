# Storage admission checks

This test tool evaluates the generated CEL expressions with the CEL version
pinned by Kubernetes `k8s.io/apiserver@v0.35.2`. It is not an API server. The
cluster must separately type-check and enforce the rendered policy.

Build from this directory:

```sh
go build -mod=readonly -trimpath -o /tmp/saw-admission-eval .
```

Run the Python decision matrix from the repository root:

```sh
PATH=/tmp:$PATH uv run --locked pytest \
  tests/kubernetes_runtime/test_storage_admission_decisions.py
```

The test matrix supplies public synthetic objects. The binary reports only a
case name on a decision mismatch. It never connects to Kubernetes or Trustee.

The field inventory in `saw_kubernetes/pod_fields_v1_35.json` comes from the
reflection generator in `deploy/confidential/pod-fields/main.go`. Run that
source in a Go module pinned to `k8s.io/api@v0.35.2`. It rejects another module
version. Review inventory changes, update the source lock and repeat API server
type checking before using a new inventory. Do not omit unknown fields to make
an admission check pass.
