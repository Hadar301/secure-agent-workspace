# Build a browser-proof-only helper into the pinned OpenClaw workload.
# Supply digest-pinned inputs. No credential or public registry tag is included.
ARG GO_BUILDER_IMAGE
ARG WORKLOAD_IMAGE
FROM ${GO_BUILDER_IMAGE} AS builder
WORKDIR /src
COPY credential-proxy/go.mod credential-proxy/go.sum ./
COPY credential-proxy/cmd/saw-browser-proof/main.go ./cmd/saw-browser-proof/main.go
COPY credential-proxy/internal/browserproof/binding.go ./internal/browserproof/binding.go
COPY credential-proxy/internal/browserproof/command.go ./internal/browserproof/command.go
COPY credential-proxy/internal/browserproof/loader.mjs ./internal/browserproof/loader.mjs
COPY credential-proxy/internal/browserproof/memory_linux.go ./internal/browserproof/memory_linux.go
COPY credential-proxy/internal/browserproof/memory_other.go ./internal/browserproof/memory_other.go
COPY credential-proxy/internal/browserproof/run.go ./internal/browserproof/run.go
COPY credential-proxy/internal/cdh/cdh.go ./internal/cdh/cdh.go
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /tmp/saw-browser-proof ./cmd/saw-browser-proof
FROM ${WORKLOAD_IMAGE}
COPY --from=builder /tmp/saw-browser-proof /usr/local/bin/saw-browser-proof
