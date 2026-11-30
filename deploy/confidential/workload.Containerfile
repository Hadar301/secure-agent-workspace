# Build the guest-local browser helper into the pinned OpenClaw workload.
# Supply digest-pinned inputs. No credential or public registry tag is included.
ARG GO_BUILDER_IMAGE
ARG WORKLOAD_IMAGE
FROM ${GO_BUILDER_IMAGE} AS builder
WORKDIR /src
COPY credential-proxy/go.mod credential-proxy/go.sum ./
COPY credential-proxy/cmd ./cmd
COPY credential-proxy/internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /tmp/saw-credential-proxy ./cmd/saw-credential-proxy
FROM ${WORKLOAD_IMAGE}
COPY --from=builder /tmp/saw-credential-proxy /usr/local/bin/saw-credential-proxy
