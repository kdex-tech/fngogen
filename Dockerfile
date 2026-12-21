# Build the manager binary
FROM golang:1.26-alpine
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache tree

# Default HOME is / (root-owned). Codegen Jobs run this image as a
# non-root user (UID 65532 under host-manager's PSSRestricted pod
# spec); Go's GOCACHE default derives from HOME, so without this
# every `go run` / `go generate` from entry-point.sh fails with
# "failed to initialize build cache at /.cache/go-build: mkdir
# /.cache: permission denied". /tmp is always writable. See
# kdex-tech/fngogen#1.
#
# The golang:*-alpine base image hardcodes GOPATH=/go and pre-creates
# /go (root-owned). The module download cache lives at
# $GOPATH/pkg/mod/cache, and the sum-db lookaside at $GOPATH/pkg/sumdb,
# so redirect GOPATH to /tmp/go too — otherwise `go mod download`
# fails with "mkdir /go/pkg/mod/cache/...: permission denied" and
# sum-db verification with "open /go/pkg/sumdb/sum.golang.org/latest:
# permission denied". GOPATH inherits from / -derived defaults if
# unset, so the override has to be explicit.
ENV HOME=/tmp
ENV GOPATH=/tmp/go

WORKDIR /
# Copy the Go Modules manifests
COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer.
# Build the ogen fngogen pins -- the tool in go.mod, which fngogen
# --ogen-version reports (TestOgenVersion_MatchesGoMod) -- as
# /usr/local/bin/ogen-<version>, from this module, so go.sum's hashes gate
# ogen and every dependency it builds with (`go install pkg@version` would
# ignore go.sum and resolve ogen's own go.mod). entry-point.sh's generate.go
# runs that binary, so codegen Jobs generate with it offline, never the newest
# release; `go run ogen@<version>` would look the module up over the network
# even when it is cached. set -eux, the empty-version check and the final
# test -x fail the image build rather than ship an image without the binary,
# which would silently fall back to that network lookup. See
# kdex-tech/fngogen#16.
#
# The same RUN makes the caches world-writable, so the chmod writes no second
# copy of them into another layer. These steps run as root and populate
# /tmp/go/pkg/mod (the module download cache) and /tmp/.cache/go-build (the
# build cache) with root-owned subtrees. At runtime the codegen Job runs this
# image as UID 65532, which can READ the cached entries but cannot ADD new
# ones -- every additional dependency that ogen / `go generate` needs
# (goleak, yaml.v3, etc.) fails with "permission denied" on the parent
# directory. Safe: the image is read-only-by-convention and the cache content
# isn't security-sensitive. See kdex-tech/fngogen#1.
RUN set -eux; \
    go mod download; \
    OGEN_VERSION="$(go list -m -f '{{.Version}}' github.com/ogen-go/ogen)"; \
    test -n "${OGEN_VERSION}"; \
    go build -mod=readonly -o "/usr/local/bin/ogen-${OGEN_VERSION}" github.com/ogen-go/ogen/cmd/ogen; \
    chmod -R 0777 /tmp/.cache /tmp/go; \
    test -x "/usr/local/bin/ogen-${OGEN_VERSION}"

# Copy the go source: the command, the language-neutral core and backends,
# and the templates they render.
COPY cmd/ cmd/
COPY internal/ internal/
COPY templates/ templates/

# Build
# the GOARCH has no default value to allow the binary to be built according to the host where the command
# was called. For example, if we call make docker-build in a local env which has the Apple Silicon M1 SO
# the docker BUILDPLATFORM arg will be linux/arm64 when for Apple x86 it will be linux/amd64. Therefore,
# by leaving it empty we can ensure that the container and binary shipped on it will have the same platform.
# Its build cache is thrown away, so the shared caches above stay as they are.
RUN set -eux; \
    GOCACHE=/var/cache/fngogen-build CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -mod=readonly -ldflags="-s -w" -a -o /usr/local/bin/fngogen ./cmd/; \
    rm -rf /var/cache/fngogen-build; \
    chmod 0755 /usr/local/bin/fngogen

# The binaries are root-owned and 0755, never world-writable: only the caches
# above are writable by the user the image runs as.
COPY entry-point.sh /usr/local/bin/entry-point.sh
RUN chmod 0755 /usr/local/bin/entry-point.sh

# Run as the UID and GID the codegen Job's PSS-restricted pod already sets
# (host-manager's PSSRestrictedPodSecurityContext), so the image runs
# unprivileged wherever it is started. Everything above needs root.
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/entry-point.sh"]
