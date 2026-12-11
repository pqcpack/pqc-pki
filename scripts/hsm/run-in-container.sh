#!/usr/bin/env bash
# Runs a command inside the Fedora 44 + kryoptic test image with this
# repository mounted at /src and the host Go toolchain mounted read-only.
# Build the image once with: docker build -t pqcpki-hsmtest:local scripts/hsm
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
# Resolve from the repo so the toolchain pinned in go.mod (go1.27.4) is used.
GOROOT_HOST="$(cd "$REPO" && go env GOROOT)"
CACHE="${PQCPKI_CONTAINER_CACHE:-${TMPDIR:-/tmp}/pqcpki-container-cache}"
mkdir -p "$CACHE/gocache" "$CACHE/home"
exec docker run --rm ${DOCKER_EXTRA_ARGS:-} \
  --user "$(id -u):$(id -g)" \
  -e HOME=/home/runner -e GOCACHE=/gocache -e GOFLAGS=-mod=mod -e GOTOOLCHAIN=local \
  -e PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin \
  -v "$GOROOT_HOST:/usr/local/go:ro" -v "$REPO:/src" -v "$CACHE/gocache:/gocache" -v "$CACHE/home:/home/runner" \
  -w /src pqcpki-hsmtest:local bash -c "$*"
