#!/bin/sh
# Builds WatchDog for both supported devices. Needs Go 1.24+ (https://go.dev/dl/).
#   ./build.sh            -> dist/watchdog-cloudkey-gen1, dist/watchdog-usg
#   VERSION=v1.2.0 ./build.sh
set -e
cd "$(dirname "$0")/src"
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
LDFLAGS="-s -w -X main.version=$VERSION"
mkdir -p ../dist
export CGO_ENABLED=0 GOOS=linux
go vet .
# Cloud Key Gen1: MediaTek MT7623, ARM Cortex-A7
GOARCH=arm GOARM=7 go build -trimpath -ldflags="$LDFLAGS" -o ../dist/watchdog-cloudkey-gen1 .
# USG 3P: Cavium Octeon+, MIPS64 big-endian, no FPU (softfloat matters)
GOARCH=mips64 GOMIPS64=softfloat go build -trimpath -ldflags="$LDFLAGS" -o ../dist/watchdog-usg .
cd ../dist && sha256sum watchdog-* > SHA256SUMS && ls -la
