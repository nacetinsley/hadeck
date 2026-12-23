#!/bin/sh
# Builds release binaries into dist/ using Docker. Usage: ./build.sh [version]
set -e
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/src" -v hadeck-go:/go -v hadeck-cache:/root/.cache -w /src -e V="${1:-dev}" golang:1.26-alpine sh -c '
  set -e; mkdir -p dist; export CGO_ENABLED=0
  for t in linux/amd64 linux/arm64 linux/arm linux/386 linux/riscv64 freebsd/amd64 freebsd/arm64 darwin/arm64 darwin/amd64 windows/amd64; do
    o=dist/hadeck-${t%/*}-${t#*/}; [ "${t%/*}" = windows ] && o=$o.exe
    GOOS=${t%/*} GOARCH=${t#*/} GOARM=6 go build -trimpath -ldflags "-s -w -X main.version=$V" -o "$o" .
  done
  cd dist && sha256sum hadeck-* > SHA256SUMS && ls -l'
