#!/bin/sh
# Builds every program and the release file. Needs Go; build.sh runs this in
# Docker instead. Usage: ./package.sh VERSION [os/arch ...]
# hadeck only accepts a release file that is signed: see release.sh.
# The same source gives the same programs everywhere, which release.sh relies on.
set -e
cd "$(dirname "$0")"
root="$PWD"
v="${1:?usage: ./package.sh VERSION}"; shift
[ $# -gt 0 ] || set -- linux/amd64 linux/arm64 linux/arm linux/386 linux/riscv64 freebsd/amd64 freebsd/arm64 darwin/arm64 darwin/amd64 windows/amd64
out="${OUT:-dist}"
mkdir -p "$out"; rm -f "$out"/hadeck-* "$out"/VERSION "$out"/SHA256SUMS
export CGO_ENABLED=0
for t in "$@"; do
  o="$out/hadeck-${t%/*}-${t#*/}"; [ "${t%/*}" != windows ] || o="$o.exe"
  GOOS=${t%/*} GOARCH=${t#*/} GOARM=6 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$v $LDFLAGS" -o "$o" .
done
cd "$out"
echo "$v" > VERSION
sha256sum hadeck-* > SHA256SUMS
cp "$root/LICENSE" "$root/THIRD-PARTY-LICENSES" .
tar -czf "../.release.tmp" VERSION SHA256SUMS LICENSE THIRD-PARTY-LICENSES hadeck-* && mv ../.release.tmp "hadeck-$v.tar.gz"
[ -z "$SIGN_KEY" ] || (cd "$root" && go run -ldflags "$LDFLAGS" . sign "$SIGN_KEY" "$OLDPWD/hadeck-$v.tar.gz")
ls -l
