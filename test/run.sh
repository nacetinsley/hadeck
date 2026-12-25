#!/bin/sh
# Builds hadeck and runs every test in containers. Needs Docker and Node.
set -e
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
W="$(pwd -W 2>/dev/null || pwd)"
mkdir -p build
node --check --input-type=module < web/app.js
node test/status.js
docker run --rm -v "$W:/src" -v hadeck-go:/go -v hadeck-cache:/root/.cache -w /src golang:1.26-alpine sh -c '
  test -z "$(gofmt -l *.go)" && go vet . && export CGO_ENABLED=0 && go test -c -o build/hadeck.test . && go build -o build/hadeck .'
deb='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq haproxy keepalived ca-certificates curl'
image() { printf 'FROM %s\nRUN %s\n' "$2" "$3" | docker build -q -t "hadeck-test:$1" - >/dev/null; }
image deb13 debian:13 "$deb" & image deb12 debian:12 "$deb" & image alpine alpine:3 'apk add -q haproxy keepalived ca-certificates curl' &
wait
bad=0
part() { n=$1; shift; if "$@" >"build/$n.log" 2>&1; then echo "$n passed"; else echo "$n FAILED"; grep -E 'FAIL|rror|panic' "build/$n.log" | head -20; touch build/.failed; fi; }
rm -f build/.failed
for i in deb13 deb12 alpine; do part "unit-$i" docker run --rm -v "$W/build:/b:ro" "hadeck-test:$i" /b/hadeck.test -test.v & done
part e2e-core node test/e2e.js core &
part e2e-certs node test/e2e.js certs &
wait
[ ! -f build/.failed ] || { rm build/.failed; exit 1; }
