#!/bin/sh
# Tests hadeck on FreeBSD: the unit tests, "hadeck install", applying, updating
# and uninstalling. "build" needs Go and works anywhere; "run" needs root on a
# FreeBSD machine that can be thrown away, with curl.
cd "$(dirname "$0")/.."
B="$PWD/build/freebsd"
if [ "$1" = build ]; then
  set -e
  mkdir -p "$B"
  export CGO_ENABLED=0
  GOOS=freebsd go vet .
  GOOS=freebsd GOARCH=amd64 go test -c -o "$B/hadeck.test" .
  rm -f "$B/key"
  export SIGN_KEY="$B/key" # for this test alone
  pub=$(go run . signing-key "$SIGN_KEY")
  export LDFLAGS="-X main.testSigner=$pub"
  for v in 0.2.0 0.3.0; do
    OUT="$B/$v" sh package.sh $v freebsd/amd64 >/dev/null
    cp "$B/$v/hadeck-$v.tar.gz" "$B/"
  done
  cp "$B/0.2.0/hadeck-freebsd-amd64" "$B/hadeck"
  exit
fi
[ "$1" = run ] && [ "$(uname)" = FreeBSD ] || { echo "usage: freebsd.sh build, then freebsd.sh run on FreeBSD"; exit 2; }

U=https://127.0.0.1:8443
api() { m=$1; p=$2; shift 2; curl -sk -b /tmp/j -c /tmp/j -H "X-Hadeck: 1" -X "$m" "$U/api/$p" "$@"; }
trouble() {
  echo "FAIL $1"
  api GET state | cut -c1-3000; echo; api GET updates; echo
  ls -ld /etc/ssl/cert.pem /usr/local/etc/ssl/cert.pem /usr/local/share/certs/* /usr/share/certs/trusted
  tail -n 30 /var/log/hadeck*.log; tail -n 20 /var/log/messages; ps -axo pid,ppid,command | grep -E 'hadeck|haproxy'; cat /usr/local/etc/haproxy.conf
  exit 1
}
want() { i=0; while [ $i -lt 40 ]; do if eval "$2" >/dev/null 2>&1; then echo "ok   $1"; return; fi; i=$((i+1)); sleep 1; done; trouble "$1"; }
haproxies() { pgrep -x haproxy | sort | tr '\n' ' '; }

chmod +x "$B/hadeck" "$B/hadeck.test"
"$B/hadeck" install controller > /tmp/out 2>&1 || { cat /tmp/out; exit 1; }
want "web interface answers" "api GET session | grep -q setup"
code=$(sed -n 's/^Setup code: //p' /tmp/out)
api POST setup -d "{\"code\":\"$code\",\"password\":\"longenough1\"}" | grep -q true || trouble "setup code works"
echo "ok   setup code works"
tok=$(api POST join -d '{"group":"main"}' | sed 's/.*"token":"\([^"]*\).*/\1/')
"$B/hadeck" install agent 127.0.0.1:8444 "$tok" > /tmp/out2 2>&1 || { cat /tmp/out2; exit 1; }
echo "ok   agent installs HAProxy and joins"
want "machine is connected" "api GET state | grep -q haproxy.conf"

site() { api POST sites -d "{\"name\":\"$1\",\"domains\":[\"$1.test\"],\"groups\":[\"main\"],\"tls\":\"cert\",\"pool\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":8443,\"tls\":true}]}}" >/dev/null; }
apply() { id=$(api GET state | sed 's/.*"machines":\[{"id":"\([a-z0-9]*\)".*/\1/'); api POST apply -d "{\"groups\":[\"main\"],\"takeover\":[\"$id\"]}" >/dev/null; }
api POST certs/selfsigned -d '{"domains":["t.test"]}' >/dev/null
site t; apply
want "machine is up to date" "api GET state | grep -q '\"state\":\"current\"'"
want "website is served over HTTP" "curl -s -H 'Host: t.test' http://127.0.0.1/ | grep -q hadeck"
want "website is served over HTTPS" "curl -sk --resolve t.test:443:127.0.0.1 https://t.test/ | grep -q hadeck"
want "server health is reported" "api GET state | grep -q '\"status\":\"up\"'"
site second; apply
want "a second change goes live" "curl -s -H 'Host: second.test' http://127.0.0.1/ | grep -q hadeck"
api PUT groups/main -d "$(api GET state | sed 's/.*"groups":\[\({[^}]*}\).*/\1/; s/"sharedAddress":"[^"]*"/"sharedAddress":"10.0.0.9"/')" >/dev/null; apply
want "says that a shared address needs Linux" "api GET state | grep -q 'needs Linux'"
api POST discard >/dev/null

before=$(haproxies)
[ -n "$before" ] || trouble "HAProxy is running"
api POST updates/upload --data-binary "@$B/hadeck-0.3.0.tar.gz" | grep -q 0.3.0 || trouble "upload an update"
api POST updates/install -d '{}' | grep -q restart || trouble "install an update"
want "controller and machine update to 0.3.0, still signed in" "api GET updates | grep -q '\"version\":\"0.3.0\",\"state\":\"current\"'"
[ "$(haproxies)" = "$before" ] || trouble "HAProxy never restarted"
echo "ok   HAProxy never restarted"
service hadeck_agent restart >/dev/null 2>&1; service hadeck restart >/dev/null 2>&1
want "sign in after a restart" "api POST login -d '{\"password\":\"longenough1\"}' | grep -q true"
want "both services restart" "service hadeck status && service hadeck_agent status && sleep 6 && api GET state | grep -q '\"state\":\"current\"'"
hadeck uninstall > /tmp/out4 2>&1
want "HAProxy keeps serving after uninstall" "curl -s -o /dev/null -w '%{http_code}' -H 'Host: t.test' http://127.0.0.1/ | grep -q 50"
if service hadeck status >/dev/null 2>&1 || pgrep -f 'hadeck (agent|controller)' >/dev/null; then trouble "uninstall stops hadeck"; fi
echo "ok   uninstall stops hadeck"
"$B/hadeck.test" -test.v > /tmp/unit 2>&1 || { grep -E '^---|WARNING|ALERT|_test.go' /tmp/unit; trouble "unit tests"; }
grep -m1 "HAProxy version" /tmp/unit || trouble "unit tests found HAProxy"
echo "ok   unit tests"
echo "all passed"
