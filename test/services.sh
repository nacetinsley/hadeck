#!/bin/sh
# Tests "hadeck install" under real systemd and OpenRC, and the Docker image.
# Controller and agent share one machine, like a single LXC.
cd "$(dirname "$0")/.."
set -e
export MSYS_NO_PATHCONV=1
W="$(pwd -W 2>/dev/null || pwd)"
mkdir -p build/svc
# Releases to update between. 0.4.0 has a controller that can't start; 0.5.0 an
# agent that starts but never reaches its controller.
docker run --rm -v "$W:/src:ro" -v "$W/build/svc:/out" -v hadeck-go:/go -v hadeck-cache:/root/.cache golang:1.26-alpine sh -c '
  # A key for this test alone.
  export SIGN_KEY=/tmp/key CGO_ENABLED=0
  cd /src && pub=$(go run -buildvcs=false . signing-key $SIGN_KEY) || exit 1
  export LDFLAGS="-X main.agentPatience=20s -X main.testSigner=$pub"
  one() {
    mkdir /s$1 && cp -r /src/*.go /src/go.* /src/web /src/signing.pub /src/package.sh /src/LICENSE /src/THIRD-PARTY-LICENSES /s$1 && cd /s$1
    [ $1 != 0.4.0 ] || sed -i "s/^\tproved := guardUpdate.*/&\n\tlog.Fatal(\"broken on purpose\")/" main.go
    [ $1 != 0.5.0 ] || sed -i "s/^\tcl := pinnedClient(a.cred.Fingerprint)$/\tcl := pinnedClient(\"broken on purpose\")/" agent.go
    [ $1 = 0.1.0 ] || [ $1 = 0.2.0 ] || [ $1 = 0.3.0 ] || grep -q "broken on purpose" *.go || exit 1
    OUT=out sh package.sh $1 linux/$(go env GOARCH) >/dev/null || exit 1
    cp out/hadeck-$1.tar.gz /out/ && cp out/hadeck-linux-$(go env GOARCH) /out/hadeck-$1
  }
  rm -f /out/hadeck-0.*
  one 0.2.0 && for v in 0.1.0 0.3.0 0.4.0 0.5.0; do (one $v) & done; wait
  for v in 0.1.0 0.2.0 0.3.0 0.4.0 0.5.0; do [ -f /out/hadeck-$v ] || exit 1; done
  cp /out/hadeck-0.2.0 /out/hadeck'
set +e
ctl='
set -e
api() { m=$1; p=$2; shift 2; curl -sk -b /tmp/j -c /tmp/j -H "X-Hadeck: 1" -X $m $U/api/$p "$@"; }
want() { for i in $(seq 40); do if eval "$2" >/dev/null 2>&1; then echo "ok   $1"; return; fi; sleep 1; done; echo "FAIL $1"; exit 1; }
start() { want "web interface answers" "api GET session | grep -q setup"
  api POST setup -d "{\"code\":\"$1\",\"password\":\"longenough1\"}" | grep -q true && echo "ok   setup code works"; }
site() { api POST sites -d "{\"name\":\"t\",\"domains\":[\"t.test\"],\"groups\":[\"main\"],\"tls\":\"cert\",\"pool\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":$1,\"tls\":$2}]}}" >/dev/null
  api POST certs/selfsigned -d "{\"domains\":[\"t.test\"]}" >/dev/null
  id=$(api GET state | sed "s/.*\"machines\":\[{\"id\":\"\([a-z0-9]*\)\".*/\1/")
  api POST apply -d "{\"groups\":[\"main\"],\"takeover\":[\"$id\"]}" >/dev/null
  want "machine is up to date" "api GET state | grep -q \"\\\"state\\\":\\\"current\\\"\""
  want "website is served over HTTP" "curl -s -H \"Host: t.test\" http://127.0.0.1/ | grep -q hadeck"
  want "website is served over HTTPS" "curl -sk --resolve t.test:443:127.0.0.1 https://t.test/ | grep -q hadeck"; }
'
svc="$ctl"'
U=https://127.0.0.1:8443
/b/hadeck install controller > /tmp/out 2>&1 || { cat /tmp/out; exit 1; }
start "$(sed -n "s/^Setup code: //p" /tmp/out)"
tok=$(api POST join -d "{\"group\":\"main\"}" | sed "s/.*\"token\":\"\([^\"]*\).*/\1/")
/b/hadeck install agent 127.0.0.1:8444 $tok > /tmp/out2 2>&1 || { tail -20 /tmp/out2; exit 1; }
echo "ok   agent installs HAProxy and joins"
want "machine is connected" "api GET state | grep -q haproxy.cfg"
site 8443 true
# The other test machine is on the same network, so each needs its own.
me=$(hostname -i | sed "s/ .*//"); vip=${me%.*}.$((${me##*.} + 100))
share() { g=$(api GET state | sed "s/.*\"groups\":\[\({[^}]*}\).*/\1/; s/\"sharedAddress\":\"[^\"]*\"/\"sharedAddress\":\"$1\"/"); api PUT groups/main -d "$g" >/dev/null; api POST apply -d "{\"groups\":[\"main\"]}" >/dev/null; }
share $vip
want "takes the shared address" "ip addr | grep -q \"inet $vip/\" && api GET state | grep -q \"\\\"holds\\\":true\""
want "website is served on the shared address" "curl -s -H \"Host: t.test\" http://$vip/ | grep -q hadeck"
/b/hadeck install agent > /tmp/out3 2>&1 && /b/hadeck install controller >> /tmp/out3 2>&1 || { cat /tmp/out3; exit 1; }
want "still connected after upgrading in place" "api POST login -d \"{\\\"password\\\":\\\"longenough1\\\"}\"; sleep 6; api GET state | grep -q \"\\\"state\\\":\\\"current\\\"\""
info() { api GET updates; }
# t.test is served by the controller, which restarts, so what counts is that
# HAProxy itself answers every time (404 for a name it does not know).
pids() { pidof haproxy | tr " " "\n" | sort | tr "\n" " "; }
ip addr | grep -q "inet $vip/" && echo "ok   keeps the shared address while hadeck restarts" || { echo "FAIL lost the shared address"; exit 1; }
share ""
want "gives the shared address back" "! ip addr | grep -q \"inet $vip/\" && [ ! -e /etc/keepalived/keepalived.conf ]"
share $vip
want "takes it again" "ip addr | grep -q \"inet $vip/\""
svc() { if [ -d /run/systemd/system ]; then systemctl $2 $1; else rc-service $1 $2; fi; }
agent=$(ls /etc/systemd/system /etc/init.d 2>/dev/null | grep -m1 "^hadeck-agent" | sed "s/\.service//")
svc keepalived stop >/dev/null 2>&1; rm /etc/keepalived/keepalived.conf; svc "$agent" restart >/dev/null 2>&1
want "sets the shared address up again if a crash prevented it" "ip addr | grep -q \"inet $vip/\""
api POST updates/upload --data-binary @/b/hadeck-0.1.0.tar.gz >/dev/null; api POST updates/install -d "{}" | grep -q "Clear them" && echo "ok   refuses to go back while an address is shared" || { echo "FAIL went back"; exit 1; }
before=$(pids)
(while [ ! -f /tmp/stop ]; do [ "$(curl -s -m 2 -o /dev/null -w "%{http_code}" -H "Host: other.test" http://127.0.0.1/)" = 404 ] || echo miss; sleep .1; done > /tmp/misses) &
(while [ ! -f /tmp/stop ]; do curl -s -m 2 -o /dev/null -H "Host: t.test" http://127.0.0.1/ || echo "exit $?"; sleep .2; done > /tmp/slow) &
up() { api POST updates/upload --data-binary @/b/hadeck-$1.tar.gz | grep -q "$1" || { echo "FAIL upload $1"; exit 1; }; api POST updates/install -d "{}" > /tmp/inst; grep -q restart /tmp/inst || { cat /tmp/inst; exit 1; }; }
api POST updates/upload -d junk | grep -q "release file" && echo "ok   refuses a file that is not a release"
up 0.3.0
want "controller and machine update to 0.3.0, still signed in" "info | grep -q \"\\\"version\\\":\\\"0.3.0\\\",\\\"state\\\":\\\"current\\\"\""
up 0.4.0
want "a controller that cannot start is undone" "info | grep -q \"kept failing to start, so version 0.3.0 was put back\""
want "and machines were left alone" "info | grep -q \"\\\"version\\\":\\\"0.3.0\\\",\\\"state\\\":\\\"current\\\"\""
up 0.5.0
want "the next controller version installs" "info | grep -q \"^{.*\\\"have\\\":\\\"0.5.0\\\".*\\\"version\\\":\\\"0.5.0\\\"}\""
want "an agent that cannot reach its controller is undone" "info | grep -q \"didn.t work properly, so version 0.3.0 was put back\""
want "and is connected again" "info | grep -q \"\\\"version\\\":\\\"0.3.0\\\",\\\"state\\\":\\\"failed\\\"\""
touch /tmp/stop; sleep 2; echo "     requests waiting on the restarting controller: $(sort /tmp/slow | uniq -c | tr "\n" " ")"
[ ! -s /tmp/misses ] && [ "$(pids)" = "$before" ] && echo "ok   HAProxy kept answering through every update and never restarted" || { echo "FAIL website missed $(wc -l < /tmp/misses) requests"; exit 1; }
hadeck uninstall > /tmp/out4 2>&1
want "HAProxy keeps serving after uninstall" "curl -s -o /dev/null -w %{http_code} -H \"Host: t.test\" http://127.0.0.1/ | grep -q 50"
sleep 6; ip addr | grep -q "inet $vip/" && ! grep -q track_script /etc/keepalived/keepalived.conf && echo "ok   keeps the shared address after uninstall" || { echo "FAIL shared address after uninstall"; exit 1; }
echo "all passed"'
machine() { # name, image, setup, init
  printf 'FROM %s\nRUN %s\nSTOPSIGNAL SIGRTMIN+3\nCMD ["%s"]\n' "$2" "$3" "$4" | docker build -q -t "hadeck-test:$1" - >/dev/null || return 1
  docker rm -fv "hadeck-svc-$1" >/dev/null 2>&1
  docker run -d --name "hadeck-svc-$1" --privileged --cgroupns=private --tmpfs /run -v "$W/build/svc:/b:ro" "hadeck-test:$1" >/dev/null || return 1
  sleep 4
  docker exec "hadeck-svc-$1" sh -c "$svc" 2>&1
  r=$?
  [ $r = 0 ] || docker exec "hadeck-svc-$1" sh -c 'curl -sk -b /tmp/j https://127.0.0.1:8443/api/state | grep -o "\"error\":\"[^\"][^}]*"; ip addr | grep inet; journalctl -n 30 --no-pager 2>/dev/null; tail -20 /var/log/hadeck*.log 2>/dev/null'
  docker rm -fv "hadeck-svc-$1" >/dev/null; return $r
}
image() {
  docker build -q -t hadeck:test . >/dev/null || return 1
  docker rm -fv hadeck-svc-img >/dev/null 2>&1
  docker run -d --init --name hadeck-svc-img -e HADECK_WITH_AGENT=1 hadeck:test >/dev/null || return 1
  docker exec hadeck-svc-img apk add -q curl
  docker exec hadeck-svc-img sh -c "$ctl"'
U=https://127.0.0.1:8443
start "$(cat /data/setup-code)"
want "machine is connected" "api GET state | grep -q haproxy.cfg"
site 8443 true
api GET updates | grep -q "set up with" && echo "ok   says it cannot update itself in Docker"'  2>&1; r=$?
  if [ $r = 0 ]; then docker restart -t 5 hadeck-svc-img >/dev/null; sleep 3
    docker exec hadeck-svc-img curl -s -H "Host: t.test" http://127.0.0.1/ | grep -q hadeck && echo "ok   serves again after a restart" && echo "all passed" || r=1; fi
  [ $r = 0 ] || docker logs hadeck-svc-img 2>&1 | tail -20
  docker rm -fv hadeck-svc-img >/dev/null; return $r
}
mkdir -p build
machine systemd debian:13 'apt-get update -qq && apt-get install -y -qq systemd systemd-sysv procps curl ca-certificates keepalived iproute2' /sbin/init > build/svc-systemd.log 2>&1 &
machine openrc alpine:3 "apk add -q openrc curl ca-certificates keepalived iproute2 && sed -i 's/^tty/#tty/' /etc/inittab" /sbin/init > build/svc-openrc.log 2>&1 &
image > build/svc-image.log 2>&1 &
wait
bad=0
for n in systemd openrc image; do echo "== $n"; cat "build/svc-$n.log"; grep -q "all passed" "build/svc-$n.log" || bad=1; done
exit $bad
