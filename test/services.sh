#!/bin/sh
# Tests "hadeck install" under real systemd and OpenRC, and the Docker image.
# Controller and agent share one machine, like a single LXC.
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
W="$(pwd -W 2>/dev/null || pwd)"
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
/b/hadeck install agent > /tmp/out3 2>&1 && /b/hadeck install controller >> /tmp/out3 2>&1 || { cat /tmp/out3; exit 1; }
want "still connected after upgrading in place" "api POST login -d \"{\\\"password\\\":\\\"longenough1\\\"}\"; sleep 6; api GET state | grep -q \"\\\"state\\\":\\\"current\\\"\""
hadeck uninstall > /tmp/out4 2>&1
want "HAProxy keeps serving after uninstall" "curl -s -o /dev/null -w %{http_code} -H \"Host: t.test\" http://127.0.0.1/ | grep -q 50"
echo "all passed"'
machine() { # name, image, setup, init
  printf 'FROM %s\nRUN %s\nSTOPSIGNAL SIGRTMIN+3\nCMD ["%s"]\n' "$2" "$3" "$4" | docker build -q -t "hadeck-test:$1" - >/dev/null || return 1
  docker rm -fv "hadeck-svc-$1" >/dev/null 2>&1
  docker run -d --name "hadeck-svc-$1" --privileged --cgroupns=private --tmpfs /run -v "$W/build:/b:ro" "hadeck-test:$1" >/dev/null || return 1
  sleep 4
  docker exec "hadeck-svc-$1" sh -c "$svc" 2>&1
  r=$?
  [ $r = 0 ] || docker exec "hadeck-svc-$1" sh -c 'journalctl -n 30 --no-pager 2>/dev/null; tail -20 /var/log/hadeck*.log 2>/dev/null'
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
site 8443 true' 2>&1; r=$?
  if [ $r = 0 ]; then docker restart -t 5 hadeck-svc-img >/dev/null; sleep 3
    docker exec hadeck-svc-img curl -s -H "Host: t.test" http://127.0.0.1/ | grep -q hadeck && echo "ok   serves again after a restart" && echo "all passed" || r=1; fi
  [ $r = 0 ] || docker logs hadeck-svc-img 2>&1 | tail -20
  docker rm -fv hadeck-svc-img >/dev/null; return $r
}
mkdir -p build
machine systemd debian:13 'apt-get update -qq && apt-get install -y -qq systemd systemd-sysv curl ca-certificates' /sbin/init > build/svc-systemd.log 2>&1 &
machine openrc alpine:3 "apk add -q openrc curl ca-certificates && sed -i 's/^tty/#tty/' /etc/inittab" /sbin/init > build/svc-openrc.log 2>&1 &
image > build/svc-image.log 2>&1 &
wait
bad=0
for n in systemd openrc image; do echo "== $n"; cat "build/svc-$n.log"; grep -q "all passed" "build/svc-$n.log" || bad=1; done
exit $bad
