#!/usr/bin/env bash
# Runs scripts/audit.sh inside throwaway containers and checks its findings.
# Needs Docker. Usage: bash tests/run.sh [scenario ...]
#
# Containers have no systemd, so systemd-only checks (fail2ban service, ssh.socket,
# timers, NTP) are not exercised here. Test those on real VMs before a release.

set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FAILED=0; PASSED=0

build() { # tag base packages-command
  docker build -q -t "$1" - >/dev/null <<EOF || { echo "image build failed: $1"; exit 1; }
FROM $2
RUN $3
EOF
}

echo "Building test images..."
APT='export DEBIAN_FRONTEND=noninteractive && apt-get update -qq && apt-get install -y -qq --no-install-recommends'
build audit-test:ubuntu-min  ubuntu:24.04 "$APT openssh-server iproute2 python3 >/dev/null && mkdir -p /run/sshd"
build audit-test:ubuntu-full ubuntu:24.04 "$APT openssh-server iproute2 python3 ufw iptables unattended-upgrades >/dev/null && mkdir -p /run/sshd"
build audit-test:debian      debian:12    "$APT openssh-server iproute2 >/dev/null && mkdir -p /run/sshd"
build audit-test:alma        almalinux:9  "dnf install -y -q openssh-server iproute >/dev/null && ssh-keygen -A >/dev/null"

# run <image> <setup shell> [audit args] [container user]  -> sets OUT ERR RC
run() {
  local raw
  raw=$(docker run --rm --cap-add NET_ADMIN --hostname secret-host-1 -v "$ROOT":/src:ro "$1" bash -c "
    {
$2
    } >/dev/null 2>&1
    sleep 1
    if [ -n '${4:-}' ]; then su '${4:-}' -s /bin/bash -c 'bash /src/scripts/audit.sh --no-color ${3:-}' >/tmp/o 2>/tmp/e
    else bash /src/scripts/audit.sh --no-color ${3:-} >/tmp/o 2>/tmp/e; fi
    echo \$? >/tmp/rc; cat /tmp/o; echo @@ERR; cat /tmp/e; echo @@RC; cat /tmp/rc")
  OUT=${raw%%@@ERR*}
  ERR=${raw#*@@ERR}; ERR=${ERR%%@@RC*}; ERR=$(echo "$ERR" | sed '/^$/d')
  RC=$(echo "${raw##*@@RC}" | tr -d '[:space:]')
}

check() { # description condition-result(0/1)
  if [ "$2" -eq 0 ]; then PASSED=$((PASSED+1)); else FAILED=$((FAILED+1)); echo "  ✗ $1"; fi
}
expect()  { echo "$OUT" | grep -qE -- "$1"; check "expected: $1" $?; }
reject()  { ! echo "$OUT" | grep -qE -- "$1"; check "unexpected: $1" $?; }
rc_is()   { [ "$RC" = "$1" ]; check "exit code $RC, expected $1" $?; }
clean()   { [ -z "$ERR" ]; check "stderr not empty: $(echo "$ERR" | head -3)" $?; expect '^PASS [0-9]+ +WARN [0-9]+ +FAIL [0-9]+'; }

FAKE_DOCKER='cat > /usr/local/bin/docker <<"D"
#!/bin/sh
case "$1" in
  info) exit 0 ;;
  ps) if echo "$*" | grep -q "Names}}|"; then
        echo "coolify|0.0.0.0:8000->8080/tcp, [::]:8000->8080/tcp"
        echo "coolify-realtime|0.0.0.0:6001-6002->6001-6002/tcp"
        echo "coolify-proxy|0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp"
        echo "acme-postgres|0.0.0.0:5432->5432/tcp"
        echo "acme-redis|127.0.0.1:6379->6379/tcp"
      else echo coolify; fi ;;
esac
D
chmod +x /usr/local/bin/docker'

INSECURE='echo "PasswordAuthentication yes" > /etc/ssh/sshd_config.d/50-cloudimg-settings.conf
echo "PermitRootLogin yes" >> /etc/ssh/sshd_config
useradd -m -s /bin/bash bob && passwd -d bob
python3 -m http.server 5432 & python3 -m http.server 8081 &'

HARDENED='printf "Port 2222\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\nX11Forwarding no\n" > /etc/ssh/sshd_config.d/00-hardening.conf
mkdir -p /root/.ssh && echo "ssh-ed25519 AAAATEST test" > /root/.ssh/authorized_keys
printf "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n" > /etc/apt/apt.conf.d/20auto-upgrades
ufw default deny incoming; ufw allow 2222/tcp; ufw allow 80/tcp; ufw allow 443/tcp; ufw allow 3000/tcp; ufw --force enable
/usr/sbin/sshd'

scenario_insecure() {
  run audit-test:ubuntu-min "$INSECURE"
  clean; rc_is 1
  expect 'FAIL\] SSH-01 .*50-cloudimg-settings.conf'
  expect 'FAIL\] SSH-03 '
  expect 'FAIL\] USR-03 .*bob'
  expect 'FAIL\] NET-02 +Port 5432 \(PostgreSQL\)'
  expect 'WARN\] NET-01 +Port 8081'
  expect 'FAIL\] FW-01 '
  expect 'FAIL\] F2B-01 '
  expect 'FAIL\] UPD-01 '
}

scenario_hardened() {
  run audit-test:ubuntu-full "$HARDENED"
  clean; rc_is 0
  expect 'PASS\] SSH-01 '
  expect 'PASS\] SSH-03 .*key'
  expect 'INFO\] SSH-08 .*2222'
  expect 'PASS\] NET-01 +Port 2222'
  expect 'PASS\] FW-02 '
  expect 'PASS\] FW-03 .*2222'
  expect 'WARN\] FW-04 .*3000'
  expect 'WARN\] F2B-01 .*Password login is off'
  expect 'PASS\] UPD-02 '
  reject 'FAIL\]'
}

scenario_docker_coolify() {
  run audit-test:ubuntu-full "mkdir -p /data/coolify; $FAKE_DOCKER
ufw default deny incoming; ufw allow 22/tcp; ufw --force enable
echo 'PermitRootLogin no' > /etc/ssh/sshd_config.d/00.conf"
  clean; rc_is 1
  expect "FAIL\] DKR-01 .*'acme-postgres' publishes 5432"
  reject 'acme-redis'
  expect 'WARN\] DKR-02 '
  expect 'WARN\] CLF-01 .*port 8000'
  expect 'WARN\] CLF-01 .*port 6002'
  reject "DKR-01 .*'coolify' publishes 8000"
  expect 'WARN\] CLF-02 '
}

scenario_nonroot() {
  run audit-test:ubuntu-full "$HARDENED" "" ubuntu
  clean
  expect 'WARN\] SYS-00 +Not running as root'
  expect 'SKIP\] USR-03 '
  expect 'SKIP\] FW-01 '
  expect 'Source: config files'
  expect 'PASS\] SSH-01 '
}

scenario_redact() {
  run audit-test:ubuntu-full "$INSECURE
mkdir -p /data/coolify; $FAKE_DOCKER" --redact
  clean
  expect 'INFO\] SYS-00 +Redacted output'
  reject 'secret-host-1'
  reject 'bob'
  reject 'acme-'
  expect 'host-[0-9a-f]{4}'
  expect 'USR-03 .*user-[0-9a-f]{4}'
  expect "DKR-01 .*'container-[0-9a-f]{4}'"
  expect 'Port 5432 \(PostgreSQL\) listens on 0\.0\.0\.0'
}

scenario_debian() {
  run audit-test:debian 'true'
  clean
  expect 'family=debian'
  expect 'PASS\] SSH-04 '
}

scenario_alma() {
  run audit-test:alma 'true'
  clean
  expect 'family=rhel'
  expect 'FAIL\] UPD-01 +dnf-automatic is not enabled'
}

SCENARIOS=${*:-insecure hardened docker_coolify nonroot redact debian alma}
for s in $SCENARIOS; do
  before=$FAILED
  echo "• $s"
  "scenario_$s"
  [ "$FAILED" -eq "$before" ] || { echo "  --- output ---"; echo "$OUT" | sed 's/^/  | /'; }
done

echo
echo "checks passed: $PASSED, failed: $FAILED"
[ "$FAILED" -eq 0 ]
