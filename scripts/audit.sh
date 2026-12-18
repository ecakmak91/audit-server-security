#!/usr/bin/env bash
# audit-server-security: read-only Linux VPS hardening audit.
#
# This script CHANGES NOTHING. It only reads configuration and state.
# Run it as root (sudo) for complete results; without root some checks are skipped.
#
#   Local:   sudo bash audit.sh
#   Remote:  ssh user@host 'sudo bash -s' < audit.sh
#            (if sudo asks for a password: scp audit.sh host:/tmp/ && ssh -t host 'sudo bash /tmp/audit.sh; rm -f /tmp/audit.sh')
#
# Output lines:  [PASS|WARN|FAIL|INFO|SKIP] <CHECK-ID> <message>
# Exit code:     0 = no FAIL, 1 = at least one FAIL, 2 = unsupported system
#
# Options: --no-color   plain output
#          --redact     mask hostname, IP addresses, user and container names
#                       (use before sharing the output publicly; masks change every run)

set -u
export LC_ALL=C
VERSION="1.0.0"
REDACT=0

for arg in "$@"; do
  case "$arg" in
    --no-color) NO_COLOR=1 ;;
    --redact) REDACT=1 ;;
    -h|--help) sed -n '2,15p' "$0" 2>/dev/null; exit 0 ;;
  esac
done

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_B=$'\e[36m'; C_D=$'\e[2m'; C_N=$'\e[0m'
else
  C_R=""; C_G=""; C_Y=""; C_B=""; C_D=""; C_N=""
fi

# --redact helpers: per-run salted hash, so the same value maps to the same mask within one run
SALT="$RANDOM$RANDOM"
rhash() { printf '%s%s' "$SALT" "$1" | cksum | awk '{printf "%04x", $1 % 65536}'; }
rd_user() { if [ "$REDACT" -eq 1 ] && [ "$1" != root ]; then echo "user-$(rhash "$1")"; else echo "$1"; fi; }
rd_users() { local out="" u; for u in $1; do out="$out $(rd_user "$u")"; done; echo "${out# }"; }
rd_host() { if [ "$REDACT" -eq 1 ]; then echo "host-$(rhash "$1")"; else echo "$1"; fi; }
rd_ctr() { if [ "$REDACT" -eq 1 ]; then case "$1" in coolify*) echo "$1" ;; *) echo "container-$(rhash "$1")" ;; esac; else echo "$1"; fi; }
rd_addr() {
  [ "$REDACT" -eq 1 ] || { echo "$1"; return; }
  case "$1" in
    0.0.0.0|"*"|"[::]"|"::"|127.*|"[::1]") echo "$1" ;;
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) echo "private-ip-$(rhash "$1")" ;;
    *) echo "ip-$(rhash "$1")" ;;
  esac
}

N_PASS=0; N_WARN=0; N_FAIL=0
pass() { N_PASS=$((N_PASS+1)); printf '%s[PASS]%s %-7s %s\n' "$C_G" "$C_N" "$1" "$2"; }
warn() { N_WARN=$((N_WARN+1)); printf '%s[WARN]%s %-7s %s\n' "$C_Y" "$C_N" "$1" "$2"; }
fail() { N_FAIL=$((N_FAIL+1)); printf '%s[FAIL]%s %-7s %s\n' "$C_R" "$C_N" "$1" "$2"; }
info() { printf '%s[INFO]%s %-7s %s\n' "$C_B" "$C_N" "$1" "$2"; }
skip() { printf '%s[SKIP]%s %-7s %s\n' "$C_D" "$C_N" "$1" "$2"; }
section() { printf '\n%s== %s ==%s\n' "$C_B" "$1" "$C_N"; }
have() { command -v "$1" >/dev/null 2>&1; }
svc_active() { have systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }
in_list() { local x="$1"; shift; for y in "$@"; do [ "$x" = "$y" ] && return 0; done; return 1; }

if [ "$(uname -s)" != "Linux" ]; then
  echo "This audit supports Linux servers only."; exit 2
fi

IS_ROOT=0; [ "$(id -u)" -eq 0 ] && IS_ROOT=1

# ---------------------------------------------------------------- system
section "System"
OS_ID=unknown; OS_LIKE=""; OS_NAME=unknown
if [ -r /etc/os-release ]; then
  OS_ID=$(. /etc/os-release; echo "${ID:-unknown}")
  OS_LIKE=$(. /etc/os-release; echo "${ID_LIKE:-}")
  OS_NAME=$(. /etc/os-release; echo "${PRETTY_NAME:-unknown}")
fi
FAMILY=other
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) FAMILY=debian ;;
  *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel ;;
esac
info SYS-00 "audit v$VERSION | $OS_NAME | kernel $(uname -r) | family=$FAMILY | host=$(rd_host "$(hostname 2>/dev/null)")"
[ "$REDACT" -eq 1 ] && info SYS-00 "Redacted output: hostnames, IPs, user and container names are masked"
if [ "$IS_ROOT" -eq 0 ]; then
  warn SYS-00 "Not running as root: several checks will be skipped. Re-run with sudo for a complete audit."
fi
[ "$FAMILY" = other ] && warn SYS-00 "Distribution not recognised; checks target Debian/Ubuntu and partly RHEL. Results may be incomplete."

if [ -f /var/run/reboot-required ]; then
  pkgs=$(tr '\n' ' ' < /var/run/reboot-required.pkgs 2>/dev/null)
  warn SYS-01 "Reboot required to apply installed updates${pkgs:+ (packages: $pkgs)}"
elif [ "$FAMILY" = rhel ] && have needs-restarting; then
  if needs-restarting -r >/dev/null 2>&1; then pass SYS-01 "No reboot pending"; else warn SYS-01 "Reboot required to apply installed updates (needs-restarting -r)"; fi
else
  pass SYS-01 "No reboot pending"
fi

if have timedatectl; then
  ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
  if [ "$ntp" = yes ]; then pass SYS-02 "Clock is NTP-synchronised"; else warn SYS-02 "Clock is not NTP-synchronised (logs, TLS and 2FA depend on correct time)"; fi
else
  skip SYS-02 "timedatectl not available"
fi

# ---------------------------------------------------------------- users
section "Users"
uid0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | tr '\n' ' ')
if [ -n "$uid0" ]; then fail USR-01 "Accounts other than root have UID 0: $(rd_users "$uid0")"; else pass USR-01 "Only root has UID 0"; fi

admins=""
for g in sudo wheel admin; do
  m=$(getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' ' ')
  admins="$admins $m"
done
admins=$(echo "$admins" | tr ' ' '\n' | grep -v -e '^$' -e '^root$' | sort -u | tr '\n' ' ')
if [ -n "$admins" ]; then
  pass USR-02 "Non-root admin user(s) exist: $(rd_users "$admins")"
else
  warn USR-02 "No non-root user in sudo/wheel group: you are operating as root (create one before disabling root login)"
fi

if [ "$IS_ROOT" -eq 1 ] && [ -r /etc/shadow ]; then
  empty=$(awk -F: '$2==""{print $1}' /etc/shadow | tr '\n' ' ')
  if [ -n "$empty" ]; then fail USR-03 "Accounts with an EMPTY password: $(rd_users "$empty")"; else pass USR-03 "No accounts with an empty password"; fi
else
  skip USR-03 "Empty-password check needs root"
fi

# authorized_keys inventory (used by SSH checks)
KEY_USERS=""
while IFS=: read -r u _ _ _ _ home shell; do
  case "$shell" in */nologin|*/false|"") continue ;; esac
  f="$home/.ssh/authorized_keys"
  if [ -r "$f" ] && grep -qE '^[^#]*(ssh-|ecdsa-|sk-)' "$f" 2>/dev/null; then
    n=$(grep -cE '^[^#]*(ssh-|ecdsa-|sk-)' "$f")
    KEY_USERS="$KEY_USERS $(rd_user "$u")($n)"
  fi
done < /etc/passwd

# ---------------------------------------------------------------- ssh
section "SSH"
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
SSHD_T=""; SSH_SRC=""
if [ ! -x "$SSHD" ] && [ ! -f /etc/ssh/sshd_config ]; then
  info SSH-00 "OpenSSH server not installed"
else
  if [ "$IS_ROOT" -eq 1 ] && [ -x "$SSHD" ]; then
    SSHD_T=$("$SSHD" -T 2>&1); rc=$?
    if [ $rc -eq 0 ] && echo "$SSHD_T" | grep -q '^passwordauthentication '; then
      SSH_SRC="effective config (sshd -T)"
    else
      err=$(echo "$SSHD_T" | head -1); SSHD_T=""
      info SSH-00 "sshd -T failed (${err:-no output}); falling back to reading config files"
    fi
  fi
  [ -z "$SSH_SRC" ] && SSH_SRC="config files (approximate: Match blocks ignored)"
  info SSH-00 "Source: $SSH_SRC"

  # first value wins, like sshd: drop-ins (included at top on Debian/Ubuntu) then main file
  ssh_files() {
    if grep -qiE '^\s*Include\s+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config 2>/dev/null; then
      ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sort
    fi
    echo /etc/ssh/sshd_config
  }
  sshget() { # key (lowercase) default
    local v=""
    if [ -n "$SSHD_T" ]; then
      v=$(printf '%s\n' "$SSHD_T" | awk -v k="$1" '$1==k{print $2; exit}')
    else
      # shellcheck disable=SC2046
      v=$(awk -v k="$1" 'FNR==1{m=0} tolower($1)=="match"{m=1} !m && tolower($1)==k{print tolower($2); exit}' $(ssh_files) 2>/dev/null)
    fi
    echo "${v:-$2}"
  }
  sshports() {
    if [ -n "$SSHD_T" ]; then
      printf '%s\n' "$SSHD_T" | awk '$1=="port"{print $2}' | sort -u | tr '\n' ' '
    else
      # shellcheck disable=SC2046
      p=$(awk 'FNR==1{m=0} tolower($1)=="match"{m=1} !m && tolower($1)=="port"{print $2}' $(ssh_files) 2>/dev/null | sort -u | tr '\n' ' ')
      echo "${p:-22}"
    fi
  }

  SSH_PORTS=$(sshports); SSH_PORTS=${SSH_PORTS% }
  PA=$(sshget passwordauthentication yes)
  KBD=$(sshget kbdinteractiveauthentication "")
  [ -z "$KBD" ] && KBD=$(sshget challengeresponseauthentication yes)
  PRL=$(sshget permitrootlogin prohibit-password)
  PUB=$(sshget pubkeyauthentication yes)
  PEP=$(sshget permitemptypasswords no)
  MAT=$(sshget maxauthtries 6)
  X11=$(sshget x11forwarding no)

  if [ "$PA" = no ]; then
    pass SSH-01 "PasswordAuthentication no"
  else
    culprit=$(grep -liE '^\s*PasswordAuthentication\s+yes' /etc/ssh/sshd_config.d/*.conf 2>/dev/null | tr '\n' ' ')
    fail SSH-01 "PasswordAuthentication is '$PA'${culprit:+ (set to yes in drop-in: $culprit)}"
  fi
  if [ "$KBD" = no ]; then pass SSH-02 "KbdInteractiveAuthentication no"
  else warn SSH-02 "KbdInteractiveAuthentication is '$KBD': passwords can still be asked via PAM keyboard-interactive"; fi

  case "$PRL" in
    no) pass SSH-03 "PermitRootLogin no" ;;
    prohibit-password|without-password|forced-commands-only) pass SSH-03 "PermitRootLogin $PRL (root only with a key)" ;;
    *) fail SSH-03 "PermitRootLogin is '$PRL': root can log in with a password" ;;
  esac
  if [ "$PUB" = yes ]; then pass SSH-04 "PubkeyAuthentication yes"; else fail SSH-04 "PubkeyAuthentication is '$PUB'"; fi
  if [ "$PEP" = no ]; then pass SSH-05 "PermitEmptyPasswords no"; else fail SSH-05 "PermitEmptyPasswords is '$PEP'"; fi
  if [ "$MAT" -le 4 ] 2>/dev/null; then pass SSH-06 "MaxAuthTries $MAT"; else warn SSH-06 "MaxAuthTries $MAT (recommend 3-4)"; fi
  if [ "$X11" = no ]; then pass SSH-07 "X11Forwarding no"; else warn SSH-07 "X11Forwarding $X11 (not needed on a server)"; fi
  if [ "$SSH_PORTS" = 22 ]; then info SSH-08 "SSH on port 22 (a custom port only reduces log noise; it is not a security control)"
  else info SSH-08 "SSH on port(s): $SSH_PORTS"; fi

  if [ -n "$KEY_USERS" ]; then
    info SSH-09 "Users with authorized_keys:$KEY_USERS"
  elif [ "$IS_ROOT" -eq 1 ]; then
    if [ "$PA" = no ]; then warn SSH-09 "No authorized_keys found for any login user, but password login is off: check how you log in"
    else warn SSH-09 "No authorized_keys found: add and TEST a key before disabling passwords (lockout risk)"; fi
  else
    skip SSH-09 "authorized_keys inventory needs root"
  fi

  # Ubuntu 22.10+ socket activation: ssh.socket decides the listening port
  if svc_active ssh.socket; then
    sock_ports=$(systemctl show ssh.socket -p Listen --value 2>/dev/null | grep -oE ':[0-9]+ ' | tr -d ': ' | sort -u | tr '\n' ' ')
    sock_ports=${sock_ports% }
    if [ -n "$sock_ports" ] && [ "$sock_ports" != "$SSH_PORTS" ]; then
      warn SSH-10 "ssh.socket listens on '$sock_ports' but sshd_config says '$SSH_PORTS' (run daemon-reload + restart ssh.socket, or edit the socket)"
    else
      info SSH-10 "Socket activation in use (ssh.socket on ${sock_ports:-?})"
    fi
  fi
fi
SSH_PORTS=${SSH_PORTS:-22}

# ---------------------------------------------------------------- listening services
section "Exposed services"
SAFE_PORTS="$SSH_PORTS 80 443"
risky_name() {
  case "$1" in
    2375|2376) echo "Docker API" ;; 3306) echo MySQL/MariaDB ;; 5432) echo PostgreSQL ;;
    6379) echo Redis ;; 27017) echo MongoDB ;; 9200|9300) echo Elasticsearch ;;
    11211) echo Memcached ;; 5984) echo CouchDB ;; 8086) echo InfluxDB ;; 9000) echo "MinIO/Portainer/PHP-FPM" ;;
    5672|15672) echo RabbitMQ ;; 2379) echo etcd ;; 10250) echo kubelet ;; 3000) echo "dev server/Grafana" ;;
    8080|8000|8888) echo "admin/dev HTTP" ;; *) echo "" ;;
  esac
}
PUBLIC_PORTS=""
if have ss; then
  lines=$(ss -H -tlnp 2>/dev/null || ss -tlnp 2>/dev/null | tail -n +2)
  [ "$IS_ROOT" -eq 0 ] && info NET-00 "Process names need root"
  found=0
  while read -r _ _ _ local _ proc; do
    [ -z "${local:-}" ] && continue
    addr=${local%:*}; port=${local##*:}
    case "$addr" in 127.*|"[::1]"|"::1"|*%lo) continue ;; esac
    pname=$(echo "${proc:-}" | sed -n 's/.*(("\([^"]*\)".*/\1/p')
    scope=public
    case "$addr" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|"[fd"*|"[fe80"*) scope=private ;; esac
    daddr=$(rd_addr "$addr")
    key="$port"
    case " $PUBLIC_PORTS " in *" $key "*) continue ;; esac
    PUBLIC_PORTS="$PUBLIC_PORTS $key"
    found=1
    rn=$(risky_name "$port")
    if in_list "$port" $SAFE_PORTS; then
      pass NET-01 "Port $port on $daddr ${pname:+($pname)}"
    elif [ "$scope" = private ]; then
      info NET-01 "Port $port on private address $daddr ${pname:+($pname)}"
    elif [ -n "$rn" ]; then
      fail NET-02 "Port $port ($rn) listens on $daddr ${pname:+[$pname]}: should be bound to 127.0.0.1 or firewalled"
    else
      warn NET-01 "Port $port listens on $daddr ${pname:+[$pname]}: is it meant to be public?"
    fi
  done <<EOF
$lines
EOF
  [ "$found" -eq 0 ] && info NET-01 "No non-loopback TCP listeners found"
else
  skip NET-01 "ss not available"
fi

# ---------------------------------------------------------------- firewall
section "Firewall"
FW=none
if have ufw && [ "$IS_ROOT" -eq 1 ]; then
  st=$(ufw status verbose 2>/dev/null)
  if echo "$st" | grep -q '^Status: active'; then
    FW=ufw
    pass FW-01 "UFW is active"
    if echo "$st" | grep -qiE '^Default:.*deny \(incoming\)|^Default:.*reject \(incoming\)'; then pass FW-02 "Default incoming policy: deny"
    else fail FW-02 "UFW default incoming policy is not deny: $(echo "$st" | grep '^Default:')"; fi
    rules=$(ufw status 2>/dev/null | awk '/ALLOW|LIMIT/ && $0 !~ /\(v6\)/{print $1}' | sort -u)
    ssh_ok=0
    for r in $rules; do
      p=${r%%/*}
      in_list "$p" $SSH_PORTS && ssh_ok=1
      [ "$r" = OpenSSH ] && in_list 22 $SSH_PORTS && ssh_ok=1
    done
    if [ "$ssh_ok" -eq 1 ]; then pass FW-03 "SSH port ($SSH_PORTS) is allowed"; else warn FW-03 "No UFW rule visibly allows SSH port $SSH_PORTS (check you are not relying on an app profile with another port)"; fi
    extra=""
    for r in $rules; do
      p=${r%%/*}
      case "$p" in OpenSSH|"Nginx"|"Apache"|80|443|"80,443") continue ;; esac
      in_list "$p" $SSH_PORTS && continue
      extra="$extra $r"
    done
    if [ -n "$extra" ]; then warn FW-04 "UFW allows additional ports:$extra"; else pass FW-04 "UFW allows only SSH/80/443"; fi
  fi
elif have ufw; then
  skip FW-01 "ufw status needs root"
  FW=unknown
fi
if [ "$FW" = none ] && svc_active firewalld; then
  FW=firewalld
  pass FW-01 "firewalld is active"
  if have firewall-cmd; then
    info FW-04 "firewalld services: $(firewall-cmd --list-services 2>/dev/null) | ports: $(firewall-cmd --list-ports 2>/dev/null)"
  fi
fi
if [ "$FW" = none ] && [ "$IS_ROOT" -eq 1 ]; then
  if have nft && nft list ruleset 2>/dev/null | grep -qE 'hook input.*policy drop'; then
    FW=nft; pass FW-01 "nftables input chain with policy drop"
  elif have iptables && iptables -S INPUT 2>/dev/null | grep -qE '^-P INPUT (DROP|REJECT)'; then
    FW=iptables; pass FW-01 "iptables INPUT policy DROP"
  fi
fi
[ "$FW" = none ] && fail FW-01 "No active host firewall detected (ufw / firewalld / nftables / iptables)"

# ---------------------------------------------------------------- docker
section "Docker"
DOCKER_PUBLIC=""
if have docker; then
  if docker info >/dev/null 2>&1; then
    while IFS='|' read -r name ports; do
      [ -z "${name:-}" ] && continue
      for m in $(echo "$ports" | tr ',' '\n' | grep -- '->' | tr -d ' '); do
        hostpart=${m%%->*}; hip=${hostpart%:*}; hrange=${hostpart##*:}
        case "$hip" in 0.0.0.0|"::"|"[::]"|"") ;; *) continue ;; esac
        case "$hrange" in *-*) hports=$(seq "${hrange%-*}" "${hrange#*-}" 2>/dev/null | head -50) ;; *) hports=$hrange ;; esac
        for hport in $hports; do
        case " $DOCKER_PUBLIC " in *" $name:$hport "*) continue ;; esac
        DOCKER_PUBLIC="$DOCKER_PUBLIC $name:$hport"
        rn=$(risky_name "$hport"); dname=$(rd_ctr "$name")
        case "$name" in coolify*) in_list "$hport" 8000 6001 6002 && continue ;; esac  # reported under CLF-01
        if in_list "$hport" 80 443; then
          info DKR-01 "Container '$dname' publishes $hport on all interfaces"
        elif [ -n "$rn" ]; then
          fail DKR-01 "Container '$dname' publishes $hport ($rn) on all interfaces: reachable from the internet even with UFW"
        else
          warn DKR-01 "Container '$dname' publishes $hport on all interfaces: Docker bypasses UFW, this port is public"
        fi
        done
      done
    done <<EOF
$(docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null)
EOF
    [ -z "$DOCKER_PUBLIC" ] && pass DKR-01 "No container ports published on all interfaces"
    if have iptables && [ "$IS_ROOT" -eq 1 ]; then
      du=$(iptables -S DOCKER-USER 2>/dev/null | grep -vcE '^-N|-j RETURN$')
      if [ "${du:-0}" -gt 0 ]; then info DKR-02 "DOCKER-USER chain has $du custom rule(s) (e.g. ufw-docker): verify they cover the ports above"
      elif [ "$FW" = ufw ] && [ -n "$DOCKER_PUBLIC" ]; then warn DKR-02 "UFW is active but DOCKER-USER has no rules: UFW does NOT filter the published container ports above"
      fi
    fi
    if docker info --format '{{json .SecurityOptions}}' 2>/dev/null | grep -q rootless; then info DKR-03 "Docker runs rootless"; fi
  else
    skip DKR-01 "Docker installed but not accessible (needs root or docker group)"
  fi
else
  info DKR-00 "Docker not installed"
fi

# ---------------------------------------------------------------- brute force protection
section "Brute-force protection"
if svc_active fail2ban; then
  pass F2B-01 "fail2ban is running"
  if have fail2ban-client && [ "$IS_ROOT" -eq 1 ]; then
    jails=$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:\s*//p')
    if echo "$jails" | grep -qw sshd; then
      pass F2B-02 "sshd jail enabled"
      if [ "$SSH_PORTS" != 22 ]; then
        if grep -rqsE "^\s*port\s*=.*\b(${SSH_PORTS// /|})\b" /etc/fail2ban/jail.local /etc/fail2ban/jail.d/ 2>/dev/null; then
          pass F2B-03 "sshd jail port matches custom SSH port"
        else
          warn F2B-03 "SSH runs on $SSH_PORTS but no fail2ban config sets that port: bans will block port 22 only"
        fi
      fi
    else
      warn F2B-02 "fail2ban runs but the sshd jail is not enabled (jails: ${jails:-none})"
    fi
  fi
elif svc_active crowdsec; then
  pass F2B-01 "CrowdSec is running (alternative to fail2ban)"
elif [ "${PA:-yes}" = no ]; then
  warn F2B-01 "No fail2ban/CrowdSec. Password login is off, so impact is mostly log noise, but it is still recommended"
else
  fail F2B-01 "No fail2ban/CrowdSec while password login is ON: brute force is unthrottled"
fi

# ---------------------------------------------------------------- updates
section "Automatic updates"
if [ "$FAMILY" = debian ]; then
  if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
    pass UPD-01 "unattended-upgrades installed"
    aval() { apt-config dump "$1" 2>/dev/null | sed -n "s/^$1 \"\(.*\)\";/\1/p" | head -1; }
    ul=$(aval APT::Periodic::Update-Package-Lists); uu=$(aval APT::Periodic::Unattended-Upgrade)
    if [ "$uu" != "" ] && [ "$uu" != 0 ] && [ "$ul" != "" ] && [ "$ul" != 0 ]; then pass UPD-02 "APT::Periodic enabled (lists=$ul, upgrade=$uu)"
    else fail UPD-02 "unattended-upgrades installed but not enabled (Update-Package-Lists='$ul', Unattended-Upgrade='$uu')"; fi
    if apt-config dump 2>/dev/null | grep -E 'Unattended-Upgrade::(Origins-Pattern|Allowed-Origins)' | grep -qi security; then pass UPD-03 "Security origin is included"
    else warn UPD-03 "No security origin found in Unattended-Upgrade origins"; fi
    if have systemctl; then
      if systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null; then pass UPD-04 "apt-daily-upgrade.timer enabled"
      else warn UPD-04 "apt-daily-upgrade.timer is not enabled"; fi
    fi
    log=/var/log/unattended-upgrades/unattended-upgrades.log
    if [ -f "$log" ]; then
      if [ -n "$(find "$log" -mtime -3 2>/dev/null)" ]; then pass UPD-05 "Ran within the last 3 days"
      else warn UPD-05 "Last unattended-upgrades log entry is older than 3 days"; fi
    else
      warn UPD-05 "No unattended-upgrades log yet (never ran?)"
    fi
    rb=$(aval Unattended-Upgrade::Automatic-Reboot)
    if [ "$rb" = true ] || [ "$rb" = 1 ]; then info UPD-06 "Automatic-Reboot enabled (time: $(aval Unattended-Upgrade::Automatic-Reboot-Time))"
    else info UPD-06 "Automatic-Reboot off: kernel/libc fixes apply only after a manual reboot (see SYS-01)"; fi
  else
    fail UPD-01 "unattended-upgrades is not installed"
  fi
elif [ "$FAMILY" = rhel ]; then
  if systemctl is-enabled --quiet dnf-automatic-install.timer 2>/dev/null; then pass UPD-01 "dnf-automatic-install.timer enabled"
  elif systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then
    if grep -qiE '^\s*apply_updates\s*=\s*(yes|true|1)' /etc/dnf/automatic.conf 2>/dev/null; then pass UPD-01 "dnf-automatic enabled with apply_updates"
    else warn UPD-01 "dnf-automatic enabled but apply_updates is off (downloads only)"; fi
  else
    fail UPD-01 "dnf-automatic is not enabled"
  fi
else
  skip UPD-01 "Unknown package manager"
fi

# ---------------------------------------------------------------- coolify
if [ -d /data/coolify ] || (have docker && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx coolify); then
  section "Coolify"
  info CLF-00 "Coolify detected on this host"
  for p in 8000 6001 6002; do
    if echo " $PUBLIC_PORTS " | grep -q " $p " || echo " $DOCKER_PUBLIC " | grep -q ":$p "; then
      warn CLF-01 "Coolify port $p is publicly reachable: once the dashboard has a domain with HTTPS, close 8000/6001/6002"
    fi
  done
  if [ "${PRL:-}" = no ]; then
    warn CLF-02 "PermitRootLogin no: Coolify manages servers over SSH as root by default; make sure you configured a non-root user in Coolify or this server becomes unreachable for Coolify"
  else
    pass CLF-02 "Root SSH is key-only (compatible with Coolify)"
  fi
fi

# ---------------------------------------------------------------- backups
section "Backups"
bk=""
for t in restic borg borgmatic rclone duplicity kopia; do have "$t" && bk="$bk $t"; done
if [ -n "$bk" ]; then info BKP-01 "Backup tools present:$bk (verify a schedule exists and a restore was tested)"
else warn BKP-01 "No backup tool found on the host: confirm provider snapshots or Coolify S3 backups exist"; fi

# ---------------------------------------------------------------- manual
section "Verify manually (not visible from inside the server)"
info MAN-01 "Cloud provider firewall / security group allows only SSH, 80, 443"
info MAN-02 "Provider snapshots or off-site backups exist AND a restore was tested"
info MAN-03 "2FA is enabled on the cloud provider and Coolify/panel accounts"
info MAN-04 "You know how to reach the provider's web/rescue console if SSH locks you out"

# ---------------------------------------------------------------- summary
total=$((N_PASS+N_WARN+N_FAIL))
score=0; [ "$total" -gt 0 ] && score=$(( (N_PASS*100 + N_WARN*50) / total ))
printf '\n%s== Summary ==%s\n' "$C_B" "$C_N"
printf 'PASS %d  WARN %d  FAIL %d  score %d/100\n' "$N_PASS" "$N_WARN" "$N_FAIL" "$score"
[ "$N_FAIL" -gt 0 ] && exit 1
exit 0
