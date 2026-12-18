# Changelog

## 0.1.0 – 2026-12-19

First public version. Early release: verified in containers on Ubuntu 24.04, Debian 12 and AlmaLinux 9; systemd-based checks (fail2ban, ssh.socket, timers, NTP) still need wider testing on real servers. Reports welcome.

- Read-only audit script (`scripts/audit.sh`): SSH (effective config via `sshd -T`, cloud-init drop-ins, `ssh.socket` ports), users, public listeners, UFW / firewalld / nftables / iptables, Docker ports bypassing UFW, fail2ban / CrowdSec, unattended-upgrades / dnf-automatic, pending reboot, NTP, Coolify, backups, manual checklist
- `--redact` to mask hostnames, IPs, user and container names before sharing output
- Claude Code skill (`SKILL.md`): audit only, ranked report, lockout-aware fix steps for the user to run
- Fix reference for every check ID (`references/checks.md`)
- Container test suite (`tests/run.sh`) on Ubuntu 24.04, Debian 12 and AlmaLinux 9; CI with shellcheck
