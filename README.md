# audit-server-security

A read-only security audit for Linux VPS servers, as a Claude Code skill or a standalone script.

**It changes nothing on the server.** It reads configuration and state, then reports. Fixes are listed for you to run yourself.

> This is an audit, not a certification. A score of 100/100 means these checks passed, not that the server is secure.

## Credits

This skill started from [a tweet on VPS hardening](https://x.com/abdullahguch/status/2133991528099950922) by **Abdullah Guc** ([@abdullahguch](https://x.com/abdullahguch)), posted on December 18, 2026. The tweet recommended four steps: lock down SSH (no root login, no password authentication), set up UFW and Fail2Ban, enable automatic security updates with unattended-upgrades, and scan the server. I reviewed it and turned it into a Claude Code skill because I knew I would need it for my own servers later. Along the way I added checks for Docker bypassing UFW, the cloud-init drop-in trap, Coolify and backups.

Abdullah's own open-source audit script is **[abdullahguch/vps-hardening-audit](https://github.com/abdullahguch/vps-hardening-audit)**. This repo is a separate, independent implementation and contains none of its code. Thanks, Abdullah, for the idea and the inspiration.

## What it checks

| Area | Checks |
|---|---|
| SSH | Password login, keyboard-interactive, root login, MaxAuthTries, X11. Read from the **effective** config (`sshd -T`), so cloud-init drop-ins that silently re-enable passwords are caught and named |
| SSH (Ubuntu 22.10+) | `ssh.socket` listening on a different port than `sshd_config` |
| Users | Extra UID 0 accounts, missing non-root admin, empty passwords, authorized_keys inventory |
| Exposed services | Anything listening on a public interface; databases, Redis and the Docker API flagged as FAIL |
| Firewall | UFW / firewalld / nftables / iptables active, default deny, SSH port allowed, extra open ports |
| Docker | Published container ports that **bypass UFW**, DOCKER-USER rules |
| Brute force | fail2ban (sshd jail, custom-port mismatch) or CrowdSec |
| Updates | unattended-upgrades installed, enabled and running; security origin; pending reboot; dnf-automatic on RHEL |
| Coolify | Ports 8000/6001/6002 left open, root-SSH compatibility |
| Backups | Backup tooling present, plus a manual checklist (cloud firewall, restore test, 2FA, rescue console) |

Supported: Ubuntu / Debian (full), RHEL / Rocky / Alma (partial).

## Use with Claude Code

Download the skill zip from the [latest release](../../releases/latest) and extract it into `~/.claude/skills/`, or clone a tagged version:

```bash
git clone --branch v0.1.0 --depth 1 https://github.com/ecakmak91/audit-server-security ~/.claude/skills/audit-server-security
```

Then just ask:

> "Audit my server user@1.2.3.4" · "Is my VPS secure?" · "Check the security of my Coolify server"

The skill also responds to requests in other languages, such as Turkish.

Claude runs the audit (over SSH, or you paste the output), ranks the findings, and gives the fix commands with a lockout-risk tag for each. **It does not run fixes on your server.** You run them, one at a time, with a second SSH session open.

## Use without Claude

Download a **released** version and verify it. Do not pipe `main` into a root shell.

```bash
V=v0.1.0
curl -fsSLO https://github.com/ecakmak91/audit-server-security/releases/download/$V/audit.sh
curl -fsSLO https://github.com/ecakmak91/audit-server-security/releases/download/$V/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS     # must say: audit.sh: OK
less audit.sh                                      # read it first
sudo bash audit.sh
```

From your own machine: `ssh user@host 'sudo bash -s' < audit.sh`

Fix instructions for every check ID: [`references/checks.md`](references/checks.md). Read "Before any fix" first.

## Sharing output

The output describes your server's weak spots, users and services. Before you post it in an issue, a forum or a chat, run with `--redact`:

```bash
sudo bash audit.sh --redact
```

Hostnames, public/private IPs, user names and container names become `host-3f1a`, `ip-9c02`, `user-71be`, `container-0d4e`. Masks change on every run.

## Sample output

```
== SSH ==
[INFO] SSH-00  Source: effective config (sshd -T)
[FAIL] SSH-01  PasswordAuthentication is 'yes' (set to yes in drop-in: /etc/ssh/sshd_config.d/50-cloudimg-settings.conf)
[FAIL] SSH-03  PermitRootLogin is 'yes': root can log in with a password
...
== Docker ==
[FAIL] DKR-01  Container 'postgres-app' publishes 5432 (PostgreSQL) on all interfaces: reachable from the internet even with UFW
[WARN] DKR-02  UFW is active but DOCKER-USER has no rules: UFW does NOT filter the published container ports above
...
== Summary ==
PASS 6  WARN 6  FAIL 7  score 47/100
```

Exit code: `0` no FAIL · `1` at least one FAIL · `2` unsupported OS. Run as root for full coverage; without root, checks that need it are marked `SKIP`.

## Development

```bash
bash tests/run.sh            # all scenarios, needs Docker
bash tests/run.sh redact     # one scenario
```

Scenarios run in throwaway containers (Ubuntu 24.04, Debian 12, AlmaLinux 9). Containers have no systemd, so fail2ban, `ssh.socket`, timers and NTP still need testing on real servers. If you run it on one, reports are welcome. CI runs shellcheck and the suite on every PR. Pushing a `v*` tag that matches `VERSION` in `scripts/audit.sh` publishes a release with `audit.sh`, the skill zip and `SHA256SUMS`.

Security issues: see [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
