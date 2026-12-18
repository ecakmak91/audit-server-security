---
name: audit-server-security
description: Read-only security audit of a Linux VPS (Ubuntu/Debian; RHEL family partly). Checks SSH hardening against the effective sshd config (password login, root login, cloud-init drop-ins that silently re-enable passwords, socket-activated ports), host firewall (UFW/firewalld/nftables), services listening on public interfaces, Docker published ports that bypass UFW, fail2ban/CrowdSec, unattended upgrades and pending reboots, admin users, empty passwords, backups, and Coolify hosts (open 8000/6001/6002, root SSH). Produces a ranked findings report with lockout-aware fix steps for the user to run. Use whenever the user asks to audit, scan, check or harden a server or VPS, asks if their SSH/UFW/fail2ban setup is secure, or says "sunucu güvenliği", "sunucumu tara", "VPS hardening", "sunucu güvenlik kontrolü", "SSH ayarlarım güvenli mi", "ufw docker", "coolify sunucu güvenliği" — even if they don't say "skill". Audit only: never changes anything on the server.
---

# Server security audit

This skill audits and explains. It never changes the server. The deliverable is a ranked list of findings with evidence and fix steps **for the user to run themselves**. Hardening a server over SSH can lock its owner out, and the person at the keyboard should be the one who can recover from that. See "Scope: audit only" at the end.

The check logic lives in `scripts/audit.sh` next to this file. It is read-only, needs only bash and standard tools, and prints one line per check:

```
[PASS|WARN|FAIL|INFO|SKIP] <CHECK-ID> <message>
```

`references/checks.md` explains every check ID: why it matters, how to fix it, how to verify, and its lockout risk. Read the entries for the IDs that came back WARN or FAIL; you do not need the rest.

## Step 1. Find the target

- If the user is on the server itself (shell prompt shows Linux and they said "this server"), run locally.
- Otherwise you need an SSH target: `user@host` and, if not 22, the port. Look in the conversation, `~/.ssh/config` host aliases the user mentions, or project docs. If none, ask for it in one line and stop.
- Never put the host, IP or username into anything other than the SSH command itself.

## Step 2. Run the audit

Run as root or via sudo; without root about a third of the checks are skipped (the script says which).

```bash
# local
sudo bash <skill-dir>/scripts/audit.sh --no-color

# remote, root or passwordless sudo
ssh -p <port> <user>@<host> 'sudo bash -s -- --no-color' < <skill-dir>/scripts/audit.sh

# remote, sudo asks for a password (needs a TTY, so copy first)
scp -P <port> <skill-dir>/scripts/audit.sh <user>@<host>:/tmp/audit.sh
ssh -t -p <port> <user>@<host> 'sudo bash /tmp/audit.sh --no-color; rm -f /tmp/audit.sh'
```

If the user prefers, give them the command and let them paste the output back. That is common when Claude cannot reach the server directly. Exit code 1 means at least one FAIL, not that the script broke.

`--redact` masks the hostname, IP addresses, user names and container names with per-run hashes (`host-3f1a`, `user-9c02`). Suggest it when the user wants to share the output (an issue, a forum, a colleague). For your own interpretation the unredacted output is more useful, because fix steps can name the real user or container.

Do not "improve" the audit by running extra commands that change state (installing packages, `ufw enable`, restarting services). Read-only extras are fine when a finding needs more evidence, e.g. `sudo ss -tlnp`, `sudo ufw status numbered`, `docker ps`, `sudo sshd -T | grep -i <key>`.

## Step 3. Interpret

Context changes severity. Before ranking, consider:

- **Coolify / panel hosts**: Coolify connects to managed servers (including its own host) over SSH as root. `PermitRootLogin prohibit-password` is correct there; `no` breaks Coolify unless a non-root user was configured in Coolify.
- **Docker**: any container port published on `0.0.0.0` is public even when UFW says deny. A FAIL under DKR-01 outranks most SSH findings.
- **Key-only SSH**: if SSH-01 passes, missing fail2ban is a WARN (noise), not an emergency.
- **Custom SSH port**: never present it as a security control. It cuts log noise only.
- **Private addresses** (10.x, 172.16–31.x, 192.168.x) are usually fine. Mention them only if the provider's private network is shared with other tenants.

Rank: FAIL that is reachable from the internet (exposed DB, Docker API, password SSH with no rate limiting) > other FAIL > WARN > INFO. Group duplicates (for example, the same exposed port seen by NET and DKR).

## Step 4. Report

Write in the user's language. Structure:

1. **One-line verdict** with the score from the summary line, e.g. "7 FAIL / 6 WARN, 47/100: password SSH and a public PostgreSQL are the urgent ones."
2. **Fix first**: up to 5 items, each with *what* (evidence line from the output), *why it matters*, *how to fix* (from `references/checks.md`, adapted to their ports, users and distro), and a **lockout risk** tag (none / low / HIGH).
3. **Then**: remaining WARNs, one line each.
4. **Verify manually**: the MAN-* items (cloud firewall, backups with a tested restore, 2FA on the provider and panel, rescue console access).
5. **What passed**: one line, so they know what is already fine.

Save to a file (`SERVER_AUDIT_<host-alias>_<YYYY-MM-DD>.md`) only if the user asks. If they do, mask public IPs unless they say otherwise.

When the report includes a fix tagged HIGH lockout risk, add the safety steps from the top of `references/checks.md` ("Before any fix"): keep a second session open, validate with `sshd -t`, allow the SSH port before `ufw enable`, and test a new login before closing the old one. Suggest the order users → SSH → firewall → Docker exposure → fail2ban → updates, and suggest re-running the audit afterwards to compare.

## Scope: audit only

Do not run fix commands on the server, even if the user asks you to apply them while this skill is in use. Give the exact commands, adapted to their ports, users and distro, and let them run each one themselves. Offer to re-run the audit or to explain any step. A wrong SSH or firewall change made remotely can leave the owner with only the provider's rescue console. The audit stays read-only so it is safe to run on any server.
