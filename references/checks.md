# Check reference

One entry per check ID. Commands assume Debian/Ubuntu; RHEL differences are noted. Replace `<port>`, `<user>` with real values. The SSH service is `ssh` on Debian/Ubuntu and `sshd` on RHEL.

Lockout risk: **none**, **low**, or **HIGH** (can cut off SSH access; follow "Before any fix" below).

The audit never runs these commands. They are for the server owner to run, one finding at a time.

## Before any fix

For anything tagged **HIGH**:

1. Keep a **second SSH session open** the whole time, and know where the provider's web/rescue console is.
2. Take a provider snapshot if the server matters.
3. Validate before applying: `sudo sshd -t` before reloading SSH, and allow the SSH port in UFW *before* `ufw enable`.
4. Prefer `systemctl reload ssh` over `restart`. If a restart fails, nothing is left listening.
5. Test a **new** login from a separate terminal before closing the old session.
6. Re-run the audit and compare the counts.

Suggested order: users → SSH → firewall → Docker exposure → fail2ban → updates.

---

## System

### SYS-01 Reboot pending · risk: low
Kernel, libc and OpenSSL fixes are installed but not running until reboot.
- Fix: schedule a reboot: `sudo reboot`. Containers with `restart: unless-stopped` come back on their own.
- Long term: see UPD-06 (Automatic-Reboot).

### SYS-02 Clock not synchronised · risk: none
- Fix: `sudo timedatectl set-ntp true`. Verify with `timedatectl` (`System clock synchronized: yes`).

## Users

### USR-01 Extra UID 0 account · risk: low
A second root-equivalent account is a classic backdoor.
- Investigate first: `grep ':0:' /etc/passwd`, `sudo last <name>`.
- Fix: `sudo usermod -L <name>` (lock), then remove after confirming it is not used.

### USR-02 No non-root admin user · risk: HIGH if you then disable root
```bash
sudo adduser <user>
sudo usermod -aG sudo <user>            # RHEL: wheel
sudo rsync --archive --chown=<user>:<user> /root/.ssh /home/<user>
```
Test in a new terminal: `ssh <user>@host`, then `sudo -v`. Only then consider SSH-03.

### USR-03 Empty password · risk: none
- Fix: `sudo passwd -l <user>` (lock) or set a password with `sudo passwd <user>`.

## SSH

Put all SSH settings in **one** drop-in that sorts first. sshd uses the *first* value it reads, and on Debian/Ubuntu the `sshd_config.d/*.conf` files are included in lexical order before the rest of `sshd_config`. Cloud images ship `50-cloudimg-settings.conf` with `PasswordAuthentication yes`. A `00-` file wins over it.

```bash
sudo tee /etc/ssh/sshd_config.d/00-hardening.conf >/dev/null <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
EOF
sudo sshd -t && sudo systemctl reload ssh
sudo sshd -T | grep -E 'passwordauth|kbdinteractive|permitrootlogin'
```
On RHEL, check that `sshd_config` has `Include /etc/ssh/sshd_config.d/*.conf` at the top. If it does not, edit `sshd_config` directly.

### SSH-01 PasswordAuthentication · risk: HIGH
Disable only after a key login works for the account you will use (SSH-09). If the audit names a drop-in file, that file is the reason your earlier edit "did not work".

### SSH-02 KbdInteractiveAuthentication · risk: HIGH (same as SSH-01)
With `UsePAM yes`, keyboard-interactive can still prompt for a password even when `PasswordAuthentication no`. Older OpenSSH calls it `ChallengeResponseAuthentication`.

### SSH-03 PermitRootLogin · risk: HIGH
- `prohibit-password`: root only with a key. Use this when **Coolify** or other automation logs in as root.
- `no`: only after USR-02 is done and tested, and nothing automated needs root SSH.
- `yes` is always a FAIL.

### SSH-04 / SSH-05 PubkeyAuthentication, PermitEmptyPasswords · risk: HIGH / none
Should be `yes` / `no`. If either differs, something has overridden the defaults on purpose. Find it with `grep -ri pubkey /etc/ssh/`.

### SSH-06 MaxAuthTries · risk: low
`3` or `4`. Users with many keys in their agent may hit the limit. They can use `IdentitiesOnly yes` in `~/.ssh/config`.

### SSH-07 X11Forwarding · risk: none
`no` on servers.

### SSH-08 Port (info)
Changing the port is not a security control. It only reduces log noise. If you change it:
1. `sudo ufw allow <newport>/tcp` **first**.
2. Add `Port <newport>` to the drop-in, then `sudo sshd -t`.
3. Ubuntu 24.04+ (socket activation): `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`. Ubuntu 22.10–23.10: edit `ListenStream` with `sudo systemctl edit ssh.socket`. Without socket activation: `sudo systemctl reload ssh`.
4. Test `ssh -p <newport>` in a new terminal, then `sudo ufw delete allow 22/tcp`.
5. Update the fail2ban jail port (F2B-03), the cloud firewall (MAN-01), and the server's port in Coolify if it manages this host.

### SSH-09 authorized_keys inventory · risk: HIGH if empty
From your own machine: `ssh-keygen -t ed25519` (if you have no key), then `ssh-copy-id -p <port> <user>@host`. Test the login before touching SSH-01.

### SSH-10 ssh.socket port mismatch · risk: HIGH
sshd_config says one port and systemd listens on another. Run step 3 of SSH-08 and confirm with `sudo ss -tlnp | grep -E 'sshd|systemd'`.

## Exposed services

### NET-01 Unexpected public listener · risk: none
Decide per service: is it meant to be public? If not, bind it to `127.0.0.1` in the service's own config (most reliable), or block it in the firewall. Port 8080/3000/9000 dev servers left running are a common find.

### NET-02 Database / admin service public · risk: none
Bind to localhost, e.g. PostgreSQL `listen_addresses = 'localhost'`, MySQL `bind-address = 127.0.0.1`, Redis `bind 127.0.0.1 -::1` + `protected-mode yes`. A Docker API on 2375 is equivalent to root on the host for anyone who reaches it. Close it immediately.

## Firewall

### FW-01 / FW-02 No firewall / default not deny · risk: HIGH
The order matters:
```bash
sudo ufw allow <sshport>/tcp        # FIRST: the port you are connected on right now
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status verbose
```
`sudo ufw limit <sshport>/tcp` adds basic rate limiting (6 hits/30 s). RHEL: `firewalld` is the native equivalent (`firewall-cmd --permanent --add-service=...`).

### FW-03 SSH port not visibly allowed · risk: HIGH
Confirm with `sudo ufw status numbered` before any firewall change. App profiles like `OpenSSH` mean port 22 only.

### FW-04 Extra allowed ports · risk: low
Remove what is not needed: `sudo ufw status numbered`, then `sudo ufw delete <n>`.

## Docker

### DKR-01 Container port public · risk: none
Docker writes its own iptables rules ahead of UFW, so `-p 5432:5432` is reachable from the internet even with `ufw default deny`. Fixes, from best to acceptable:
1. Do not publish it. Containers on the same Docker network reach each other by service name.
2. Bind to localhost: `ports: ["127.0.0.1:5432:5432"]` (reach it with an SSH tunnel: `ssh -L 5432:127.0.0.1:5432 host`).
3. Filter in the `DOCKER-USER` chain (e.g. the third-party `ufw-docker` helper), or block the port in the cloud provider firewall.

**Coolify**: turn off "Make it publicly available" on databases that do not need outside access.

### DKR-02 UFW active, DOCKER-USER empty · risk: none
Not a problem in itself. It confirms that DKR-01 ports are unfiltered. Fix DKR-01.

## Brute-force protection

### F2B-01 / F2B-02 / F2B-03 fail2ban · risk: low
```bash
sudo apt install fail2ban
sudo tee /etc/fail2ban/jail.local >/dev/null <<'EOF'
[sshd]
enabled  = true
port     = <sshport>
maxretry = 5
bantime  = 1h
findtime = 10m
EOF
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd
```
If `/var/log/auth.log` does not exist (Debian 12 has no rsyslog by default), add `backend = systemd` and install `python3-systemd`. Before testing bans, whitelist your own IP with `ignoreip = 127.0.0.1/8 <your-ip>`. CrowdSec is an accepted alternative. With key-only SSH, fail2ban mostly reduces log noise. With password SSH it is essential.

## Automatic updates

### UPD-01 / UPD-02 / UPD-03 / UPD-04 · risk: none
```bash
sudo apt install unattended-upgrades
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
sudo unattended-upgrade --dry-run --debug 2>&1 | tail
```
The default Ubuntu/Debian config already includes the security origin. If UPD-03 fails, someone edited `50unattended-upgrades`.
RHEL: `sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer`.

### UPD-05 Not run recently · risk: none
Check `journalctl -u apt-daily-upgrade` and `/var/log/unattended-upgrades/`. A locked dpkg or a held package is the usual cause.

### UPD-06 Automatic-Reboot (info) · risk: low
```bash
sudo tee /etc/apt/apt.conf.d/52unattended-upgrades-local >/dev/null <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF
```
Only if a nightly reboot is acceptable. Otherwise reboot manually when SYS-01 warns.

## Coolify

### CLF-01 8000 / 6001 / 6002 public · risk: low
These are the dashboard (8000), realtime (6001) and terminal (6002) ports used before a domain is set. Set an instance domain with HTTPS in Coolify (Settings) and confirm that the dashboard and the web terminal work through it. Then close the three ports. They are Docker-published, so **UFW alone will not close them**. Use the cloud provider firewall (simplest) or `DOCKER-USER` rules.

### CLF-02 Root login vs Coolify · risk: HIGH
Coolify reaches every server it manages, its own host included, over SSH as root by default. Keep `PermitRootLogin prohibit-password`. If you restrict SSH by source IP, allow the Coolify server's IP, and for the Coolify host itself the Docker bridge network.

## Backups

### BKP-01 No backup tool · risk: none
A hardened server can still be lost through disk failure, a bad migration or ransomware. Enable provider snapshots, Coolify's scheduled database backups to S3-compatible storage, or restic/borg to off-site storage, and **test a restore**.

## Manual (MAN-01…04)
Not visible from inside the server: cloud firewall rules, backups and restore tests, 2FA on the provider and panel accounts, and knowing where the provider's rescue/web console is before you need it.
