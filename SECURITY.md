# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository.

You can expect a first reply within 7 days.

## What counts

- `scripts/audit.sh` changing anything on the system it audits (it must stay read-only)
- The script executing or trusting data it reads in an unsafe way (e.g. command injection through a container name, a username or a config value)
- `--redact` leaking a hostname, IP address, user name or container name
- Fix steps in `references/checks.md` that would lock a user out or weaken security when followed as written

A check that gives a wrong PASS/WARN/FAIL is a bug, not a vulnerability. Open a normal issue and include the (redacted) output and your distro version.

## Supported versions

Only the latest release receives fixes.
