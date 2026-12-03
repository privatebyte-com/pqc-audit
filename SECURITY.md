# Security Policy

## Scope

`pqc-audit.sh` is **read-only by design**: it never modifies `/etc/ssh`, `/etc/nginx`, or `/etc/wireguard`, and it never transmits keys or host metadata to external endpoints.

## Reporting a Vulnerability

If you discover a shell injection bug, unsafe argument handling, or false-negative security check:

1. Please **do not** open a public GitHub issue with an active exploit.
2. Email **security@privatebyte.com** (or open a GitHub Security Advisory on this repository) with reproduction steps and your OS/Bash/OpenSSL versions.
3. We aim to acknowledge reports within 48 hours and publish a fix promptly.
