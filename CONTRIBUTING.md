# Contributing to pqc-audit

Pull requests are welcome! Especially helpful contributions include:

- **IPsec / strongSwan (RFC 9370)** post-quantum intermediate key exchange detection
- **Caddy / Go TLS 1.3** local binary version & `X25519MLKEM768` check
- **Distro compatibility fixes** (Alpine `ash`, FreeBSD, RHEL/AlmaLinux, NixOS)

## Guidelines

1. Keep `pqc-audit.sh` **single-file, zero-dependency, and read-only** (no silent file mutations).
2. Ensure changes pass `bash -n pqc-audit.sh`, `shellcheck -S warning pqc-audit.sh`, and `bash tests/smoke.sh`.
3. Maintain Bash 3.2+ compatibility so macOS users can run `--host` probes without installing Homebrew Bash.
