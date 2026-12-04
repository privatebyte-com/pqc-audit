<p align="center">
  <img src="assets/banner.svg" alt="pqc-audit - 5-second post-quantum readiness audit for Linux and macOS" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/privatebyte-com/pqc-audit/actions/workflows/ci.yml"><img src="https://github.com/privatebyte-com/pqc-audit/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111214?labelColor=090a0b&amp;color=2b2d30" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/bash-3.2%2B-111214?labelColor=090a0b&amp;color=2b2d30" alt="Bash 3.2+" />
  <img src="https://img.shields.io/badge/dependencies-zero-111214?labelColor=090a0b&amp;color=2b2d30" alt="Zero Dependencies" />
</p>

<p align="center">
  A single-file, read-only Bash CLI that audits any Linux/macOS server or remote host in 5 seconds for <strong>harvest-now, decrypt-later (HNDL)</strong> exposure across <strong>OpenSSH</strong>, <strong>TLS 1.3</strong>, and <strong>WireGuard</strong>.
</p>

---

## Preview

<p align="center">
  <img src="assets/terminal-demo.svg" alt="pqc-audit terminal output preview" width="100%" />
</p>

## Why this exists

Following the **December 2, 2026 NSA/CISA/ONCD post-quantum advisory** and **Jason Donenfeld's WireGuard v2 mailing list update**, operators needed one fast, auditable check instead of stitching together verbose `ssh -vv`, `openssl s_client`, and `wg show` commands across fleets.

- **Read-only by design:** Never edits `/etc/ssh`, `/etc/nginx`, or `/etc/wireguard`.
- **Zero dependencies:** Pure Bash 3.2+ using standard `ssh`, `openssl`, and `wg`.
- **CI/Ansible ready:** Structured `--json` output and deterministic exit codes (`0` pass, `1` HNDL exposure found, `2` usage error).

## What it checks

<p align="center">
  <img src="assets/architecture.svg" alt="Three HNDL surfaces audited by pqc-audit" width="100%" />
</p>

| Layer | Local Audit (`sudo ./pqc-audit.sh`) | Remote Audit (`--host example.com`) | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **OpenSSH** | Active `sshd -T` `kexalgorithms` (or client `ssh -Q kex`) | Live `ssh -vv` negotiation | `mlkem768x25519-sha256` or `sntrup761x25519-sha512` |
| **TLS 1.3** | Local `openssl list -kem-algorithms` | Live `openssl s_client -groups X25519MLKEM768` | NIST `ML-KEM-768` / `X25519MLKEM768` |
| **WireGuard** | `wg show all preshared-keys` + `rosenpass` detection | Skipped (local-only) | `0` peers with `(none)` PSK |

## Quick Start

### 1. Audit a local Linux server (recommended with `sudo` to inspect `sshd` and `wg`)

```bash
git clone https://github.com/privatebyte-com/pqc-audit.git
cd pqc-audit
chmod +x pqc-audit.sh
sudo ./pqc-audit.sh --print-fix
```

### 2. Probe any remote domain or VPS

```bash
./pqc-audit.sh --host cloudflare.com
./pqc-audit.sh --host vps.example.com --ssh-port 2222 --tls-port 443 --print-fix
```

### 3. Machine-readable JSON for CI/CD or Ansible

```bash
./pqc-audit.sh --host cloudflare.com --json
```

```json
{
  "version": "1.1.0",
  "target": "cloudflare.com",
  "pass": 1,
  "warn": 1,
  "fail": 0,
  "checks": {
    "ssh": { "status": "WARN", "detail": "could not negotiate SSH on cloudflare.com:22 (port closed or filtered)" },
    "tls": { "status": "PASS", "detail": "Negotiated TLS1.3 group: X25519MLKEM768 on cloudflare.com:443" },
    "wireguard": { "status": "SKIP", "detail": "remote --host mode (run locally on the VPN node to inspect WireGuard peers)" }
  }
}
```

## CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host <host>` | *(local)* | Probe a remote server's live SSH and TLS 1.3 handshakes |
| `--ssh-port <port>` | `22` | SSH port for remote `--host` probe |
| `--tls-port <port>` | `443` | TLS port for remote `--host` probe |
| `--print-fix` | off | Print drop-in hardening snippets for failing checks |
| `--json` | off | Emit single-line JSON summary (disables ANSI colors) |
| `-v`, `--version` | | Print version |
| `-h`, `--help` | | Print usage help |

## Limitations & Non-Goals

- **Remote TLS PQ probing requires OpenSSL 3.5+ locally:** If your local workstation runs OpenSSL 3.0/3.2 (which does not know `X25519MLKEM768`), `pqc-audit` reports `WARN` rather than a false `FAIL`.
- **Key exchange focus (HNDL):** This tool audits **confidentiality key exchange** (the immediate harvest-now, decrypt-later threat), not post-quantum certificate signatures (`ML-DSA`), which are still rolling out across public CAs.
- **No automatic mutations:** Even with `--print-fix`, `pqc-audit` only prints commands for you to review and apply.

## Related Resources

- Browser-native WireGuard 256-bit PSK generator & hardening workbench: [privatebyte.com/post-quantum-checker](https://privatebyte.com/post-quantum-checker)
- Post-Quantum Ready Linux KVM VPS ($5.99/mo, Zero PQ Tax): [privatebyte.com/post-quantum-vps](https://privatebyte.com/post-quantum-vps)
- Open Infrastructure Benchmarks Hub (3-POP Throughput, RTT & TCO): [privatebyte.com/benchmarks](https://privatebyte.com/benchmarks)
- Compare PrivateByte vs 18 Cloud, Proxy & Tunnel Incumbents: [privatebyte.com/compare](https://privatebyte.com/compare)
- KVM VPS & Post-Quantum Buyer Q&A Glossary: [privatebyte.com/glossary/kvm-vps](https://privatebyte.com/glossary/kvm-vps)
- WireGuard v2 & immediate PSK / Rosenpass hardening guide: [privatebyte.com/blog/wireguard-v2-post-quantum](https://privatebyte.com/blog/wireguard-v2-post-quantum)
- OpenSSH `mlkem768` & Nginx `X25519MLKEM768` VPS migration guide: [privatebyte.com/blog/post-quantum-ssh-tls-vps-guide](https://privatebyte.com/blog/post-quantum-ssh-tls-vps-guide)

---

Maintained by [PrivateByte](https://privatebyte.com) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · Licensed under [MIT](LICENSE).
