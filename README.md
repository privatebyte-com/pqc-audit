# pqc-audit

A zero-dependency, single-file Bash script that audits any Linux/macOS server or remote host in 5 seconds for **post-quantum key exchange readiness** across:

1. **OpenSSH** (`mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com`)
2. **TLS 1.3** (`X25519MLKEM768` / `SecP256r1MLKEM768` hybrid ML-KEM groups)
3. **WireGuard** (detects active peers missing a 256-bit `PresharedKey`, exposing tunnels to harvest-now, decrypt-later capture)

Built in response to the December 2, 2026 NSA/CISA post-quantum acceleration advisory and Jason Donenfeld's WireGuard v2 mailing list update.

## Quick Start

Run locally on a Linux VPS or workstation (read-only; never modifies files):

```bash
git clone https://github.com/privatebyte-com/pqc-audit.git
cd pqc-audit
chmod +x pqc-audit.sh
sudo ./pqc-audit.sh --print-fix
```

Audit any remote server's SSH and HTTPS endpoints:

```bash
./pqc-audit.sh --host example.com --print-fix
```

Machine-readable JSON for CI/CD or Ansible:

```bash
./pqc-audit.sh --host example.com --json
```

## Example Output

```text
pqc-audit v1.0.0 (Post-Quantum Readiness Audit)
Target: local host (ubuntu-vps)

  [PASS] OpenSSH PQ KEX         sshd active KEX includes ML-KEM-768 / sntrup761 (OpenSSH_10.0p2)
  [FAIL] TLS 1.3 Hybrid PQ      local OpenSSL 3.0.13 lacks native ML-KEM-768 (upgrade to OpenSSL 3.5+ or terminate TLS with Caddy / Go 1.24+)
  [FAIL] WireGuard 256-bit PSK  2/2 WireGuard peer(s) have NO PresharedKey (vulnerable to HNDL)

Summary: 1 passed, 0 warnings, 2 failed
```

## Exit Codes

- `0`: All checked controls negotiate hybrid post-quantum key exchange or enforce a 256-bit WireGuard `PresharedKey`.
- `1`: One or more checked controls use classical-only key exchange (vulnerable to harvest-now, decrypt-later attacks).

## Flags

| Flag | Description |
| :--- | :--- |
| `--host <host>` | Probe a remote server's live SSH and TLS 1.3 handshake |
| `--ssh-port <port>` | Custom SSH port (default: `22`) |
| `--tls-port <port>` | Custom TLS port (default: `443`) |
| `--print-fix` | Print copy-paste remediation snippets for any failing checks |
| `--json` | Output structured JSON summary |

## Related Resources

- Browser-native WireGuard 256-bit PSK generator & CNSA 2.0 scorecard: [privatebyte.com/post-quantum-checker](https://privatebyte.com/post-quantum-checker)
- WireGuard v2 & immediate PSK / Rosenpass hardening guide: [privatebyte.com/blog/wireguard-v2-post-quantum](https://privatebyte.com/blog/wireguard-v2-post-quantum)
- OpenSSH `mlkem768` & Nginx `X25519MLKEM768` VPS migration guide: [privatebyte.com/blog/post-quantum-ssh-tls-vps-guide](https://privatebyte.com/blog/post-quantum-ssh-tls-vps-guide)

---

Maintained by [PrivateByte](https://privatebyte.com) · Licensed under MIT.
