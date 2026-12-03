#!/usr/bin/env bash
# pqc-audit - 5-second post-quantum readiness audit for Linux/macOS servers
# Checks OpenSSH hybrid PQ KEX, TLS 1.3 X25519MLKEM768, and WireGuard PresharedKeys.
# License: MIT (https://github.com/privatebyte-com/pqc-audit)

set -u

VERSION="1.0.0"
HOST=""
SSH_PORT="22"
TLS_PORT="443"
PRINT_FIX=0
JSON_OUT=0
SKIP_LOCAL=0

usage() {
  cat <<'EOF'
pqc-audit v1.0.0 - Audit OpenSSH, TLS 1.3, and WireGuard for post-quantum readiness

Usage:
  ./pqc-audit.sh [options]

Options:
  --host <host>        Audit a remote host's SSH and TLS 1.3 endpoints (skips local WireGuard unless local)
  --ssh-port <port>    SSH port for remote check (default: 22)
  --tls-port <port>    TLS port for remote check (default: 443)
  --print-fix          Print drop-in hardening configs for any failing checks
  --json               Output machine-readable JSON summary
  -h, --help           Show this help message
  -v, --version        Show version

Exit codes:
  0  All checked controls are post-quantum hardened
  1  One or more checked controls use classical-only key exchange (HNDL exposure)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:-}"; SKIP_LOCAL=1; shift 2 ;;
    --ssh-port) SSH_PORT="${2:-22}"; shift 2 ;;
    --tls-port) TLS_PORT="${2:-443}"; shift 2 ;;
    --print-fix) PRINT_FIX=1; shift ;;
    --json) JSON_OUT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -v|--version) echo "pqc-audit $VERSION"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Color setup (auto-disabled if non-TTY, --json, or NO_COLOR set)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "$JSON_OUT" -eq 0 ]; then
  C_GREEN='\033[0;32m'
  C_YELLOW='\033[0;33m'
  C_RED='\033[0;31m'
  C_CYAN='\033[0;36m'
  C_BOLD='\033[1m'
  C_DIM='\033[2m'
  C_RESET='\033[0m'
else
  C_GREEN='' C_YELLOW='' C_RED='' C_CYAN='' C_BOLD='' C_DIM='' C_RESET=''
fi

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

SSH_STATUS="SKIP"
SSH_DETAIL=""
TLS_STATUS="SKIP"
TLS_DETAIL=""
WG_STATUS="SKIP"
WG_DETAIL=""

log_res() {
  local status="$1" label="$2" detail="$3"
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
  esac
  if [ "$JSON_OUT" -eq 0 ]; then
    local badge=""
    case "$status" in
      PASS) badge="${C_GREEN}[PASS]${C_RESET}" ;;
      WARN) badge="${C_YELLOW}[WARN]${C_RESET}" ;;
      FAIL) badge="${C_RED}[FAIL]${C_RESET}" ;;
      SKIP) badge="${C_DIM}[SKIP]${C_RESET}" ;;
    esac
    printf "  %b %-22s %s\n" "$badge" "$label" "$detail"
  fi
}

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' '
}

check_ssh_local() {
  if ! command -v ssh >/dev/null 2>&1; then
    SSH_STATUS="SKIP"
    SSH_DETAIL="ssh binary not found"
    log_res "$SSH_STATUS" "OpenSSH PQ KEX" "$SSH_DETAIL"
    return
  fi

  local ver kex_list cfg_kex
  ver="$(ssh -V 2>&1 | head -n 1)"
  kex_list="$(ssh -Q kex 2>/dev/null || true)"

  if echo "$kex_list" | grep -q "mlkem768x25519-sha256"; then
    if command -v sshd >/dev/null 2>&1 && sshd -T >/dev/null 2>&1; then
      cfg_kex="$(sshd -T 2>/dev/null | awk '/^kexalgorithms /{print $2; exit}')"
      if echo "$cfg_kex" | grep -qE "mlkem768x25519-sha256|sntrup761x25519-sha512"; then
        SSH_STATUS="PASS"
        SSH_DETAIL="sshd active KEX includes ML-KEM-768 / sntrup761 ($ver)"
      else
        SSH_STATUS="FAIL"
        SSH_DETAIL="sshd supports ML-KEM-768 but KexAlgorithms excludes it ($ver)"
      fi
    else
      SSH_STATUS="PASS"
      SSH_DETAIL="client supports mlkem768x25519-sha256 ($ver)"
    fi
  elif echo "$kex_list" | grep -q "sntrup761x25519-sha512"; then
    SSH_STATUS="PASS"
    SSH_DETAIL="supports sntrup761x25519-sha512 hybrid PQ ($ver; upgrade to OpenSSH 9.9+ for NIST ML-KEM-768)"
  else
    SSH_STATUS="FAIL"
    SSH_DETAIL="no post-quantum KEX in ssh -Q kex ($ver)"
  fi
  log_res "$SSH_STATUS" "OpenSSH PQ KEX" "$SSH_DETAIL"
}

check_ssh_remote() {
  if ! command -v ssh >/dev/null 2>&1; then
    SSH_STATUS="SKIP"
    SSH_DETAIL="ssh binary not found"
    log_res "$SSH_STATUS" "Remote SSH PQ KEX" "$SSH_DETAIL"
    return
  fi

  local out kex_alg
  out="$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 -o PreferredAuthentications=none -p "$SSH_PORT" "probe@${HOST}" 2>&1 || true)"
  kex_alg="$(echo "$out" | grep -i "kex: algorithm:" | head -n 1 | sed 's/.*kex: algorithm:[[:space:]]*//')"

  if [ -z "$kex_alg" ]; then
    SSH_STATUS="WARN"
    SSH_DETAIL="could not negotiate SSH on ${HOST}:${SSH_PORT} (port closed or filtered)"
  elif echo "$kex_alg" | grep -qiE "mlkem768|sntrup761"; then
    SSH_STATUS="PASS"
    SSH_DETAIL="negotiated ${kex_alg} on ${HOST}:${SSH_PORT}"
  else
    SSH_STATUS="FAIL"
    SSH_DETAIL="classical-only KEX negotiated (${kex_alg}) on ${HOST}:${SSH_PORT}"
  fi
  log_res "$SSH_STATUS" "Remote SSH PQ KEX" "$SSH_DETAIL"
}

check_tls() {
  if ! command -v openssl >/dev/null 2>&1; then
    TLS_STATUS="SKIP"
    TLS_DETAIL="openssl binary not found"
    log_res "$TLS_STATUS" "TLS 1.3 Hybrid PQ" "$TLS_DETAIL"
    return
  fi

  local ossl_ver
  ossl_ver="$(openssl version 2>/dev/null | head -n 1)"

  if [ -n "$HOST" ]; then
    local probe grp
    probe="$(openssl s_client -connect "${HOST}:${TLS_PORT}" -servername "$HOST" \
      -groups "X25519MLKEM768:SecP256r1MLKEM768:X25519" </dev/null 2>&1 || true)"

    if echo "$probe" | grep -qiE "unknown group|invalid group|Error setting groups"; then
      TLS_STATUS="WARN"
      TLS_DETAIL="local $ossl_ver lacks X25519MLKEM768 support (need OpenSSL 3.5+ to probe remote TLS PQ)"
    else
      grp="$(echo "$probe" | grep -iE "Server Temp Key:|Peer Temp Key:|Negotiated TLS1.3 group:" | head -n 1 | sed 's/^[[:space:]]*//')"
      if echo "$grp" | grep -qiE "MLKEM|X25519MLKEM768|Kyber"; then
        TLS_STATUS="PASS"
        TLS_DETAIL="${grp} on ${HOST}:${TLS_PORT}"
      elif [ -n "$grp" ]; then
        TLS_STATUS="FAIL"
        TLS_DETAIL="classical-only group (${grp}) on ${HOST}:${TLS_PORT}"
      else
        TLS_STATUS="WARN"
        TLS_DETAIL="no TLS handshake completed on ${HOST}:${TLS_PORT}"
      fi
    fi
  else
    if openssl list -kem-algorithms 2>/dev/null | grep -qi "ML-KEM-768"; then
      TLS_STATUS="PASS"
      TLS_DETAIL="local $ossl_ver supports NIST ML-KEM-768 (X25519MLKEM768 ready)"
    else
      TLS_STATUS="FAIL"
      TLS_DETAIL="local $ossl_ver lacks native ML-KEM-768 (upgrade to OpenSSL 3.5+ or terminate TLS with Caddy / Go 1.24+)"
    fi
  fi
  log_res "$TLS_STATUS" "TLS 1.3 Hybrid PQ" "$TLS_DETAIL"
}

check_wireguard_local() {
  if [ "$SKIP_LOCAL" -eq 1 ]; then
    WG_STATUS="SKIP"
    WG_DETAIL="remote --host mode (run locally on the VPN node to inspect WireGuard peers)"
    log_res "$WG_STATUS" "WireGuard 256-bit PSK" "$WG_DETAIL"
    return
  fi

  if ! command -v wg >/dev/null 2>&1; then
    WG_STATUS="SKIP"
    WG_DETAIL="wireguard-tools (wg) not installed"
    log_res "$WG_STATUS" "WireGuard 256-bit PSK" "$WG_DETAIL"
    return
  fi

  local out total_peers no_psk
  out="$(wg show all preshared-keys 2>&1 || true)"
  if echo "$out" | grep -qi "Operation not permitted\|Permission denied"; then
    WG_STATUS="WARN"
    WG_DETAIL="run with sudo to inspect active WireGuard peer preshared-keys"
    log_res "$WG_STATUS" "WireGuard 256-bit PSK" "$WG_DETAIL"
    return
  fi

  if [ -z "$out" ]; then
    WG_STATUS="SKIP"
    WG_DETAIL="no active WireGuard interfaces detected"
    log_res "$WG_STATUS" "WireGuard 256-bit PSK" "$WG_DETAIL"
    return
  fi

  total_peers="$(echo "$out" | awk 'NF>=3 {c++} END {print c+0}')"
  no_psk="$(echo "$out" | awk 'NF>=3 && $3=="(none)" {c++} END {print c+0}')"

  if [ "$total_peers" -eq 0 ]; then
    WG_STATUS="SKIP"
    WG_DETAIL="active WireGuard interface has 0 peers"
  elif [ "$no_psk" -gt 0 ]; then
    WG_STATUS="FAIL"
    WG_DETAIL="${no_psk}/${total_peers} WireGuard peer(s) have NO PresharedKey (vulnerable to HNDL)"
  else
    WG_STATUS="PASS"
    WG_DETAIL="all ${total_peers}/${total_peers} WireGuard peer(s) enforce a 256-bit PresharedKey"
  fi
  log_res "$WG_STATUS" "WireGuard 256-bit PSK" "$WG_DETAIL"
}

if [ "$JSON_OUT" -eq 0 ]; then
  printf "%b\n" "${C_BOLD}${C_CYAN}pqc-audit v${VERSION}${C_RESET} ${C_DIM}(Post-Quantum Readiness Audit)${C_RESET}"
  if [ -n "$HOST" ]; then
    printf "Target: %s (SSH:%s, TLS:%s)\n\n" "$HOST" "$SSH_PORT" "$TLS_PORT"
  else
    printf "Target: local host (%s)\n\n" "$(hostname 2>/dev/null || echo localhost)"
  fi
fi

if [ -n "$HOST" ]; then
  check_ssh_remote
else
  check_ssh_local
fi
check_tls
check_wireguard_local

if [ "$JSON_OUT" -eq 1 ]; then
  printf '{"version":"%s","target":"%s","pass":%d,"warn":%d,"fail":%d,"checks":{"ssh":{"status":"%s","detail":"%s"},"tls":{"status":"%s","detail":"%s"},"wireguard":{"status":"%s","detail":"%s"}}}\n' \
    "$VERSION" \
    "$(json_escape "${HOST:-local}")" \
    "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" \
    "$SSH_STATUS" "$(json_escape "$SSH_DETAIL")" \
    "$TLS_STATUS" "$(json_escape "$TLS_DETAIL")" \
    "$WG_STATUS" "$(json_escape "$WG_DETAIL")"
else
  printf "\nSummary: %b%d passed%b, %b%d warnings%b, %b%d failed%b\n" \
    "$C_GREEN" "$PASS_COUNT" "$C_RESET" \
    "$C_YELLOW" "$WARN_COUNT" "$C_RESET" \
    "$C_RED" "$FAIL_COUNT" "$C_RESET"

  if [ "$PRINT_FIX" -eq 1 ] && [ "$FAIL_COUNT" -gt 0 ]; then
    printf "\n%b--- Recommended Remediation Snippets ---%b\n" "$C_BOLD" "$C_RESET"
    if [ "$SSH_STATUS" = "FAIL" ]; then
      cat <<'EOF'

# [SSH] /etc/ssh/sshd_config.d/99-post-quantum.conf (OpenSSH 9.9+/10.x)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
# Validate and reload:
sudo sshd -t && sudo systemctl reload ssh
EOF
    fi
    if [ "$TLS_STATUS" = "FAIL" ]; then
      cat <<'EOF'

# [TLS 1.3] Nginx with OpenSSL 3.5+ (/etc/nginx/conf.d/ssl-post-quantum.conf)
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
ssl_prefer_server_ciphers off;
# Or terminate TLS 1.3 with Caddy (Go 1.24+ enables X25519MLKEM768 automatically).
EOF
    fi
    if [ "$WG_STATUS" = "FAIL" ]; then
      cat <<'EOF'

# [WireGuard] Add a 256-bit PresharedKey to every peer (or deploy Rosenpass):
wg genpsk > /etc/wireguard/peer.psk && chmod 600 /etc/wireguard/peer.psk
# Paste PresharedKey = <key> into BOTH server and client [Peer] blocks, then:
wg syncconf wg0 <(wg-quick strip wg0)
EOF
    fi
  fi
fi

if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi
exit 0
