#!/usr/bin/env bash
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")/.." && pwd)/pqc-audit.sh"

echo "[1/5] --version and --help"
"$SCRIPT" --version | grep -q "^pqc-audit "
"$SCRIPT" --help | grep -q "Usage:"

echo "[2/5] invalid arguments return exit code 2"
set +e
"$SCRIPT" --unknown-flag >/dev/null 2>&1
rc1=$?
"$SCRIPT" --host >/dev/null 2>&1
rc2=$?
"$SCRIPT" --ssh-port abc >/dev/null 2>&1
rc3=$?
set -e
test "$rc1" -eq 2
test "$rc2" -eq 2
test "$rc3" -eq 2

echo "[3/5] local --json produces valid JSON schema"
set +e
json_local="$("$SCRIPT" --json)"
rc_local=$?
set -e
test "$rc_local" -eq 0 -o "$rc_local" -eq 1
python3 - "$json_local" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert "version" in d and "checks" in d
for k in ("ssh", "tls", "wireguard"):
    assert d["checks"][k]["status"] in ("PASS", "WARN", "FAIL", "SKIP")
PYEOF

echo "[4/5] remote --host strips scheme and produces valid JSON"
set +e
json_remote="$("$SCRIPT" --host https://cloudflare.com/ --json)"
rc_remote=$?
set -e
test "$rc_remote" -eq 0 -o "$rc_remote" -eq 1
python3 - "$json_remote" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["target"] == "cloudflare.com", d
PYEOF

echo "[5/5] --print-fix runs cleanly"
set +e
"$SCRIPT" --print-fix >/dev/null
rc_fix=$?
set -e
test "$rc_fix" -eq 0 -o "$rc_fix" -eq 1

echo "ALL SMOKE TESTS PASSED"
