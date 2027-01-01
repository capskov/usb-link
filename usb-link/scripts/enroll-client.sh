#!/usr/bin/env bash
# Generates a distinct auth bundle using an existing operator-owned private state directory.
set -euo pipefail
umask 077
read -r -p "Private state directory: " state
test -d "$state/pki" && test -f "$state/policy.json" || { echo "Initialize PKI and register devices first." >&2; exit 1; }
read -r -p "Client ID (unique): " client
[[ "$client" =~ ^[a-zA-Z0-9_.-]+$ ]] || { echo "Invalid client ID" >&2; exit 1; }
read -r -p "Recipient label (optional; computer name is detected automatically): " display
read -r -p "Gateway DNS name or IP: " host
read -r -p "TLS gateway port [32443]: " port
port="${port:-32443}"
read -r -a devices -p "Allowed registered device IDs (space separated): "
(("${#devices[@]}" > 0)) || { echo "No device grants selected." >&2; exit 1; }
read -r -p "Output JSON file (new path): " out
test -n "$out" && test ! -e "$out" || { echo "Refusing to overwrite." >&2; exit 1; }
args=()
for id in "${devices[@]}"; do args+=(--allow "$id"); done
if command -v cap-usbip-admin >/dev/null 2>&1; then tool=(cap-usbip-admin); else tool=(python3 -m cap_usbip.admin); fi
"${tool[@]}" --state-dir "$state" enroll-client --client-id "$client" --display-name "${display:-$client}" --server-host "$host" --server-port "$port" --bundle-out "$out" "${args[@]}"
chmod 600 "$out"
echo "Send only to the intended recipient through a confidential channel. Never commit the JSON to Git."
