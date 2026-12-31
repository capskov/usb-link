#!/usr/bin/env bash
set -euo pipefail

# CAP Secure USB/IP — Linux Gateway Launcher Helper
# Example:
#   STATE_DIR=/etc/cap-usbip LISTEN_PORT=32443 ./scripts/cap-usbip-gateway.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
STATE_DIR="${STATE_DIR:-${REPO_ROOT}/state}"
LISTEN_HOST="${LISTEN_HOST:-127.0.0.1}"
LISTEN_PORT="${LISTEN_PORT:-32443}"
UPSTREAM_HOST="${UPSTREAM_HOST:-127.0.0.1}"
UPSTREAM_PORT="${UPSTREAM_PORT:-3240}"
PID_FILE="${PID_FILE:-${STATE_DIR}/gateway.pid}"

export PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"

exec python3 -m cap_usbip.gateway \
  --listen-host "${LISTEN_HOST}" \
  --listen-port "${LISTEN_PORT}" \
  --upstream-host "${UPSTREAM_HOST}" \
  --upstream-port "${UPSTREAM_PORT}" \
  --ca-cert "${STATE_DIR}/pki/ca.crt" \
  --server-cert "${STATE_DIR}/pki/server.crt" \
  --server-key "${STATE_DIR}/pki/server.key" \
  --policy "${STATE_DIR}/policy.json" \
  --pid-file "${PID_FILE}" \
  "$@"
