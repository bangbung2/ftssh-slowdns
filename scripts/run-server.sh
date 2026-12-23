#!/bin/sh
# Dipanggil systemd dengan variabel dari /etc/ftssh/server.conf.
set -eu
exec /usr/local/lib/ftssh/bin/ftssh-server \
  --listen "${FTSSH_LISTEN:-0.0.0.0:53}" \
  --domain "$FTSSH_NS_DOMAIN" \
  --target "127.0.0.1:${FTSSH_SSH_PORT:-22}" \
  --allowed-qtypes "$FTSSH_ALLOWED_QTYPES" \
  --modes "${FTSSH_MODES:-ssh}" \
  --tun-token "${FTSSH_TUNNEL_TOKEN:-}" \
  --status-file "${FTSSH_STATUS_FILE:-/run/ftssh/status.json}"
