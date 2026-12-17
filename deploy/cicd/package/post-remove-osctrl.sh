#!/bin/sh

set -u

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

# osctrl-keys.service made these; the database is kept.
if [ "${1:-}" = "purge" ]; then
    rm -f /opt/osctrl/config/osctrl.crt /opt/osctrl/config/osctrl.key
fi
