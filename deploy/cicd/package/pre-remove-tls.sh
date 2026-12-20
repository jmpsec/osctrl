#!/bin/sh

set -u

# DEB passes "remove", RPM 0; pacman passes the old version (1.2.3-1) and
# calls this only on removal, never on upgrade.
case "${1:-}" in
    0|remove|*.*)
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl disable --now osctrl-tls.service || true
        fi
        ;;
esac
