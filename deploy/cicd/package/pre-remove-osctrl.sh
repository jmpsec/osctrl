#!/bin/sh

set -u

case "${1:-}" in
    0|remove)
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl disable osctrl.target || true
            # Stopping the target does not wait for the services it stops;
            # stopping this package's units does, before their files go.
            systemctl stop osctrl.target osctrl-osqueryd.service osctrl-web.service \
                osctrl-enroll.service osctrl-env.service osctrl-migrate.service \
                osctrl-keys.service osctrl-db.service || true
        fi
        ;;
esac
