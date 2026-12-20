#!/bin/sh

set -eu

# The services read these as group osctrl. nfpm's Arch Linux packages ship
# every file as root:root, ignoring file_info's owner and group, so set the
# group here; DEB and RPM already have it. Arch runs this on upgrade too.
for f in tls.yml tls.yml.example api.yml api.yml.example osctrl-web.conf; do
    if [ -e "/opt/osctrl/config/${f}" ]; then
        chgrp osctrl "/opt/osctrl/config/${f}"
    fi
done

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
