#!/usr/bin/env bash
# Installs packages from packages.osctrl.net and osquery's own repository, with
# the commands README.md documents. Runs while building Dockerfile-packages:
#
#   install.sh PACKAGE...
set -euo pipefail

url=https://packages.osctrl.net

if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends curl ca-certificates gnupg openssl
    if [ ! -e /etc/apt/sources.list.d/osctrl.sources ]; then
        install -d -m 0755 /etc/apt/keyrings
        curl -fsSL -o /etc/apt/keyrings/osctrl.gpg "$url/osctrl.gpg"
        curl -fsSL -o /etc/apt/sources.list.d/osctrl.sources "$url/osctrl.sources"
        curl -fsSL https://pkg.osquery.io/deb/pubkey.gpg | gpg --dearmor -o /etc/apt/keyrings/osquery.gpg
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/osquery.gpg] https://pkg.osquery.io/deb deb main" \
            >/etc/apt/sources.list.d/osquery.list
        apt-get update -q
    fi
    apt-get install -y -q --no-install-recommends "$@"
    # Debian's default site would answer on port 80 instead of osctrl's.
    rm -f /etc/nginx/sites-enabled/default
elif command -v dnf >/dev/null; then
    curl -fsSL -o /etc/yum.repos.d/osctrl.repo "$url/rpm/osctrl.repo"
    curl -fsSL -o /etc/pki/rpm-gpg/RPM-GPG-KEY-osquery https://pkg.osquery.io/rpm/GPG
    curl -fsSL -o /etc/yum.repos.d/osquery.repo https://pkg.osquery.io/rpm/osquery-s3-rpm.repo
    dnf install -y --setopt=install_weak_deps=False openssl hostname "$@"
else
    # --disable-sandbox: pacman's sandbox does not work under emulation, and
    # Arch Linux's image is amd64 only.
    if ! grep -q '^\[osctrl\]' /etc/pacman.conf; then
        curl -fsSL -o /tmp/osctrl.asc "$url/arch/osctrl.asc"
        pacman-key --init
        pacman-key --add /tmp/osctrl.asc
        pacman-key --lsign-key "$(gpg --show-keys --with-colons /tmp/osctrl.asc | awk -F: '/^fpr/ {print $10; exit}')"
        printf '[osctrl]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$url" >>/etc/pacman.conf
    fi
    pacman -Syu --noconfirm --needed --disable-sandbox openssl inetutils "$@"
fi
