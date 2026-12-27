#!/usr/bin/env bash
# Builds the signed pacman repository [osctrl] served at
# packages.osctrl.net/arch/$arch from a release's Arch Linux packages (see
# .github/workflows/release.yml):
#
#   publish.sh PKG_DIR REPO_DIR
#
# REPO_DIR is the web/ folder of jmpsec/packages.osctrl.net. The signed
# database and each package's .sig (pacman fetches it beside the package) go
# there, rebuilt from scratch with this release alone: a pacman repository
# offers one version of each package. The packages stay assets of the GitHub
# release: Cloudflare redirects packages.osctrl.net/arch/*/*.pkg.tar.zst to
# github.com/jmpsec/osctrl/releases/latest/download/*.
#
# Signs with GPGKEY, or gpg's default key. Needs repo-add (pacman) and gpg:
# run it on Arch Linux.
set -euo pipefail

pkg_dir=$(realpath "$1")
repo=$2
key=${GPGKEY:-}
gpg_sign=(gpg --batch --yes)
[ -n "$key" ] && gpg_sign+=(--local-user "$key")

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# GoReleaser names them NAME_VERSION_linux_GOARCH, or _all for arch=any.
for pair in x86_64:amd64 aarch64:arm64; do
    arch=${pair%:*}
    goarch=${pair#*:}
    mkdir -p "$stage/$arch"
    for pkg in "$pkg_dir"/*_linux_"$goarch".pkg.tar.zst "$pkg_dir"/*_linux_all.pkg.tar.zst; do
        ln -s "$pkg" "$stage/$arch/"
        "${gpg_sign[@]}" --detach-sign -o "$stage/$arch/$(basename "$pkg").sig" "$pkg"
    done
    repo-add --quiet --sign ${key:+--key "$key"} \
        "$stage/$arch/osctrl.db.tar.gz" "$stage/$arch"/*.pkg.tar.zst
    # repo-add makes osctrl.db a symlink to osctrl.db.tar.gz; serve plain files.
    rm -rf "${repo:?}/arch/$arch"
    mkdir -p "$repo/arch/$arch"
    for f in osctrl.db osctrl.db.sig osctrl.files osctrl.files.sig; do
        cp -L "$stage/$arch/$f" "$repo/arch/$arch/$f"
    done
    cp "$stage/$arch"/*.pkg.tar.zst.sig "$repo/arch/$arch/"
done

gpg --batch --armor --export ${key:+"$key"} >"$repo/arch/osctrl.asc"
# The page is edited in jmpsec/packages.osctrl.net; only its key fingerprint is
# set here, so it stays right after a key rotation.
fingerprint=$(gpg --batch --with-colons --fingerprint ${key:+"$key"} | awk -F: '/^fpr/ {print $10; exit}')
sed -i -E "s/\b[0-9A-F]{40}\b/$fingerprint/g" "$repo/arch/index.html"
