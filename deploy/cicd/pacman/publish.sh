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
url=https://packages.osctrl.net/arch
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
fingerprint=$(gpg --batch --with-colons --fingerprint ${key:+"$key"} | awk -F: '/^fpr/ {print $10; exit}')
cat >"$repo/arch/index.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>osctrl packages for Arch Linux</title></head>
<body>
<h1>osctrl pacman repository</h1>
<p>Arch Linux, x86_64 and aarch64. The latest release only; <code>pacman -Syu</code> keeps it current.</p>
<pre>
curl -fsSL -o /tmp/osctrl.asc $url/osctrl.asc
sudo pacman-key --add /tmp/osctrl.asc
sudo pacman-key --lsign-key $fingerprint
printf '[osctrl]\nSigLevel = Required\nServer = $url/\$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu osctrl
</pre>
<p>Signing key fingerprint: <code>$fingerprint</code></p>
<p>See <a href="https://docs.osctrl.net">docs.osctrl.net</a> and
<a href="https://github.com/jmpsec/osctrl">github.com/jmpsec/osctrl</a>.</p>
</body>
</html>
EOF
