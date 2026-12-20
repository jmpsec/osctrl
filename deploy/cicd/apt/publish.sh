#!/usr/bin/env bash
# Adds a release's DEB packages to the APT repository served at
# packages.osctrl.net (see .github/workflows/release.yml):
#
#   publish.sh DEB_DIR REPO_DIR TAG
#
# REPO_DIR is the web/ folder of jmpsec/packages.osctrl.net, which its Pages
# workflow deploys: the signed index. The packages themselves stay assets of
# the GitHub release TAG: the index lists them as pool/TAG/FILE, and
# Cloudflare redirects packages.osctrl.net/pool/* to
# github.com/jmpsec/osctrl/releases/download/*. Packages already in the index
# are skipped, so a rerun only re-signs it.
#
# Signs with APT_GPG_KEY_ID, or gpg's default key. Needs apt-ftparchive
# (apt-utils) and gpg.
set -euo pipefail

deb_dir=$1
repo=$2
tag=$3
url=https://packages.osctrl.net
dists=$repo/dists/stable
key=${APT_GPG_KEY_ID:-}
gpg_sign=(gpg --batch --yes)
[ -n "$key" ] && gpg_sign+=(--local-user "$key")

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$dists/main/binary-amd64" "$dists/main/binary-arm64"
touch "$dists/main/binary-amd64/Packages" "$dists/main/binary-arm64/Packages"

for deb in "$deb_dir"/*.deb; do
    path=pool/$tag/$(basename "$deb")
    if grep -qxF "Filename: $path" "$dists"/main/binary-*/Packages; then
        echo "already published: $path"
        continue
    fi
    mkdir -p "$stage/pool/$tag"
    ln -s "$(realpath "$deb")" "$stage/$path"
    echo "new: $path"
done

# Append the new packages to each architecture's index; apt-ftparchive -a
# keeps that architecture's packages and the "all" ones. No Packages.gz:
# Cloudflare caches .gz files by default, which could pair a stale index with
# a new InRelease.
if [ -d "$stage/pool" ]; then
    for arch in amd64 arm64; do
        (cd "$stage" && apt-ftparchive -a "$arch" packages pool) >>"$dists/main/binary-$arch/Packages"
    done
fi

rm -f "$dists/Release" "$dists/InRelease" "$dists/Release.gpg"
release=$(mktemp)
(cd "$dists" && apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=osctrl \
    -o APT::FTPArchive::Release::Label=osctrl \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description="osctrl packages" \
    release .) >"$release"
mv "$release" "$dists/Release"
chmod 644 "$dists/Release"
"${gpg_sign[@]}" --clearsign -o "$dists/InRelease" "$dists/Release"
"${gpg_sign[@]}" --armor --detach-sign -o "$dists/Release.gpg" "$dists/Release"

# The rest of the site: the public key, the deb822 source and a landing page.
gpg --batch --export ${key:+"$key"} >"$repo/osctrl.gpg"
gpg --batch --armor --export ${key:+"$key"} >"$repo/osctrl.asc"
cat >"$repo/osctrl.sources" <<EOF
Types: deb
URIs: $url
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/osctrl.gpg
EOF
echo "packages.osctrl.net" >"$repo/CNAME"
touch "$repo/.nojekyll"
fingerprint=$(gpg --batch --with-colons --fingerprint ${key:+"$key"} | awk -F: '/^fpr/ {print $10; exit}')
cat >"$repo/index.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>osctrl packages</title></head>
<body>
<h1>osctrl APT repository</h1>
<p>Debian 12 and later and Ubuntu 22.04 and later, amd64 and arm64.</p>
<pre>
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/osctrl.gpg $url/osctrl.gpg
sudo curl -fsSL -o /etc/apt/sources.list.d/osctrl.sources $url/osctrl.sources
sudo apt-get update
sudo apt-get install osctrl-tls osctrl-api osctrl-cli osctrl-frontend
</pre>
<p>Signing key fingerprint: <code>$fingerprint</code></p>
<p>Arch Linux: see <a href="arch/">arch/</a>. RHEL and Fedora: see <a href="rpm/">rpm/</a>.</p>
<p>See <a href="https://docs.osctrl.net">docs.osctrl.net</a> and
<a href="https://github.com/jmpsec/osctrl">github.com/jmpsec/osctrl</a>.</p>
</body>
</html>
EOF
