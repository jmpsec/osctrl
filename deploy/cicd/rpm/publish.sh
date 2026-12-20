#!/usr/bin/env bash
# Adds a release's RPM packages to the dnf repository served at
# packages.osctrl.net/rpm (see .github/workflows/release.yml):
#
#   publish.sh RPM_DIR REPO_DIR TAG
#
# REPO_DIR is the web/ folder of jmpsec/packages.osctrl.net. Only the signed
# metadata goes there, in rpm/repodata. The packages stay assets of the GitHub
# release TAG, listed as https://packages.osctrl.net/pool/TAG/FILE, which
# Cloudflare redirects to github.com/jmpsec/osctrl/releases/download/*, as for
# APT. Earlier releases are kept from the old metadata, so every version stays
# installable; a rerun only re-signs.
#
# Every package must already be signed with the same key (GoReleaser signs
# them). Signs with RPM_GPG_KEY_ID, or gpg's default key. Needs createrepo_c,
# rpmkeys and gpg: run it on Fedora.
set -euo pipefail

rpm_dir=$(realpath "$1")
repo=$2/rpm
tag=$3
url=https://packages.osctrl.net
key=${RPM_GPG_KEY_ID:-}
gpg_sign=(gpg --batch --yes)
[ -n "$key" ] && gpg_sign+=(--local-user "$key")

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$repo" "$stage/pool/$tag"
gpg --batch --armor --export ${key:+"$key"} >"$repo/osctrl.asc"

# Refuse unsigned packages, or ones signed with another key: dnf would reject them.
rpmkeys --dbpath "$stage/rpmdb" --import "$repo/osctrl.asc"
for rpm in "$rpm_dir"/*.rpm; do
    rpmkeys --dbpath "$stage/rpmdb" -K "$rpm" | grep -q ' signatures OK$' || {
        echo "not signed with the repository key: $rpm" >&2
        exit 1
    }
    ln -s "$rpm" "$stage/pool/$tag/"
done

# The package list: every package in the current metadata, plus this release.
# --update --skip-stat reuses the old metadata for packages not on disk.
if [ -f "$repo/repodata/repomd.xml" ]; then
    cp -r "$repo/repodata" "$stage/"
    zcat "$repo"/repodata/*-primary.xml.gz | grep -o ' href="[^"]*"' | cut -d'"' -f2
fi >"$stage/list"
(cd "$stage" && ls pool/"$tag"/*.rpm) >>"$stage/list"
sort -u -o "$stage/list" "$stage/list"
# gzip, not zstd: EL8's dnf cannot read zstd metadata. Hashed file names
# (the default) keep Cloudflare's cache of the .gz files harmless.
createrepo_c --quiet --update --skip-stat --no-database --general-compress-type=gz \
    --baseurl "$url/" --pkglist "$stage/list" "$stage"
"${gpg_sign[@]}" --armor --detach-sign -o "$stage/repodata/repomd.xml.asc" "$stage/repodata/repomd.xml"
rm -rf "$repo/repodata"
cp -r "$stage/repodata" "$repo/"

cat >"$repo/osctrl.repo" <<EOF
[osctrl]
name=osctrl
baseurl=$url/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$url/rpm/osctrl.asc
EOF
fingerprint=$(gpg --batch --with-colons --fingerprint ${key:+"$key"} | awk -F: '/^fpr/ {print $10; exit}')
cat >"$repo/index.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>osctrl packages for RHEL and Fedora</title></head>
<body>
<h1>osctrl dnf repository</h1>
<p>RHEL, Rocky Linux and AlmaLinux 8 and later, and Fedora, x86_64 and aarch64.</p>
<pre>
sudo curl -fsSL -o /etc/yum.repos.d/osctrl.repo $url/rpm/osctrl.repo
sudo dnf install osctrl-tls osctrl-api osctrl-cli osctrl-frontend
</pre>
<p>Signing key fingerprint: <code>$fingerprint</code></p>
<p>See <a href="https://docs.osctrl.net">docs.osctrl.net</a> and
<a href="https://github.com/jmpsec/osctrl">github.com/jmpsec/osctrl</a>.</p>
</body>
</html>
EOF
