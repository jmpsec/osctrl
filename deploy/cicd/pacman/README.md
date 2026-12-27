# pacman repository

`packages.osctrl.net/arch/$arch` serves the Arch Linux packages of the latest
release as the signed pacman repository `[osctrl]`, for x86_64 and aarch64.
They are built by GoReleaser (nfpm's `archlinux` format) with the DEB and RPM
packages, from the same binaries, with the same `/opt/osctrl` layout and
`osctrl.target`. The design comes from
[grenudi/osctrl-arch](https://github.com/grenudi/osctrl-arch) (0BSD).

The `pacman` job of [`release.yml`](../../../.github/workflows/release.yml)
runs [`publish.sh`](./publish.sh) in an Arch Linux container after each
release:

1. the release's packages stay where GoReleaser put them, as release assets;
2. the database (`osctrl.db`, `osctrl.files`) is rebuilt with that release
   alone, since a pacman repository offers one version of each package. The
   database and each package's `.sig` are signed with the APT repository's key
   and pushed to `web/arch/` of `jmpsec/packages.osctrl.net`, with the public
   key. The landing page is edited there: the script only sets its key
   fingerprint;
3. the job waits for the new database to be live, then installs the release
   from `https://packages.osctrl.net/arch` in a clean Arch Linux container.

Only the latest release is published: a tag that is not the repository's
latest release (a patch to an older line) is skipped. A rerun rebuilds the
same database.

`packages.osctrl.net` goes through Cloudflare, which redirects
`/arch/<arch>/<file>.pkg.tar.zst` to
`https://github.com/jmpsec/osctrl/releases/latest/download/<file>.pkg.tar.zst`;
pacman follows the redirect and checks each package against its `.sig`, which
Pages serves. Between a release being published and the job finishing, the
database still lists the previous release's packages, which `latest` no longer
has: `pacman -Syu` fails for osctrl for those few minutes and works again
after.

## One-time setup

The APT repository's setup ([`../apt/README.md`](../apt/README.md)) comes first: this job uses the same Pages
repository, deploy key (`APT_REPO_DEPLOY_KEY`) and signing key
(`APT_GPG_PRIVATE_KEY`). Then add a second Cloudflare redirect rule with a
wildcard pattern: request URL `https://packages.osctrl.net/arch/*/*.pkg.tar.zst`,
target URL `https://github.com/jmpsec/osctrl/releases/latest/download/${2}.pkg.tar.zst`,
status 302. Use 302, not 301: the target changes with every release.

## Key rotation

As for the APT repository. Arch users add the new key with `pacman-key --add`
and `pacman-key --lsign-key`.
