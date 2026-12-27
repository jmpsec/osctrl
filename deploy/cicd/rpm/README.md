# dnf repository

`packages.osctrl.net/rpm` serves the RPM packages of every release as one
signed dnf/yum repository, for x86_64 and aarch64, on RHEL, Rocky Linux and
AlmaLinux 8 and later and Fedora. There is no `osctrl` single-machine package
for RPM yet: setting up PostgreSQL there differs from Debian and Arch.

GoReleaser signs each package with `RPM_GPG_PRIVATE_KEY` (nfpm's
`rpm.signature`). The `rpm` job of
[`release.yml`](../../../.github/workflows/release.yml) then runs
[`publish.sh`](./publish.sh) in a Fedora container:

1. the release's packages stay where GoReleaser put them, as release assets.
   `publish.sh` refuses any that is not signed with the repository key;
2. their entries are added to the metadata (`rpm/repodata/`), each listed as
   `https://packages.osctrl.net/pool/<tag>/<file>`, as for APT. Earlier
   releases come from the old metadata, so every version stays installable.
   `repomd.xml` is signed (`repomd.xml.asc`) and pushed to `web/rpm/` of
   `jmpsec/packages.osctrl.net`, with the public key and `osctrl.repo`. The
   landing page is edited there: the script only sets its key fingerprint;
3. the job waits for the new metadata to be live, then installs the release
   from `https://packages.osctrl.net/rpm` in clean AlmaLinux 8 and 9
   containers, with `gpgcheck` and `repo_gpgcheck` on.

Packages go through the APT repository's Cloudflare redirect of `/pool/*` to
the release assets: no new rule. Rerunning the job only re-signs the metadata.

## One-time setup

The APT repository's setup ([`../apt/README.md`](../apt/README.md)) comes
first: this job uses the same Pages repository, deploy key
(`APT_REPO_DEPLOY_KEY`) and redirect. Then create the signing key on a trusted
machine, without a passphrase, since CI has to use it unattended:

```bash
gpg --batch --passphrase '' --quick-gen-key "osctrl RPM repository" rsa4096 sign never
gpg --armor --export-secret-keys "osctrl RPM repository" > osctrl-rpm-private.asc
```

It is RSA, not Ed25519 like the APT key, because the rpm in EL8 (4.14) cannot
verify Ed25519 signatures. Add `osctrl-rpm-private.asc` as the
`RPM_GPG_PRIVATE_KEY` Actions secret of `jmpsec/osctrl`, keep an offline
backup, then delete the file. Without the secret the release still publishes,
with unsigned RPM packages, and the `rpm` job fails.

## Key rotation

The key does not expire. Rotating it means every published package must be
signed again, and the old releases' assets cannot be re-signed in place, so
avoid it unless the key leaks. Then:

1. Create a new key as above and replace `RPM_GPG_PRIVATE_KEY`.
2. Empty `web/rpm/repodata/` in the Pages repository, so the metadata starts
   over with the next release.
3. Announce it: users remove the old key (`rpm -e gpg-pubkey-<id>`) and dnf
   imports the new one from `osctrl.repo`.
