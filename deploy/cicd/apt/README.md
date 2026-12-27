# APT repository

`packages.osctrl.net` serves the DEB packages of every release as one signed
`stable` suite, for amd64 and arm64. The `apt` job of
[`release.yml`](../../../.github/workflows/release.yml) runs
[`publish.sh`](./publish.sh) after each release:

1. the release's packages stay where GoReleaser put them, as release assets;
2. their entries, as `pool/<tag>/<file>`, are appended to the index (`dists/stable/main/binary-*/Packages`),
   which is signed (`InRelease`, `Release.gpg`) and pushed to `web/` of
   `jmpsec/packages.osctrl.net`, with the public key and a deb822
   `osctrl.sources`; that repository's Pages workflow deploys `web/`. The
   landing page is edited there: the script only sets its key fingerprint;
3. the job waits for the new `InRelease` to be live, then installs the
   release from `https://packages.osctrl.net` in a clean Debian 12 container.

`packages.osctrl.net` goes through Cloudflare, which redirects `/pool/<tag>/<file>`
to `https://github.com/jmpsec/osctrl/releases/download/<tag>/<file>`; apt
follows the redirect and checks each package against the signed index.
Deleting a release's assets breaks installing that version. Packages already in the index are skipped, so rerunning the job only
re-signs the index.

## One-time setup

1. **Signing key.** On a trusted machine, create a key used only for this
   repository, without a passphrase, since CI has to use it unattended:

   ```bash
   gpg --batch --passphrase '' --quick-gen-key "osctrl APT repository" ed25519 sign never
   gpg --armor --export-secret-keys "osctrl APT repository" > osctrl-apt-private.asc
   ```

   Add `osctrl-apt-private.asc` as the `APT_GPG_PRIVATE_KEY` Actions secret of
   `jmpsec/osctrl`, keep an offline backup, then delete the file.
2. **Pages repository.** `jmpsec/packages.osctrl.net` deploys `web/` with
   its own Pages workflow on every push to `main`; pushes with a deploy key
   start workflows. Set Pages to deploy from GitHub Actions, with the custom
   domain `packages.osctrl.net`. Add a deploy key with write access,
   and its private half as the `APT_REPO_DEPLOY_KEY` secret of `jmpsec/osctrl`.
3. **DNS and redirect.** Add `packages` as a CNAME to `jmpsec.github.io`,
   DNS only, until Pages has issued its certificate and "Enforce HTTPS" is on.
   Then turn on the proxy, set SSL/TLS to Full for that hostname, and add a
   single redirect rule with a wildcard pattern: request URL
   `https://packages.osctrl.net/pool/*`, target URL
   `https://github.com/jmpsec/osctrl/releases/download/${1}`, status 301.

The first release after this setup fills the repository. Releases tagged
before the `apt` job existed are not published. Until the setup is done, the
`apt` job fails after the release itself has been published.

## Key rotation

The key does not expire: users install it once as
`/etc/apt/keyrings/osctrl.gpg`, and an expired key would stop `apt update`.
Rotate it if it leaks or as a planned change. Rotating means each user
downloads the new `osctrl.gpg`, so announce it with the release notes first.
To rotate:

1. Create a new key as above.
2. Replace the `APT_GPG_PRIVATE_KEY` secret.
3. Rerun the `apt` job. This re-signs the index and replaces `osctrl.gpg`.

Revoke the old key if it leaked.
