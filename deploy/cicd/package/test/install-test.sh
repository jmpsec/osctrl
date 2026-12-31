#!/usr/bin/env bash
# End-to-end test of the DEB, Arch Linux or RPM packages, run as root inside
# a clean Debian, Ubuntu, Arch Linux or RHEL-like container booted with
# systemd (see .github/workflows/packages.yml):
#
#   install-test.sh NEW_DIR [OLD_DIR]
#
# Installs the packages in NEW_DIR (over the release in OLD_DIR, if given),
# turns on osctrl.target, checks the local osqueryd enrolls and answers an
# on-demand query, turns the target off and on over the kept data, then
# purges everything. RPM has no osctrl package, so there it checks the install
# and removal only. Based on the Arch package's smoke test,
# https://github.com/grenudi/osctrl-arch.
set -euo pipefail

new_dir=$1
old_dir=${2:-}
export DEBIAN_FRONTEND=noninteractive
# Keep edited config on upgrade, as an admin answering dpkg's prompt would.
# Snapshot builds (0.7.3~SNAPSHOT-...) sort before their release.
apt_install=(apt-get install -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --allow-downgrades)
if command -v pacman >/dev/null; then
    pm=pacman
    ext=pkg.tar.zst
elif command -v dnf >/dev/null; then
    pm=dnf
    ext=rpm
else
    pm=apt
    ext=deb
fi
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
cli=(setpriv --reuid=osctrl --regid=osctrl --init-groups /opt/osctrl/bin/osctrl-cli --db --db-file /opt/osctrl/config/api.yml)
services=(osctrl-tls osctrl-api osctrl-web osctrl-osqueryd)
packages=(osctrl osctrl-tls osctrl-api osctrl-cli osctrl-mcp osctrl-frontend)
host=$(cat /proc/sys/kernel/hostname)
password=$(openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')

fail() {
    echo "FAIL: $*" >&2
    systemctl --no-pager list-dependencies osctrl.target >&2 || true
    systemctl --no-pager --failed >&2 || true
    journalctl --no-pager -n 100 -u 'osctrl*' >&2 || true
    exit 1
}
ok() { echo "  ok  $*"; }
# until_ok SECONDS COMMAND...: wait for COMMAND to succeed
until_ok() {
    local n=$1
    shift
    for _ in $(seq "$n"); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}
active() { for u in "$@"; do systemctl is-active -q "$u" || return 1; done; }
inactive() { for u in "$@"; do ! systemctl is-active -q "$u" || return 1; done; }
psql_osctrl() { setpriv --reuid=postgres --regid=postgres --init-groups psql -X -d osctrl -Atc "$1"; }
# The packages for this system in a directory; install, version, remove.
pkgs() { find "$1" -maxdepth 1 \( -name "*_${arch}.${ext}" -o -name "*_all.${ext}" \) | sort; }
pkg_install() {
    case "${pm}" in
        pacman) pacman -U --noconfirm "$@" ;;
        dnf) dnf install -y -q "$@" ;;
        apt) "${apt_install[@]}" "$@" ;;
    esac
}
pkg_version() {
    case "${pm}" in
        pacman) pacman -Q "$1" | cut -d' ' -f2 ;;
        dnf) rpm -q --qf '%{VERSION}-%{RELEASE}' "$1" ;;
        apt) dpkg-query -W -f '${Version}' "$1" ;;
    esac
}
pkg_installed() {
    case "${pm}" in
        pacman) pacman -Q "$1" ;;
        dnf) rpm -q "$1" ;;
        apt) dpkg-query -W "$1" ;;
    esac
}
pkg_purge() {
    case "${pm}" in
        pacman) pacman -Rn --noconfirm "$@" ;;
        dnf) dnf remove -y -q "$@" ;;
        apt) apt-get purge -y -q "$@" ;;
    esac
}

# Turn on osctrl.target and check everything it sets up and runs.
start_target() {
    systemctl enable --now osctrl.target || fail "osctrl.target did not start"
    until_ok 30 active osctrl.target postgresql "${services[@]}" || fail "not everything is active"
    test "$(stat -c '%U %G %a' /opt/osctrl/config/osctrl.key)" = "root osctrl 640" || fail "TLS key is not root:osctrl 640"
    grep -Eq '^  jwtSecret: "[0-9a-f]{64}"$' /opt/osctrl/config/api.yml || fail "no JWT secret in api.yml"
    test "$(stat -c '%U %a' /run/osctrl-enroll/osctrl.secret)" = "osctrl 600" || fail "enroll secret is not osctrl 600"
    until_ok 30 curl -fsSk https://127.0.0.1:8444/ || fail "the web UI did not answer"
    # nginx serves the UI before osctrl-api listens, and an active unit may not yet.
    until_ok 30 curl -fsSk https://127.0.0.1:8444/api/v1/checks-no-auth || fail "osctrl-api did not answer through the web UI"
    ok "osctrl.target: database, keys, schema, environment, enrollment and services active"
}

# The container may still be booting: apt fails until /tmp is set up.
# Wait for systemd to start, then for it to finish booting; "degraded" (a
# unit failed, common in containers) still exits non-zero.
until_ok 60 test -S /run/systemd/private || fail "systemd did not start"
timeout 120 systemctl is-system-running --wait >/dev/null || true

# --- prerequisites: osquery from Arch's repositories, or osquery's own; none
# for RPM, which does not run osctrl.target
systemctl is-system-running --wait >/dev/null 2>&1 || true
if [ "${pm}" = pacman ]; then
    pacman -Syu --noconfirm --needed curl procps-ng openssl osquery >/dev/null
elif [ "${pm}" = dnf ]; then
    dnf install -y -q procps-ng >/dev/null
else
    apt-get update -qq
    apt-get install -y -qq curl ca-certificates gnupg procps openssl >/dev/null
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://pkg.osquery.io/deb/pubkey.gpg | gpg --dearmor -o /etc/apt/keyrings/osquery.gpg
    echo "deb [arch=${arch} signed-by=/etc/apt/keyrings/osquery.gpg] https://pkg.osquery.io/deb deb main" > /etc/apt/sources.list.d/osquery.list
    apt-get update -qq
    apt-get install -y -qq osquery >/dev/null
fi
osquery=none
pkg_installed osquery >/dev/null 2>&1 && osquery=$(pkg_version osquery)
ok "$(. /etc/os-release && echo "${PRETTY_NAME}") ${arch}, osquery ${osquery}"

# --- previous release, if given
old_target=false
if [ -n "${old_dir}" ]; then
    mapfile -t old_pkgs < <(pkgs "${old_dir}")
    pkg_install "${old_pkgs[@]}" >/dev/null || fail "could not install the previous release"
    inactive osctrl-tls osctrl-api || fail "installing the previous release started a service"
    ok "previous release $(pkg_version osctrl-tls) installed, nothing started"
    if pkg_installed osctrl >/dev/null 2>&1; then
        start_target
        "${cli[@]}" user add --admin --username admin --fullname admin --environment local --password "${password}" >/dev/null || fail "admin user"
        old_target=true
        ok "previous release running under osctrl.target, admin user made"
    fi
fi

# --- install (or upgrade to) the new packages
mapfile -t new_pkgs < <(pkgs "${new_dir}")
pkg_install "${new_pkgs[@]}" >/tmp/install.log 2>&1 || fail "could not install the packages: $(cat /tmp/install.log)"
# pacman warns when a packaged directory's mode or owner is not the one on disk.
! grep 'differ on /opt/osctrl' /tmp/install.log || fail "packaged directories differ from pre-install.sh's"
id osctrl >/dev/null || fail "no osctrl user"
if ! "${old_target}"; then
    inactive osctrl.target "${services[@]}" || fail "installing started a service"
fi
grep -q '^  port: 9002$' /opt/osctrl/config/api.yml || fail "api.yml is not the new sample"
configs=(tls.yml api.yml)
pkg_installed osctrl >/dev/null 2>&1 && configs+=(osctrl-web.conf)
for f in "${configs[@]}"; do
    test "$(stat -c '%U %G %a' "/opt/osctrl/config/${f}")" = "root osctrl 640" || fail "${f} is not root:osctrl 640"
done
ls /opt/osctrl/data/*.json >/dev/null || fail "no osquery table data"
for b in tls api cli mcp; do
    /opt/osctrl/bin/osctrl-${b} --version >/dev/null || fail "osctrl-${b} does not run"
done
ok "installed $(pkg_version osctrl-tls), nothing started"

# --- without the osctrl package (RPM) there is no osctrl.target: remove
if ! pkg_installed osctrl >/dev/null 2>&1; then
    pkg_purge osctrl-tls osctrl-api osctrl-cli osctrl-mcp osctrl-frontend >/dev/null || fail "remove failed"
    test -z "$(find /usr/lib/systemd/system /lib/systemd/system -name 'osctrl*' 2>/dev/null)" || fail "units left behind"
    ! pkg_installed osctrl-tls >/dev/null 2>&1 || fail "osctrl-tls is still installed"
    ok "removed: no units"
    echo "PASS"
    exit 0
fi

# --- turn it on
if "${old_target}"; then
    # An upgrade does not restart services: the admin does, and migrate runs again.
    systemctl restart osctrl.target || fail "osctrl.target did not restart after the upgrade"
    "${cli[@]}" user show --username admin >/dev/null || fail "the admin user was lost in the upgrade"
    ok "upgrade kept the data"
fi
start_target
if ! "${old_target}"; then
    "${cli[@]}" user add --admin --username admin --fullname admin --environment local --password "${password}" >/dev/null || fail "admin user"
    ok "admin user"
fi

# --- the local osqueryd enrolls and answers an on-demand query
enrolled() { psql_osctrl "SELECT count(*) FROM osquery_nodes WHERE hostname = '${host}'" | grep -x 1 >/dev/null; }
until_ok 120 enrolled || fail "osqueryd did not enroll"
uuid=$(psql_osctrl "SELECT uuid FROM osquery_nodes WHERE hostname = '${host}'")
ok "osqueryd enrolled as ${uuid}"

token=$(curl -fsSk -X POST https://127.0.0.1:8444/api/v1/login/local -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"${password}\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
test -n "${token}" || fail "could not log in through the web UI's /api/"
query=$(curl -fsSk -X POST https://127.0.0.1:8444/api/v1/queries/local -H "Authorization: Bearer ${token}" \
    -H 'Content-Type: application/json' \
    -d "{\"uuid_list\":[\"${uuid}\"],\"query\":\"SELECT version FROM osquery_info;\",\"exp_hours\":1}" |
    sed -n 's/.*"query_name":"\([^"]*\)".*/\1/p')
test -n "${query}" || fail "could not start an on-demand query"
answered() { psql_osctrl "SELECT executions FROM distributed_queries WHERE name = '${query}'" | grep -x 1 >/dev/null; }
until_ok 180 answered || fail "on-demand query ${query} was not answered"
ok "on-demand query answered"

# --- off, and on again over the kept data
systemctl disable --now osctrl.target
until_ok 30 inactive osctrl.target "${services[@]}" || fail "something is still running after disable --now"
test ! -e /run/osctrl-enroll || fail "/run/osctrl-enroll was left behind"
active postgresql || fail "turning osctrl off stopped postgresql"
ok "off: services and osqueryd stopped, enrollment files gone, postgresql running"

start_target
journalctl --no-pager -u osctrl-env | grep "Skipped due to 'exec-condition'" >/dev/null || fail "osctrl-env did not skip the existing environment"
"${cli[@]}" user show --username admin >/dev/null || fail "the admin user was lost"
ok "on again: environment and admin kept"

# --- purge
pkg_purge "${packages[@]}" >/dev/null || fail "purge failed"
until_ok 30 inactive osctrl.target "${services[@]}" || fail "something is still running after purge"
nothing_left() { ! pgrep -u osctrl && ! pgrep -f /run/osctrl-enroll; }
until_ok 30 nothing_left || fail "still running: $(pgrep -a -u osctrl; pgrep -af /run/osctrl-enroll)"
test -z "$(find /usr/lib/systemd/system /lib/systemd/system -name 'osctrl*' 2>/dev/null)" || fail "units left behind"
# pacman has no purge: like edited config, the generated key stays.
[ "${pm}" = pacman ] || test ! -e /opt/osctrl/config/osctrl.key || fail "the TLS key was left behind"
ok "purged: nothing running, no units, no keys"
echo "PASS"
