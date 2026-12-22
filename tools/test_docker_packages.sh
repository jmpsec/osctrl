#!/usr/bin/env bash
# Checks a running docker-compose-packages.yml stack end to end: every package
# runs, the UI and API answer through nginx, the osquery client enrolls and
# answers a query, osctrl-mcp reads from the API, and, if osctrl-single is up,
# osctrl.target works. Run with `make docker_packages_check`.
set -euo pipefail
cd "$(dirname "$0")/.."

compose=(docker compose -f docker-compose-packages.yml --profile single)
in_container() { "${compose[@]}" exec -T "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "  ok  $*"; }
# until_ok SECONDS COMMAND...: wait for COMMAND to succeed
until_ok() {
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "${SECONDS}" -lt "${end}" ] || return 1
        sleep 2
    done
}

ui="https://$("${compose[@]}" port osctrl-nginx 8444)"
sql() { in_container osctrl-postgres sh -c 'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"' sh "$1"; }

# --- the packages
for b in tls api cli mcp; do
    version=$(in_container osctrl-cli "/opt/osctrl/bin/osctrl-${b}" --version) || fail "osctrl-${b} does not run"
    ok "osctrl-${b}: ${version}"
done

# --- nginx, UI and API
until_ok 60 curl -fsSk "${ui}/" || fail "the UI does not answer at ${ui}"
curl -fsSk "${ui}/" | grep -q '<div id="root">' || fail "${ui} is not the osctrl UI"
ok "UI at ${ui}"

user=$(in_container osctrl-cli printenv OSCTRL_USER)
pass=$(in_container osctrl-cli printenv OSCTRL_PASS)
login() {
    token=$(printf '{"username":"%s","password":"%s"}' "${user}" "${pass}" |
        curl -fsSk -X POST "${ui}/api/v1/login/dev" -H 'Content-Type: application/json' -d @- |
        sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    test -n "${token}"
}
until_ok 60 login || fail "could not log in as ${user}"
login
ok "API login as ${user}"

# --- osquery
enrolled() { sql "SELECT uuid FROM osquery_nodes WHERE hostname = '${client}'" | grep .; }
client=$(in_container osquery-1 hostname)
until_ok 90 enrolled || fail "osquery-1 (${client}) did not enroll"
uuid=$(enrolled | head -1)
ok "osquery-1 enrolled as ${uuid}"

query=$(curl -fsSk -X POST "${ui}/api/v1/queries/dev" -H "Authorization: Bearer ${token}" \
    -H 'Content-Type: application/json' \
    -d "{\"uuid_list\":[\"${uuid}\"],\"query\":\"SELECT version FROM osquery_info;\",\"exp_hours\":1}" |
    sed -n 's/.*"query_name":"\([^"]*\)".*/\1/p')
test -n "${query}" || fail "could not start an on-demand query"
answered() { sql "SELECT executions FROM distributed_queries WHERE name = '${query}'" | grep -x 1; }
until_ok 180 answered || fail "on-demand query ${query} was not answered"
ok "on-demand query answered"

# --- osctrl-mcp, over stdio
export OSCTRL_API_TOKEN=${token}
tools=$({
    echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"1"}}}'
    echo '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    echo '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_environments","arguments":{}}}'
    sleep 3
} | in_container -e OSCTRL_API_TOKEN -e OSCTRL_API_URL=https://osctrl-nginx:8444 -e OSCTRL_INSECURE=true \
    osctrl-cli /opt/osctrl/bin/osctrl-mcp 2>/dev/null) || true
grep '"id":2' <<<"${tools}" | grep -v '"isError":true' | grep -q 'dev' || fail "osctrl-mcp did not list the dev environment: ${tools}"
ok "osctrl-mcp listed the environments"

# --- the osctrl package, if it is running (not on RPM)
if [ -n "$("${compose[@]}" ps -q osctrl-single)" ]; then
    until_ok 120 in_container osctrl-single systemctl is-active osctrl.target osctrl-tls osctrl-api osctrl-web osctrl-osqueryd postgresql ||
        fail "osctrl.target is not up: $(in_container osctrl-single systemctl --no-pager --failed)"
    until_ok 30 in_container osctrl-single curl -fsSk https://127.0.0.1:8444/ || fail "osctrl-single: the UI does not answer"
    single_enrolled() { in_container osctrl-single setpriv --reuid=postgres --regid=postgres --init-groups psql -X -d osctrl -Atc 'SELECT count(*) FROM osquery_nodes' | grep -x 1; }
    until_ok 90 single_enrolled || fail "osctrl-single: osqueryd did not enroll"
    ok "osctrl-single: osctrl.target up, osqueryd enrolled"
fi
echo "PASS"
