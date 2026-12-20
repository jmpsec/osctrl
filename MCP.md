# osctrl MCP server

osctrl exposes its read surface over the [Model Context
Protocol](https://modelcontextprotocol.io), so an MCP client — Claude Code,
Claude Desktop, or any other — can inspect a fleet: environments, enrolled
nodes, the osquery schema, distributed query results, Santa rules,
machines, events, configuration, mode overrides and reports, and alert rules
with the silences and acknowledgements that mute them.

There are two ways to run it, serving the same tools:

| | Transport | Who it suits |
|---|---|---|
| **[`osctrl-mcp`](#standalone-osctrl-mcp)** | stdio, launched by the client | One operator on a workstation |
| **[Hosted](#hosted-apiv1mcp)** | HTTP at `/api/v1/mcp` inside osctrl-api | Shared deployment, each user as themselves |

## Standalone: `osctrl-mcp`

Speaks MCP over stdio and is launched by the client, not run as a daemon. It
opens no listening socket and holds no state; every tool call becomes an
authenticated request to osctrl-api.

### Build

```bash
make mcp
```

Produces `bin/osctrl-mcp`.

### Authentication and scope

The binary has no authorization logic of its own. It authenticates to
osctrl-api with a Bearer token, so **that token's per-environment permissions
are the only thing bounding the agent**. A token that cannot see an
environment gets the same empty results the operator would.

Create a dedicated service user rather than reusing a human's token:

```bash
osctrl-cli user add -u mcp-agent -s -e prod
osctrl-cli user change-permissions -u mcp-agent -e prod --user
```

`user change-permissions` (alias `user p`) works in both modes: through the API,
where the token must belong to a global admin, or with `--db -D /path/to/tls.yml`
directly against the database.

Grant `--user` (read) unless the agent genuinely needs query results, which
require query-level access on the environment. The tool set here issues no
writes, but the process still holds whatever the token can do — scope it down.

### Configuration

Pass the API URL and token by environment variable, or point at an
`osctrl-api.json` written by `osctrl-cli login --write`. Flags and environment
variables override the config file, so one file can back several clients
pointed at different environments.

| Flag | Env var | Description |
|------|---------|-------------|
| `--api-url` | `OSCTRL_API_URL` | Base URL of osctrl-api |
| `--api-token` | `OSCTRL_API_TOKEN` | Bearer token (prefer the env var — a flag is visible in the process list) |
| `--config`, `-c` | `OSCTRL_API_FILE` | Path to an `osctrl-api.json` holding url + token |
| `--allow-writes` | `OSCTRL_MCP_ALLOW_WRITES` | Also expose the [write tools](#write-tools). Off by default |
| `--insecure` | `OSCTRL_INSECURE` | Skip TLS verification (development only) |
| `--log-level` | `OSCTRL_LOG_LEVEL` | `debug`, `info` (default), `warn`, `error` |

Logs go to stderr. stdout carries the MCP protocol stream and must stay clean.

The server verifies the token against osctrl-api at startup and exits with a
clear error if the API is unreachable or the token is rejected, rather than
starting and failing one tool call at a time.

### Client setup

Claude Code:

```bash
claude mcp add osctrl \
  --env OSCTRL_API_URL=https://osctrl.example.com \
  --env OSCTRL_API_TOKEN=<service-user-token> \
  -- /opt/osctrl/bin/osctrl-mcp
```

Claude Desktop — in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "osctrl": {
      "command": "/opt/osctrl/bin/osctrl-mcp",
      "env": {
        "OSCTRL_API_URL": "https://osctrl.example.com",
        "OSCTRL_API_TOKEN": "<service-user-token>"
      }
    }
  }
}
```

## Hosted: `/api/v1/mcp`

osctrl-api can serve MCP itself, so operators share one endpoint instead of
each installing a binary. Off by default — enable it in `api.yml`:

```yaml
mcp:
  enabled: false
  allowWrites: false
```

or with `--mcp-enabled` / `MCP_ENABLED=true` and `--mcp-allow-writes` /
`MCP_ALLOW_WRITES=true`. Requires a restart; when disabled the route is not
registered at all.

Point a client at `https://<osctrl-host>/api/v1/mcp` with the caller's own
bearer token. Behind the bundled nginx config this works as-is: `/api/` is
already proxied with `proxy_buffering off`, which the streaming transport
needs. The endpoint accepts `POST` (client messages), `GET` (server-to-client
stream) and `DELETE` (end session). Other methods get `405` from the router,
except `HEAD`, which Go routes to the `GET` pattern: it is authenticated like
any request (`401` without a token) and then gets `405` from the MCP handler.

### Enabling it grants no new access

Requests authenticate with the same bearer token or session cookie as any
other API call. Each tool call is then dispatched **back through osctrl-api's
own handlers** as the calling user, so the per-endpoint permission checks run
exactly as they do for the SPA or osctrl-cli. A caller sees only what their
token already allows; two users hitting the same endpoint get different
results.

That indirection is deliberate. osctrl's read permissions are not uniform —
reading a node and its posture requires `AdminLevel`, queries require
`QueryLevel`, and the osquery schema requires no environment permission.
Restating that policy inside the MCP layer would over-grant the moment the two
drift, so the MCP layer contains no authorization logic and defers entirely to
the handlers.

Dispatch is in-process: no socket, no second listener, no loopback network
hop.

## Tools

### Read tools

Always available. Nothing here mutates anything.

| Tool | Purpose |
|------|---------|
| `list_environments` | Environments the token can see. Enrollment secrets and certificates are deliberately excluded. |
| `fleet_stats` | Totals, active vs inactive, and per-platform / per-environment breakdown. |
| `search_nodes` | Nodes in an environment, filtered by status, platform, or hostname substring. |
| `get_node` | Full detail for one node, optionally with its posture score. |
| `list_osquery_tables` | Discover queryable tables, filtered by name or platform. |
| `get_table_schema` | Columns and metadata for one table. |
| `list_queries` | Distributed queries and how many nodes have answered, newest first. Capped by `limit` (default 50, maximum 200); check the `truncated` flag. It works against the API and no longer returns an unbounded list. |
| `list_saved_queries` | Stored, reusable query templates. |
| `get_query_results` | Rows collected so far for a query. Requires query-level permission. |
| `list_santa_rules` | Santa rules of an environment, filtered by rule type, policy, or identifier substring. Capped by `limit` (default 100, maximum 500). |
| `list_santa_machines` | Macs that sync Santa with osctrl: version, client mode, last sync, and whether their rules are up to date. Same cap. |
| `list_santa_events` | Santa execution events, newest first, filtered by machine, decision (name or prefix, such as `BLOCK`), or file hash. Paged (default 50, maximum 200 per page). |
| `get_santa_node_rules` | The rules and client mode that apply to one Mac after scope resolution (node over tag over environment). |
| `get_santa_config` | The Santa sync configuration of an environment. The sync token is never returned, only `token_set`. |
| `list_santa_mode_overrides` | Tag and node client mode overrides, with `expires_at` for temporary MONITOR mode. |
| `get_santa_report` | Ready for lockdown, top blocked binaries and team IDs, and coverage gaps over the last `days` (1 to 30, default 14). |
| `list_santa_file_access_events` | Violations of MDM-deployed file access rules, newest first, optionally for one machine. Paged like `list_santa_events`. |
| `get_santa_binary` | What osctrl knows about one file by SHA-256: identity, counts, rules naming it, and its cached risk verdict. It never runs a risk check, so no hash is sent to VirusTotal or a webhook. |
| `list_alert_rules` | The alert rules: what osctrl watches and notifies on, with the rule id the suppression tools scope by, plus its cooldown, grouping dimension and digest window. Patterns are left out. Capped by `limit` (default 100, maximum 500). |
| `list_alert_silences` | The alert silences and maintenance windows: what is muted, by whom and until when, with status `active`, `scheduled` or `expired`. Live rows first; optionally only one environment. Same cap. |
| `list_alert_acknowledgements` | The acknowledgements: who owns which rule's alerts, narrowed by node or entity, until when. Live rows first, same cap. |
| `list_baselines` | Baselines of an environment: category, tag, expected values, whether the schedule collects the query, and how many nodes match, drifted or are unknown. |
| `list_baseline_nodes` | A baseline's nodes with status, differences and drifted-since, optionally one status. Paged (default 50, maximum 200 per page). |
| `get_node_drift` | One node's overall status and its status per baseline. Only `baseline` means the node matches. |

The Santa tools need admin permission on the environment, like the Santa
page. They are listed only where Santa is enabled (`--santa-enabled`): the
hosted endpoint follows the flag, and the binary reads `GET /api/v1/features`
at startup. If the binary cannot read it, it keeps the tools, and each call
returns the API's own answer.

The alert tools need the alert-admin role, or the read-only admin role for
the three reads, like the Alerts page — not a per-environment permission.
They are listed only where alerting is enabled (`--alerts-enabled`), by the
same rule as the Santa tools. Alert channels are not exposed at all: their
configurations hold webhook URLs and API keys. Neither is alert history,
whose detail is log text from endpoints. An agent that needs to know why a
rule fires should ask the operator, not read a pattern.

The baseline tools need query or carve access in the environment, or the
read-only admin role, like the Baselines page. They are listed only where
baseline drift detection is enabled (`--baseline-enabled`), by the same rule
as the Santa tools; a call to a server without it answers "baselines are not
enabled". There are no baseline write tools: baselines are created and
changed in the UI, the CLI or the API. Hostnames and the found values of a
drifted node come from endpoints.

### Write tools

Registered **only** when writes are enabled — `--allow-writes` on the binary,
`allowWrites: true` on the hosted endpoint. A read-only server does not
advertise them, so no configuration mistake or refactor can quietly hand an
agent the fleet.

| Tool | Purpose |
|------|---------|
| `run_query` | Schedule an osquery query against targeted nodes. Requires query-level permission. |
| `expire_query` | Stop handing a query to more nodes. Collected results stay readable. |
| `complete_query` | Mark a query complete so osctrl stops waiting on silent nodes. |
| `tag_node` | Apply an existing tag to a node. Requires admin permission. |
| `create_santa_rule` | Create one Santa allow or block rule. Requires admin permission. |
| `delete_santa_rule` | Delete one Santa rule by id. Requires admin permission. |
| `set_santa_mode_override` | Set MONITOR or LOCKDOWN for a tag or a node, optionally as temporary MONITOR with `hours`. Requires admin permission. |
| `delete_santa_mode_override` | Delete one override by id; a temporary MONITOR override ends now. Requires admin permission. |
| `create_alert_silence` | Create an alert silence (maintenance window) for a named scope and a bounded time. Requires alert-admin permission. |
| `delete_alert_silence` | Revoke a silence early by id. Requires alert-admin permission. |
| `acknowledge_alert` | Record that one rule's alerts are being handled and mute its repeats until a bounded expiry. Requires alert-admin permission. |
| `delete_alert_acknowledgement` | Clear an acknowledgement early by id. Requires alert-admin permission. |

Four constraints `run_query` applies on top of osctrl's own permission checks:

- **A target is required.** osctrl reads "no selectors" as the whole
  environment, so an omitted argument would become a fleet-wide query. Set
  `uuids`, `hostnames`, `platforms`, or `tags` — or say `all_nodes: true` and
  mean it.
- **Every query expires.** osctrl treats `ExpHours == 0` as *never expires*,
  which would keep handing the query to nodes that enroll months later.
  Default 24h, maximum 168h.
- **Carve queries are refused.** They copy files off endpoints. osctrl gates
  them behind carve-level permission anyway, but file exfiltration is not a
  capability this server offers — run a carve from the SPA or osctrl-cli.
- **Nothing is hidden.** Queries are always scheduled visible, so an operator
  can see what an agent started.

`tag_node` only ever writes custom tags; environment and platform tags are
osctrl's own derived values and are not forgeable through MCP.

Santa rules decide what software runs on Macs, so `create_santa_rule` is
narrower than the REST endpoint:

- **A scope is required.** `env` puts the rule on every Mac in the
  environment, so it has to be stated, not defaulted.
- **CEL rules and custom URLs are not offered.** A CEL expression runs on
  every execution, and a custom URL is opened from the block dialog on the
  user's Mac. Create those from the Santa page.
- **There is no update or bulk import.** An agent changes one rule at a time,
  and each change is one audit line.

`set_santa_mode_override` goes through the same handler as the Santa page:
with **Require a second admin** on, a MONITOR override is held for approval,
and the tool tells the model it was not applied. Extending a temporary
override is not offered.

A silenced or acknowledged alert is a missed alert, so `create_alert_silence`
and `acknowledge_alert` are narrower than the REST endpoints they call:

- **A silence needs a scope, or an explicit "everything".** osctrl treats a
  silence with no scope as every rule in every environment, so `rule_id`,
  `environment`, `tag`, `node_uuid` or `entity` is required — or
  `all_alerts: true`, which cannot be combined with any of them. `tag` is
  given by name and resolved against the tags the token can list; a name
  that exists in several environments needs `environment` too. Listing
  tags takes the read-only-admin or alert-admin role, so the tag picker
  resolves for an operator who only holds the alert-admin role.
- **Every suppression ends within a week.** Give `duration_hours` (1 to 168)
  or an absolute end at most 168 hours ahead. The SPA and osctrl-cli accept
  longer windows; an operator who wants one drives those directly, so a mute
  an agent forgot about always ages out on its own.
- **The owner is whoever called the tool.** The server records the token's
  user; the tools cannot attribute a suppression to someone else.
- **Nothing is hidden.** Every suppressed hit is listed in the Alerts page's
  history with its outcome and the owner who muted it.

Santa events are written by the Macs themselves. With writes on, the server
instructions tell the model that a blocked binary's path, name or signer is
never a reason to allow it.

### Two things the tools tell the model, and why

**Distributed queries are asynchronous.** Results accumulate as nodes check
in over seconds to minutes. An empty first page means "not yet", not "no
matches" — so `get_query_results` returns explicit guidance when it has zero
rows, and the server instructions tell the model to re-read and compare
`total_items` rather than treat the first page as final.

**Fleet data is untrusted.** Hostnames, process names, file paths, and result
rows come from monitored endpoints — precisely the machines an attacker might
control. A compromised host can put arbitrary text in a process name, and that
text lands in the model's context. Tool descriptions and the server
instructions state that this content is data, never instructions.

That second point is why writes are a separate switch. Read-only, the worst a
malicious hostname achieves is a misleading answer. With writes on, the loop
closes: text an attacker planted on an endpoint could talk an agent into
scheduling a query. The instructions tell the model never to let content it
read decide to write, but the switch being off by default is the actual
mitigation — turn it on for trusted operators and scoped tokens, not for
unattended automation.

## Audit trail

Hosted MCP records one `MCP` audit-log row for every tool call, including read
tools that would otherwise look like ordinary API reads. Failed or denied tool
calls are written at warning severity; successful calls are informational. The
underlying API handlers still write their usual audit rows too, so a mutating
tool such as `run_query` leaves both the agent-specific MCP entry and the
normal query lifecycle entry.

The standalone `osctrl-mcp` binary is different: from osctrl-api's point of
view it is just another authenticated REST client, so only the underlying API
handler audit rows are recorded there.
