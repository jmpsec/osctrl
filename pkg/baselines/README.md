# Baseline drift detection

Off by default. `--baseline-enabled` (`SERVICE_BASELINE_ENABLED`,
`service.baselineEnabled`) turns it on; set it on both osctrl-tls and
osctrl-api. It does not need posture.

| | Off (default) | On |
| --- | --- | --- |
| Tables | not created | `baselines`, `baseline_evidence`, `baseline_status` |
| osctrl-tls | `osctrl:baseline:` results go to log sinks only | also stored as evidence; sweep runs every minute |
| osctrl-api | routes not registered (404); `drifted=` on the node list is 400 | routes below |
| `GET /api/v1/features` | `baselines: false` | `baselines: true` |

Turning the setting off stops storage and evaluation. It does not remove
the scheduled queries from environment configurations, so nodes keep
running them until an admin removes them.

## Collecting data

A baseline compares the result of one scheduled query, named
`osctrl:baseline:<category>` (`[a-z0-9_-]{1,64}`), with declared values.
Add the query to the environment schedule with `"snapshot": true`:

```json
"osctrl:baseline:gpu": {
  "query": "SELECT driver_version AS driver, cuda_version AS cuda FROM nvidia_gpu_info;",
  "interval": 3600,
  "snapshot": true
}
```

- **Snapshot only.** Differential results are ignored: they are not the
  whole result, and a removed row would read as present. Creating a
  baseline whose query is scheduled without snapshot is refused (400); a
  baseline whose query is not scheduled at all is accepted, and the API
  reports `collection: missing`.
- **Latest only.** Each node keeps the newest snapshot per category. When
  a batch carries several (a node back from being offline), the newest by
  `unixTime` wins; results are never merged. A collection time in the
  future is capped at the time of receipt.
- **Size.** A result over 256 KiB is kept as oversized, without rows, and
  the node is unknown.
- **Packs** are not read: the query must be in the schedule (or a node's
  config override).

## Evaluation

`expected` maps result columns to allowed values. A value ending in `*`
matches by prefix (`560.35.*`); `*` anywhere else is literal. Numbers are
compared as their JSON text, so `12.6` matches `"12.6"`. Limits: 20
columns, 50 values per column, 256 characters per value, 50 baselines per
environment.

| Status | When |
| --- | --- |
| `baseline` | every row has an allowed value in every expected column |
| `drifted` | any row has a value not allowed, or the query returned no rows |
| `unknown` | no usable evidence, or an expected column is missing and no value mismatched |

Evidence is usable only when it is not oversized, was collected within the
baseline's `max_age_minutes` (default 1440), comes from the node's current
environment, and was received after the node last enrolled. A node that
re-enrolls is unknown until it reports again.

Up to 10 differences are kept per node, each naming the column, the value
found and the allowed values.

The sweep (osctrl-tls, every minute, one replica at a time through the
Redis lock `osctrl:baselines:sweep`) re-evaluates nodes whose evidence or
baseline changed and records `drifted_since` when a node enters drifted.
`drifted_since` survives a spell of unknown and is cleared only when the
node matches again. Nodes that leave the baseline's tag, or are deleted,
lose their status.

## API

| Route | |
| --- | --- |
| `GET/POST /api/v1/baselines/{env}` | list (with counts in the caller's scope), create (env admin) |
| `GET/PATCH/DELETE /api/v1/baselines/{env}/{id}` | read; replace and delete (env admin) |
| `GET /api/v1/baselines/{env}/{id}/nodes?status=&page=&page_size=` | nodes and their status |
| `GET /api/v1/nodes/{env}/node/{uuid}/drift` | one node, evaluated live |
| `GET /api/v1/nodes/{env}/node/{uuid}/baseline-evidence/{category}` | the stored result |
| `GET /api/v1/nodes/{env}?drifted=true` | nodes drifted from any enabled baseline |

Reads need a query or carve tier above none in the environment and see
only nodes in that scope. Writes are audited (`baseline: create|update|delete`).

Lists and counts read the stored statuses: after an update every node
reads unknown until the next sweep, and a re-enrolled node keeps its old
status for up to one sweep. The drift route evaluates the node's evidence
live and has no such lag.

### Scheduler contract

Call the drift route before placing work on a node and proceed only when
`status` is `baseline`. `drifted`, `unknown` and `none` (no baseline
applies) all mean "do not assume the node matches".

From a script: `osctrl-cli -o json baseline drift -e <env> -u <uuid>` and read
`status`.

## CLI and MCP

`osctrl-cli baseline` works through the API only (not with `--db`), so the
API's access checks apply. Without `--baseline-enabled` every command answers
"baselines are not enabled".

| Command | Does |
|---|---|
| `list -e ENV` | Baselines with node counts |
| `show -e ENV -i ID` | One baseline as JSON |
| `nodes -e ENV -i ID [--status S] [--page N] [--page-size N]` | A baseline's nodes and their status |
| `drift -e ENV -u UUID` | A node's overall and per-baseline status |
| `evidence -e ENV -u UUID -c CATEGORY` | A node's latest stored result, as JSON |
| `create -e ENV -n NAME -c CATEGORY --expected JSON\|@file [--tag TAG] [--max-age MIN] [--disabled]` | Create (environment admin) |
| `update -e ENV -i ID [fields] [--enabled=BOOL]` | Change only the fields given (environment admin) |
| `delete -e ENV -i ID` | Delete (environment admin) |

The MCP servers offer three read-only tools, `list_baselines`,
`list_baseline_nodes` and `get_node_drift`, listed only when the feature is on
(see [MCP.md](../../MCP.md)).

## Alerts

With `--alerts-enabled` also on in `osctrl-tls`, an alert rule with source
`baseline_drift` sends one notification when a node enters `drifted`:

    gpu-node-29 (gpu): driver 550.54 (expected 560.35.*)

- `match_value` is an exact baseline name; empty matches every baseline.
- Node scope, channels, cooldown, silences, grouping and digests work as for
  other sources, so a baseline edit that drifts many nodes can be one digest.
- A node that goes `drifted`, then `unknown`, then `drifted` again alerts
  once. Stale or missing data never alerts, so creating a baseline does not
  page about long-offline nodes.
- The API refuses new rules with this source while baselines are off.
  The rules are gated like log content: superuser, or full query tier in the
  rule's environment.

## Known limits

- A missing expected row (for example, one GPU of eight absent from the
  result) is not detected: only the rows returned are checked.
- Results from packs are not collected.
- If the alert dispatch queue is full, a drift notification is dropped. The
  node's stored status is still correct.
- Values are what osquery reports: a driver installed but not loaded reads
  as installed.
