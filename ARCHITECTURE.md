# Architecture

## Overview

`osctrl` is a multi-service Go backend for managing `osquery` fleets. The runtime is split into two long-lived HTTP services under `cmd/`:

- `cmd/tls`: `osctrl-tls`, the osquery-facing remote API endpoint.
- `cmd/api`: `osctrl-api`, the REST API used by the React operator frontend, CLI, automation, and hosted MCP.

`cmd/cli` builds `osctrl-cli`, which is an operator tool and bootstrap client rather than a long-lived service.

`cmd/mcp` builds `osctrl-mcp`, a stateless Model Context Protocol server launched by an MCP client over stdio. It does not connect to the database directly: every tool call uses an API bearer token to call `osctrl-api`. The same tools can also be hosted inside `osctrl-api` at `/api/v1/mcp` using HTTP transport. See [`MCP.md`](./MCP.md) for the complete client and tool reference.

Both HTTP services share the same data model and business logic in `pkg/*`. PostgreSQL, MySQL, and SQLite are supported through GORM in [`pkg/backend`](./pkg/backend/backend.go). SQLite uses the cgo-free `modernc.org/sqlite` driver, because released binaries and images are built with `CGO_ENABLED=0`. Redis is a required runtime dependency for both services: it backs shared environment and settings caches, distributed-query dispatch hints, node activity rollups, and alert state. Direct database reads remain the primary path for most CRUD and list operations, while node-key caching, compiled alert rules, and live log exporters retain process-local state.

The system is UUID-scoped in two important ways:

- TLS agent routes require `TLSEnvironment.UUID` in the path, for example `POST /{env}/enroll`. Operator API routes generally accept an environment name or UUID.
- Nodes have a stable `OsqueryNode.UUID`; API detail lookups can accept a node UUID, hostname, or local name, while mutations and osquery protocol state generally use the UUID or `node_key`.

Operationally, agent identity uses stable UUIDs and `node_key`, management routes mix UUIDs with human-readable names, and internal joins and relationships still use numeric database IDs (`EnvironmentID`, `NodeID`, `UserID`).

## Runtime Topology

```text
osquery agents --------------------> osctrl-tls ---+
                                                    |
browser ---> React frontend --------> osctrl-api ---+--> PostgreSQL/MySQL/SQLite
automation / osctrl-cli ------------> osctrl-api ---+
MCP client ---> osctrl-mcp --REST---> osctrl-api ---+
MCP client --------HTTP MCP---------> osctrl-api ---+
                                                    |
osctrl-tls / osctrl-api ----------------------------+--> Redis
```

Typical dev/proxy topology from [`docker-compose-dev.yml`](./docker-compose-dev.yml):

```text
nginx :8443 -> osquery remote API -> osctrl-tls :9000
nginx :8444 -> React frontend
                   `- /api -> osctrl-api :9002
```

Main runtime components:

- `osctrl-tls`: enrollment, config distribution, log ingestion, distributed query read/write, file carving, optional `osctrld` endpoints, optional Prometheus metrics.
- React frontend: browser-based operator UI served by nginx and backed by `osctrl-api`.
- `osctrl-api`: REST API for the frontend, integrations, CLI automation, and optional hosted MCP; JWT authentication is the secure default.
- `osctrl-mcp`: standalone stdio adapter from MCP tool calls to authenticated `osctrl-api` requests; it has no database connection or listening socket.
- Hosted MCP: optional HTTP transport inside `osctrl-api`, disabled by default and using the caller's existing API identity.
- Database: source of truth for fleet inventory, users and permissions, distributed work, console/file-explorer sessions, configuration, posture, alerts, and audit records. Osquery logs are database-backed only when a DB log sink is configured.
- Redis: shared environment/settings caching, empty-query dispatch caching, node activity rollups, alert cooldown/deduplication, and inactive-node transition state. Acknowledgements, silences, and maintenance windows are database rows, not Redis state, so a change made through one API replica applies to every TLS replica immediately.
- Process-local state: node-key cache, immutable alert-rule snapshots, live log exporters and counters, request rate-limit buckets, and background workers.

## Repository Areas

- `cmd/tls`, `cmd/api`, `cmd/cli`, `cmd/mcp`: service and client entrypoints.
- `cmd/*/handlers`: HTTP handlers and service-specific request logic.
- `pkg/backend`: GORM database bootstrap and DSN handling.
- `pkg/backup`: copies the database to one file and back, for `osctrl-cli --db backup` and `restore`.
- `pkg/cache`: Redis bootstrap (single node or cluster) and key prefix, typed Redis JSON caching, process-local generic caching, and cache metrics.
- `pkg/activity`, `pkg/alerts`: Redis-backed node activity and rule-driven alert evaluation/dispatch. Webhook channel URLs and signing secrets are redacted in list responses and the CLI, and shown only with `?reveal=1` or in create/update responses.
- `pkg/auth`, `pkg/authproviders`, `pkg/mfa`: OIDC/SAML providers, federated-login state, TOTP, WebAuthn, and recovery codes.
- `pkg/console`, `pkg/fileexplorer`: interactive workflows implemented through distributed queries.
- `pkg/environments`: environment model, enrollment/config path metadata, package/script metadata.
- `pkg/health`: deployment health — the `service_status` heartbeat table, component status derivation (operational/degraded/down/stale/unknown), Go runtime snapshots, and a 24h-refreshed upgrade-version cache. Gated by `--health-enabled` (default off); the upgrade-version fetch also needs `--version-check` (default on), which gates the startup release check of `osctrl-tls` and `osctrl-api` too. `--version-check-url` points all of these at a mirror instead of `stats.osctrl.net`.
- `pkg/nodes`: node registry, lookup, archive, metadata updates.
- `pkg/nodeconfig`: per-node osquery configuration and flags overrides (validation, merge rules, Redis-backed caches) and the osctrld status record.
- `pkg/extensions`: osquery extension library (files up to 64 MB stored in the database as 1 MiB chunks shared by SHA-256), environment and host assignments, per-node status, and the serve-time enforcement of who may receive what.
- `pkg/queries`: distributed query definitions, targets, node-query state, saved queries.
- `pkg/carves`: file carving metadata and storage backends (`db`, `local`, `s3`).
- `pkg/logging`: TLS log pipeline, sink implementations (`db`, `file`, `stdout`, `graylog`, `splunk`, `logstash`, `kinesis`, `s3`, `kafka`, `elastic`), and DB/S3 readers.
- `pkg/logsinks`: persisted global and per-environment log-sink configuration.
- `pkg/users`: admin users, JWT handling, permissions.
- `pkg/settings`: runtime settings persisted in `setting_values`.
- `pkg/tags`: tags and node-tag associations.
- `pkg/auditlog`: audit/event records for API actions, TLS security/service events, and hosted MCP activity.
- `pkg/mcp`: MCP server registration, tool schemas, read tools, and separately enabled write tools shared by standalone and hosted transports.
- `pkg/apiclient`: authenticated REST client used by `osctrl-cli` and standalone `osctrl-mcp`.
- `pkg/posture`: optional posture ingestion, checks, and scoring.
- `pkg/santa`: optional Santa sync server — per-environment token and config, tag/node/environment-scoped rules with a digest-based clean-sync rule, machines and execution events. See `pkg/santa/README.md`.
- `pkg/vulns`: optional vulnerability monitoring — inventory ingestion (TLS), OSV/CISA KEV (and optional NVD) feed sync, matching and findings (API worker), read model. It also supplies posture score evidence and the advisory-feeds health component.
- `pkg/baselines`: optional baseline drift detection (`--baseline-enabled`, both services) — declared expected values per environment or tag, evidence from `osctrl:baseline:<category>` snapshot results (TLS ingest), a one-minute sweep in `osctrl-tls` (single-active through a Redis lock) that also feeds `baseline_drift` alert rules when `--alerts-enabled` is on, and the API read model. See `pkg/baselines/README.md`.
- `pkg/serviceconfig`, `pkg/servicecommands`: persisted service sections and DB-mediated control requests between API and TLS processes.
- `deploy`: Docker, nginx, systemd, osquery assets, sample YAML configs.
- `tools`: helper scripts, Bruno collections, release tooling.

## Data Retention

osctrl has two retention workers:

- `osctrl-tls` prunes database-backed osquery logs.
- `osctrl-api` prunes completed operations, Santa events, completed query metadata, and inactive sessions.

Both run once shortly after boot, then daily. Each class has its own setting. A value of `0` keeps that class forever. Santa events keep their historical 30-day default.

| Setting | Service | Default | Data pruned |
| --- | --- | --- | --- |
| `log_retention_days` | TLS | `0` | `osquery_status_data`, `osquery_result_data`, `osquery_query_data` |
| `santa_event_retention_days` | API | `30` | `santa_events`, `santa_file_access_events`, pending requests whose event is gone, held changes |
| `carve_retention_days` | API | `0` | Completed carves, their blocks, S3 objects, and local archives |
| `query_metadata_retention_days` | API | `0` | Completed/expired/deleted distributed queries, node-query rows, and targets |
| `session_retention_days` | API | `0` | Inactive console and file-explorer sessions and their command/request rows |

`log_retention_days` may also be set with an environment scope; environment values win over the global value. The other settings are global.

Safety rules:

- Active, pending, scheduled, or in-progress rows are never pruned.
- `0` disables pruning for that class.
- Carve storage is deleted before its database rows. A storage failure leaves the metadata in place so the next run can retry instead of orphaning objects.
- Local DB-carver archives can only be removed by a replica that can see the archive path. Use the S3 carver for multi-replica deployments so any replica can complete cleanup.
- Inactive sessions are pruned with their child rows; active sessions are never deleted.
- Deletes are scoped and idempotent. Multiple API/TLS replicas may run the same sweep; the second delete simply affects no rows.

Keep `query_metadata_retention_days` at least as long as `log_retention_days`, otherwise the UI can remove a query while its retained result rows are still present. `osctrl-tls` logs per-environment log-prune counts; `osctrl-api` logs per-class counts and exports `osctrl_api_retention_pruned_total{class="..."}` when metrics are enabled.

The safe upgrade defaults keep logs, carves, query metadata, and sessions forever; Santa events remain at 30 days. Operators should enable retention explicitly after reviewing their storage and compliance requirements.

For the S3 carver, `GET /api/v1/carves/{env}/orphans` and `osctrl-cli carve orphans --env <env>` report objects whose keys are not referenced by `carved_blocks` or archived `carved_files` rows, and the reverse: keys those rows reference that S3 does not have. The scan is report-only, scoped to the environment prefix, and ignores objects newer than `--grace` seconds (default 3600) so in-flight uploads are not reported.

The S3 carver keeps one object per block and joins them into the file to download with a multipart upload, when the carve completes or on its first download. S3 only accepts parts of 5 MiB (5,242,880 bytes) or more, except the last. Blocks of at least that size, the default `--carver_block_size`, are joined inside S3. Smaller ones are read back and uploaded again as bigger parts, with one part in memory at a time. The credentials need `s3:GetObject` and `s3:PutObject`, and `s3:AbortMultipartUpload` to remove the parts of a join that failed.

## Startup Flow

Both long-lived backend services follow the same pattern in their `main.go`:

1. Load flags and optionally replace them with YAML config using `viper`.
2. Initialize structured logging.
3. Connect to the database with retry (`backend.CreateDBManager`).
4. Apply pending migrations with `pkg/migrations`, then mark the primary database as schema-managed (`pkg/schema`). A migration failure aborts startup.
5. Connect to Redis with retry (`cache.CreateRedisManager`).
6. Construct core and enabled feature managers. Their constructors still call `schema.AutoMigrate` for unit tests and auxiliary databases, but it is a no-op for the primary database after step 4. `osctrl-cli --db` does not run the migrations, except with `migrate`: its core managers skip `AutoMigrate` when `schema_migrations` has every core migration, and run it when one is missing.
6. Seed scalar settings and structured service configuration, then resolve database-backed configuration overrides.
7. Build caches, readers/exporters, handlers, and background workers.
8. Register routes on `http.NewServeMux()`.
9. Start HTTP or HTTPS depending on `tls.termination`.

Service-specific additions:

- `osctrl-tls` wires Redis-backed environment/settings/query-dispatch caches, node activity batching, node metadata batching, persisted log sinks, service-command polling, and optional DB-health, posture, vulnerability-inventory, alerting (including the vulnerability-finding watcher), and Prometheus components. When `--health-enabled` is set, it also writes a `service_status` heartbeat (version, uptime, goroutines, worker counters) every 60s by riding the existing 5s service-command poll loop rather than starting a new ticker.
- `osctrl-api` wires the shared environment/query caches and activity reader; initializes audit, MFA, console, file-explorer, service-config, log-sink, and auth-provider managers; runs a daily retention worker for completed carves, Santa events, completed query metadata, and inactive console/file-explorer sessions; and conditionally registers posture, vulnerability (plus its feed-sync worker, single-active across replicas through a SQL lease), baseline drift (`/api/v1/baselines/...`, node `drift` and `baseline-evidence` routes, and the paged node list's `drifted=true` filter, which answers 400 when the feature is off), alerting, service-management, federated-auth, and hosted-MCP routes.

The standalone `osctrl-mcp` process has a smaller startup flow:

1. Resolve the API URL and bearer token from flags, environment variables, or an `osctrl-api.json` file.
2. Validate the API URL and token with `osctrl-api`.
3. Register read-only tools, plus write tools only when `--allow-writes` is set.
4. Serve MCP over stdio, keeping logs on stderr so stdout remains a clean protocol stream.

When hosted MCP is enabled, `osctrl-api` registers `/api/v1/mcp` and serves the same tool definitions over HTTP. Tool calls are dispatched in-process through the existing API handlers rather than bypassing their authorization checks.

## Routing And Middleware

Routing is plain `net/http` with Go 1.22 style patterns on `http.NewServeMux()`. There is no external router dependency in the runtime path.

Representative routes (some are feature-gated):

- TLS routes in [`cmd/tls/main.go`](./cmd/tls/main.go):
  - `POST /{env}/enroll`
  - `POST /{env}/config`
  - `POST /{env}/log`
  - `POST /{env}/read`
  - `POST /{env}/write`
  - `POST /{env}/init`
  - `POST /{env}/block`
  - `POST /{env}/santa/sync/{stage}/{machineid}` (only with `--santa-enabled`)
- API routes in [`cmd/api/main.go`](./cmd/api/main.go):
  - `GET /livez` and `GET /readyz` — unauthenticated orchestrator probes; readiness fails on a degraded database or unreachable Redis
  - `POST /api/v1/login`
  - `POST /api/v1/login/{env}`
  - `GET /api/v1/nodes/{env}/all`
  - `POST /api/v1/queries/{env}`
  - `GET /api/v1/settings/{service}/{env}`
  - `GET /api/v1/health/status` when `health.enabled` is true (admin only, 503 when disabled)
  - `POST /api/v1/health/version-check` when the version check is also on (superuser only, one check per minute per process)
  - `/api/v1/mcp` when `mcp.enabled` is true

Request controls are composed at route registration:

- `cmd/api/auth.go`: `handlerAuthCheck(...)` accepts a bearer JWT or the SPA's JWT cookie, verifies it against the user's currently stored token, enforces CSRF on cookie-authenticated mutations, and attaches the username to request context.
- Login, pre-auth discovery, service-config apply, and TLS enrollment have configurable per-IP rate limits. The client IP is `utils.GetIP`: the TCP peer, or the forwarded client when `service.trustedProxies` lists the peer; clients behind an unlisted proxy share one limit. Login groups IPv6 clients by /64 (`ratelimit.KeyByNetwork`). Malformed or contradictory forwarding headers fall back to the proxy's address, so a forged header does not get a new limit, but a trusted proxy must append to `X-Forwarded-For` or overwrite `X-Real-IP`: one that passes both through unchanged lets clients forge their address. When Redis is available, these limits are shared across replicas through `pkg/ratelimit`; each limiter falls back to a per-process memory bucket only if Redis is unavailable.
- `osctrld` routes in `osctrl-tls` (`rateLimits.osctrldAuth`, `osctrld`, `osctrldDownload`; `cmd/tls/handlers/osctrld_limits.go`): every request is limited per client IP (default 300/min, extension downloads also 30/min), and wrong environment secrets are charged to a per-IP-and-environment budget (default 10/hour). Once that budget is spent the IP gets 429 with `Retry-After` on that environment's `osctrld` routes, even with the right secret: checked before the body is read, and again atomically with the secret comparison (`ratelimit.Limiter.Attempt`), so concurrent requests cannot exceed it. Correct secrets never charge it, so hosts sharing a NAT are unaffected. The client IP is `utils.GetIP`: behind a reverse proxy or load balancer, `service.trustedProxies` must list it, otherwise all clients share the proxy's budgets and one bad client can block the fleet. Past `maxBuckets` tracked keys, new keys share one overflow budget and are blocked together. Every wrong secret is audited (while blocked, one rejection per budget period per IP and environment), capped at 60 audit entries per hour per environment; drops are counted. Metrics: `osctrld_auth_failures_total{environment}`, `osctrld_rate_limited_total{route,limit}`, `osctrld_auth_audit_dropped_total{environment}`, and request duration/status by route pattern. The osctrld auth, traffic, download, and audit budgets are Redis-backed when Redis is available, so replicas share them. `Attempt` serializes the cheap secret comparison per key with a short Redis lock; if the lock cannot be acquired the request is denied instead of falling back to a per-process budget.
- `cmd/tls/handlers/handlers.go`: `PrometheusMiddleware(...)` records request duration/status for enabled osquery-facing endpoints; handlers also apply endpoint-specific body-size caps.

`osctrl-tls`, under `osctrld.enabled` and when per-node flags overrides are wired, also serves `POST /{env}/osctrld-status` (body <= 4 KiB, secret in the body, through the same rate-limited middleware). osctrld reports whether osqueryd is running, since when it is down, and its last flags and extensions rollback (`stage`, `event_id`); the report is stored in `node_osctrld_status`. A malformed body, a bad UUID or a UUID that is not a node of the environment gets 400 (never 404, which osctrld reads as "route not served"); invalid stages or event ids are dropped for that kind. Each new rollback event id is counted and audited once (compare-and-set, so replicas agree): `osctrld_rollbacks_total{environment,kind,stage}` and a warning audit entry (`osctrld rollback on node <uuid> in env <env>: <kind> <stage>`). A scrape-time collector exports `osctrld_osquery_down{environment}` for every environment (0 when none), counting nodes whose report is fresher than `nodeconfig.ReportFreshness` (15 min) and says osqueryd is down; on a database error or timeout it exports nothing for that scrape and backs off for a minute. Operator semantics: `osctrld_osquery_down` is derived from the database, so every `osctrl-tls` replica exports the same value; aggregate with `max by (environment)`, never `sum`. `osctrld_rollbacks_total` is counted by one replica only (compare-and-set), so `sum` is correct. The report may also carry an `upgrade` object (the result of osctrld's last osquery upgrade: `result` `ok|rejected|skipped`, `version`, `reason`, `request_id`, `event_id`); a valid one overwrites the `upgrade_*` columns of `node_osctrld_status`, an invalid one is dropped without touching the rest of the report. A `rejected` result is a rollback: its `event_id` is deduplicated by the same compare-and-set (on `upgrade_event_id`) and counted once as `osctrld_osquery_upgrade_rollbacks_total{environment}` plus a warning audit entry (`osctrld osquery upgrade rolled back on node <uuid> in env <env>: <version> (<reason>)`); one replica counts each event, so `sum` is correct for it too. A second scrape-time collector, `osctrld_osquery_behind{environment}`, counts nodes whose report is fresh and whose stored `osquery_version` is lower than their effective target (an unexpired pin of the node's environment, else the environment target; no target, an empty or unparseable version, or a node on a platform without a package (`freebsd`), is not counted; Windows nodes count; the report and the node row are joined on UUID and environment, so a stale row left by re-enrolling into another environment is ignored); it is exported for every environment (0 when none), has the same cache, timeout and backoff behavior, is registered only when the osquery version library is enabled, and is aggregated with `max by (environment)` like the down gauge. A third collector, `osctrld_osquery_rollout_paused{environment}`, is 1 for an environment whose latest rollout row is stored as paused (a newer running, aborted or completed row replaces it) and 0 otherwise, for every environment, with the same cache, timeout, backoff and registration conditions; it is database-derived, so aggregate with `max by (environment)` across replicas. The node's stored `osquery_version` comes from the `osquery_version` decoration of its logs or, when a batch carries none (a default environment has an empty schedule and may send undecorated status logs only), from the top-level `version` of its status logs (the most recent valid one; anything that is not a valid version is ignored); until one arrives the stored version is stale, so an upgraded host can still count as behind. Pair an alert on the gauge with an `absent()`/staleness rule if a database outage must not resolve it. A host counts as down only while its latest report is under 15 minutes old. A `rejected` result carrying a 32-hex `request_id`, from a node of the environment, also pauses the environment's osquery rollout when that id is the current running rollout's (compare-and-set in `PauseRollout`, so a pin's or an older target's id, a rollout already paused, aborted or replaced is a no-op), whether or not the rollback event was new; the first host to pause is recorded (display name hostname, else localname, else UUID) and a warning audit entry (`osquery rollout paused in env <env>: <version> rolled back on <host> (<reason>)`) is written once, only when this report paused it. A rollback only pauses if it was first recorded (server time, `node_osctrld_status.upgrade_event_at`, set in the same compare-and-set as the event id; host clocks are never used) after the rollout was last resumed (`osquery_rollouts.resumed_at`), so an osctrld that keeps re-reporting the old rejected result cannot undo a Resume; a genuinely new rollback after the resume pauses again. A failed pause write answers 500; the rollback's event id is already stored, so the next report of the same result repairs it. `skipped` results never pause. The reasons `rollout_pending` and `rollout_paused` are valid for `skipped` (and by the generic rules `rejected`) results: the host is not yet eligible in the open stage, or the rollout is paused and the host has not upgraded. The reason `rollback_unavailable` is valid for `rejected` results: osctrld on Windows reports it when an upgrade failed and the previous version could not be restored, so the host needs manual repair; it counts as a rollback (event counted and audited once) and pauses the rollout like any other rejected rollback. An older `osctrl-tls` answers 405 (not 404) to unknown POST routes; osctrld treats both as "not supported".

`osctrl-tls`, under `osctrld.enabled`, also serves `POST /{env}/osctrld-osquery` (body <= 4 KiB, secret in the body, through the same rate-limited `OsctrldMiddleware`) so `osctrld` can ask which osquery version to run. Request: `{secret, uuid, platform, arch, format, installed_version}`; `platform`, `arch` and `format` must match `^[a-z0-9_]{1,16}$` and `installed_version` must be empty or a valid version. Response `200`: `{reason, source, request_id, target, previous, reported_version}`. `reason` is always present and empty means upgrade (`target`, `{version, sha256}`, is then present, and so is `previous` except for Windows, which gets the target only and never `no_digest_for_installed`); otherwise it is `no_target`, `ahead_of_target`, `no_digest_for_target`, `no_digest_for_installed` or `unsupported_platform`. `source` (`environment` or `pin`) and `request_id` are present whenever a target exists and omitted for `no_target` and `unsupported_platform`. `reported_version` is the node's stored `osquery_version`. The route never answers 404: a malformed body, a bad UUID, malformed tokens or a UUID that is not a node of the environment (identical empty body for unknown and other-environment nodes) get 400, a wrong secret 403, a database error 500; a well-formed but unsupported combination (for example `freebsd`/`pkg`) is a 200 with `unsupported_platform`. The decision is `osqueryversions.Manager.Resolve`; the route is registered only when that manager is wired.

Windows hosts need the new osctrld to upgrade (the Windows MSI path); until then they count as eligible/waiting in rollout progress and as behind in `osctrld_osquery_behind`, like hosts of other platforms that lack osctrld. Windows MSI upgrades are amd64 only (`windows/386` is `unsupported_platform`).

A new `request_id` tells osctrld to try a target again, including one the host rejected. Setting an environment target always gets a new one. A node pin gets a new one unless only its expiry changed (same environment and version, an `expires_at` at least a second apart), so extending a pin does not retry a rejected version; re-saving the same version with the same expiry is how an operator retries.

Confirmation load: after installing a new version, each upgrading host polls this route about every 30 seconds for up to 5 minutes (about 10 requests) until `reported_version` shows the new version. Those requests count against `rateLimits.osctrld` (default 300/min per client address). Behind a NAT, or with a missing or wrong `service.trustedProxies`, many hosts share one budget, so a very large simultaneous rollout through one address can exhaust it: a 429 makes osctrld wait (honoring `Retry-After`) and retry, and a host whose confirmation window runs out is rolled back with `version_not_reported`. Mitigate with `trustedProxies` and by rolling out in stages (pins, or environment targets set one environment at a time).

There is no global middleware chain or declarative authorization policy. Authentication wrappers, rate limits, feature gates, and permission checks are attached explicitly to routes and handlers.

Optional live updates use `GET /api/v1/events?env=<name-or-uuid>&topic=queries`
(also `topic=carves`, repeatable). Session-scoped topics are also supported:
`topic=console&console_session=<id>` and
`topic=file_explorer&file_explorer_session=<id>`. Alert administration uses
`topic=alerts`; the top-level Alerts page may use `env=all` for one
super-admin stream covering global and environment-scoped alert changes.
Service-command status hints use `topic=service_commands` with `env=all` and
super-admin access. Fleet activity hints use `topic=fleet` with `env=all` and
super-admin access, then coalesce dashboard and node-list refreshes. Enable
`service.eventsEnabled` / `--events-enabled` on API and TLS and set
`service.eventsNamespace` / `--events-namespace` to the same deployment-unique
value. Both default to disabled/unset. The equivalent environment variables are
`SERVICE_EVENTS_ENABLED` and `SERVICE_EVENTS_NAMESPACE`. Namespaces use 1–64
letters, digits, underscores, or hyphens and isolate deployments sharing Redis,
including deployments using different Redis database numbers. `redis.keyPrefix`
also applies to the channel name.

`pkg/events` publishes bounded, best-effort Redis Pub/Sub invalidation hints and
fans them out to API subscribers. Each connection is scoped to an environment
and authorized query/carve topics; console and file-explorer hints also require
AdminLevel plus creator ownership of the selected active session, while alert,
service-command, and fleet hints require super-admin permissions. The API rechecks token validity and
permissions before each batch and during idle heartbeats. Broker reconnects and
slow-subscriber overflow close streams so the frontend obtains fresh REST
snapshots. The environment layout shares one fetch-based SSE stream between
query/carve views; console and file explorer open session-specific streams after
session creation; the Alerts page opens an alerts-only stream and invalidates
rules, channels, or history snapshots; dashboard and node-list pages open a
fleet stream and coalesce activity invalidations. Hints do not guarantee result
persistence, operation completion, replay, dispatch delivery, or download
availability. Commands, pagination, result data, alert rows, and downloads
continue through REST. No WebSocket transport is used.

When health reporting is enabled, `/api/v1/health/status` includes a live
updates component with API subscriber counts and API/TLS drop counters. The
details intentionally omit users, environment UUIDs, query names, and payloads.

## Tracing

OpenTelemetry tracing is optional and disabled by default. Enable it per service with `--tracing-enabled` / `SERVICE_TRACING_ENABLED` and configure:

- `--tracing-endpoint` / `SERVICE_TRACING_ENDPOINT` — OTLP HTTP host:port or URL; empty uses the standard `OTEL_EXPORTER_OTLP_*` environment variables.
- `--tracing-insecure` / `SERVICE_TRACING_INSECURE` — disable TLS; `http://` endpoints imply this.
- `--tracing-sample-ratio` / `SERVICE_TRACING_SAMPLE_RATIO` — parent-based trace-id sampling ratio, default `0.1`.

When enabled, osctrl emits server spans for API/TLS HTTP requests, client spans for GORM operations and Redis commands, and spans for the data-retention workers. HTTP spans carry the matched route and response status; database spans carry only the operation, dialect, table, and rows affected (never SQL text or parameters). W3C trace context is propagated through inbound `traceparent` headers.

Example PromQL for the metrics exposed by both services:

```promql
# API request rate by route
sum by (route) (rate(osctrl_api_requests_total[5m]))

# API p95 latency by route
histogram_quantile(0.95, sum by (le, route) (rate(osctrl_api_request_duration_seconds_bucket[5m])))

# Database pool saturation
osctrl_db_pool_in_use_connections / osctrl_db_pool_max_open_connections

# DB wait pressure
rate(osctrl_db_pool_wait_count_total[5m])

# Retention work
sum by (class) (rate(osctrl_api_retention_pruned_total[1h]))
```

## Authentication / Session Model

### API

- Auth modes: `none` or `jwt` (`config.AuthNone`, `config.AuthJWT`).
- `auth=none` requires the explicit `OSCTRL_INSECURE_NO_AUTH=1` opt-in and treats every request as a full administrator; it is intended only for local development.
- Password login is available at `POST /api/v1/login` and the compatibility route `POST /api/v1/login/{env}`. The latter additionally requires admin access to that environment.
- JWT creation and verification live in [`pkg/users/users.go`](./pkg/users/users.go).
- JWT claims are minimal: username plus standard registered claims.
- The same JWT is returned for bearer clients and stored in the Secure, HttpOnly `osctrl_token` cookie for the SPA. Every request also compares it with `admin_users.api_token`, so logout, refresh, or a later login revokes the previous token. There is one active token per user rather than a separate web-session table.
- Cookie-authenticated mutations use a double-submit `osctrl_csrf` token that is also checked against the value stored on the user row. Bearer-only clients are exempt from CSRF checks.
- Password users can enroll TOTP, WebAuthn credentials, and recovery codes. MFA can be required deployment-wide; service users and federated logins follow separate policies.
- OIDC and SAML login providers can be built from persisted `auth_providers` rows. Provider login state is signed, audience-bound, short-lived, and stored in Secure cookies; optional JIT user provisioning and group gates are enforced by the provider layer. Current activation limitations are documented below and in [docs/auth-providers.md](./docs/auth-providers.md).
- SCIM 2.0 (`/api/v1/scim/v2`, [`pkg/scim`](./pkg/scim)) lets the IdP create, disable and delete SSO accounts and keep their groups. It authenticates with its own hashed bearer token (no cookies, so outside the CSRF model), is off until a superuser creates one, and never grants roles or permissions. `admin_users.disabled` is enforced by password login, federated login, `handlerAuthCheck` and the event stream re-check.

### MCP

- Standalone `osctrl-mcp` authenticates to `osctrl-api` with its configured bearer token. The token's per-environment permissions bound every tool call.
- Hosted MCP accepts the same bearer-token or session identity as the surrounding API and dispatches calls through existing handlers, preserving endpoint-specific permission checks.
- Read tools are always registered. Query and tag mutations are registered only when the independent MCP write switch is enabled; normal query/admin permissions still apply afterward. Alert tools follow the same split: rules, silences and acknowledgements are readable by alert and read-only admins, while creating or revoking them needs the write switch and the alert-admin role; the server records the caller as owner, and the tools bound every agent-created suppression to seven days. Alert admins may also list tags (`GET /api/v1/tags`) so a silence can be scoped by tag name without granting the broader read-only role.
- Hosted tool calls create MCP audit records. Standalone calls appear as ordinary authenticated REST operations in the API audit trail.

### Authorization

- Users live in `admin_users`.
- Per-environment access lives in `user_permissions`.
- The user manager's `CheckPermissions(...)` method grants access by environment UUID/string plus level (`user`, `query`, `carve`, `admin`).
- Full admins bypass per-environment checks.
- HTTP handlers use `CheckPermissionsContext` with a request-scoped cache. Authentication seeds the user row; each environment's permission rows are loaded once per request. Streams create a fresh snapshot for every batch and heartbeat, preserving database-authoritative revocation across replicas and CLI changes. No permission snapshot is reused between requests or stream batches.
- `user add` (API `POST /api/v1/users/{username}/add` and the CLI in both modes) resolves environment names or UUIDs to UUIDs before creating the user, rejects unknown environments, and skips blank entries; `GenEnvUserAccess`/`GenPermissions` never emit rows for environment `''`, and `CreatePermission`/`SetEnvLevel` refuse it. The user and its permission rows are created in one transaction (`CreateWithPermissions`), so a failure leaves no half-created user.
- Lockout guard (`users.CheckLockout`): self-demotion and demoting the last super-admin are refused by the permissions endpoints, by user edit (`not_admin`, API and CLI/shell DB), and, in the CLI/shell DB paths, by `user delete` (the API already refuses deleting yourself, and its caller is always a counted super-admin).
- Deleting an environment (`EnvManager.Delete`, used by the API, the CLI and the shell) hard-deletes every `user_permissions` row on its UUID in the same transaction, so an environment recreated with the same UUID starts with no grants. Rows keyed by an environment name (legacy) are not touched.
- Environment names that parse as a UUID are refused on create and rename (`NewEnvNameFilter`; CLI DB `env add` too), and a client-supplied UUID on `environments/actions` `create` is refused (409) when any environment already has it as name or UUID: `EnvManager.Get` matches name OR UUID, so the two would shadow each other.

#### Legacy `user_permissions` rows on environment `''`

Earlier versions stored the `environments` list of `user add` unvalidated, so older deployments may hold rows with `environment = ''` (from clients sending `[""]` or the CLI without `-e`) or with an environment name instead of a UUID. Both kinds are inert for authorization:

- Rows on `''` no longer grant global admin. `CheckPermissions`/`CheckPermissionsContext` decide every `NoEnvironment` check above `UserLevel` (user management, settings, service config, ...) by `admin_users.admin` alone and never read those rows. Older releases let an `AdminLevel` row on `''` pass those gates, so audit who held one.
- Name-keyed rows never match: handlers check the resolved environment UUID. Query and carve creation resolve each requested target environment (name or UUID) to its UUID before checking permissions and target by that UUID, so a leftover row keyed by a name grants nothing.

Nothing is migrated or deleted automatically. Operators can find such rows with the read-only queries below (`access_type` 0 is `AdminLevel`) and delete them once reviewed:

```sql
-- Rows on a blank environment
SELECT username, access_type, access_value, granted_by, created_at
FROM user_permissions
WHERE deleted_at IS NULL AND (environment = '' OR environment IS NULL);

-- Shadow admins: AdminLevel granted on '' to users that are not global admins
SELECT p.username, p.granted_by, p.created_at
FROM user_permissions p
JOIN admin_users u ON u.username = p.username AND u.deleted_at IS NULL
WHERE p.deleted_at IS NULL
  AND (p.environment = '' OR p.environment IS NULL)
  AND p.access_type = 0 AND p.access_value = true
  AND u.admin = false;

-- Rows whose environment is not a known environment UUID (includes '' and names)
SELECT p.username, p.environment, p.access_type, p.access_value
FROM user_permissions p
WHERE p.deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM tls_environments e
                  WHERE e.uuid = p.environment AND e.deleted_at IS NULL);

-- Cleanup after review: remove the blank-environment rows
DELETE FROM user_permissions WHERE environment = '' OR environment IS NULL;
```

## Settings Subsystem

Scalar runtime settings are database-backed and service-scoped.

- Model: `pkg/settings.SettingValue`
- Table: `setting_values`
- Key fields:
  - `Name`
  - `Service` (`tls`, `api`)
  - `EnvironmentID`
  - `Type`
  - `String` / `Boolean` / `Integer`

Patterns in the current implementation:

- Each service seeds default scalar settings on startup:
  - TLS: `accelerated_seconds`, `oneliner_expiration`
  - API: `service_metrics`, `refresh_settings`, `inactive_hours`
- `pkg/serviceconfig` separately stores structured JSON sections in `service_configs`, resolves database overrides at startup, and records each process's YAML path/writability in `config_file_statuses`.
- **Precedence: pinned fields beat flags and environment variables; nothing else does.** Each `service_configs` row holds a whole section as JSON plus `overrides`, the list of top-level fields an operator pinned. On boot a service seeds its sections from the flags/env/YAML it started with, keeps every *unpinned* field of an existing row equal to that configuration (so the stored value, which the UI shows as the current setting, matches what is running), then applies only the *pinned* fields on top. The service-config API pins per field: `PUT` with `patch` pins the named fields, `reset` releases them (the last release returns the row to `source=yaml`), and the Service Config page sends only the fields it changed, so editing a log level no longer freezes the port. A `value` body still replaces a whole section and pins every field in it. A `source=db` row with an empty `overrides` is a row from before per-field overrides, or one replaced as a whole, and pins everything: that is the only reading that cannot silently drop an edit, since the original YAML is gone once a row is overwritten, so upgrading changes nothing until an operator releases fields. Stored rows keep applying after `--service-config-enabled` is switched off; that flag only controls whether the API and page exist. "Write to disk" persists only pinned fields into the YAML file and clears the pins. `Resolve` logs, at Info, each field a database row changes, with both values (values only for editable sections, never for credential-bearing ones). Granularity is the section's top-level fields, so editing a nested value such as one rate limit pins that whole limit. Rows with `source=yaml` pin nothing.
- Sensitive or connection-bearing sections are read-only through the service-config API. Log sinks and federated auth providers have dedicated tables and APIs.
- `osctrl-tls` reads its settings map through `RedisSettingsCache`; the normal cache TTL is five minutes unless a TLS-scoped `refresh_settings` row is present. The API reads scalar settings directly from the database.

Node inactivity uses `api/inactive_hours`: an environment override, then the
global row (`EnvironmentID = 0`), then 72 hours. Values are positive whole hours,
bounded at 2,562,047 to avoid overflowing Go durations. Missing or invalid legacy
rows inherit; new invalid values are rejected. Existing installations keep their
global value without a migration or per-environment backfill.

Environment Settings exposes an override and a "Use global default" control.
`GET /api/v1/environments/inactive-hours/{env}` returns `override_hours` (nullable),
effective `inactive_hours`, and `source` (`environment`, `global`, or `default`).
Environment users can read; environment admins can `PUT {"inactive_hours": 2}`
or `DELETE` to restore inheritance. Global settings remain global-admin-only.
Override writes serialize on the environment row; deleting an environment also
removes its inactivity override.

Auto-archiving is off until an environment admin sets `api/auto_archive_days` (7 to
3650) for the environment, with `PUT /api/v1/environments/auto-archive/{env}`, the
UI, or `osctrl-cli env auto-archive`. A global row is ignored. `GET` returns the
policy and how many nodes it applies to now; `?days=` previews another value. Every
hour `osctrl-api` archives the nodes past the limit the way a manual delete does:
a copy goes to `archive_osquery_nodes` with trigger `inactive`, the node is deleted,
its key revoked, its per-node overrides removed, and an audit entry written. A host
that comes back enrolls again (see below). Safeguards (`pkg/nodes/autoarchive.go`):

- a node that enrolled within the limit, or that still counts as active under
  `inactive_hours`, is kept;
- the delete repeats the check, so a node that just checked in is kept and several
  API replicas can run the sweep;
- nothing is archived while no node of the environment checked in during the last
  day, since an outage makes every node look stale.

Removing a node always archives it: deleting, archiving, and decommissioning are the
same operation in osctrl. In one transaction the row in `osquery_nodes` is deleted
and a copy is written to `archive_osquery_nodes` with a trigger: `delete` when a user
asked for it, `inactive` for the auto-archive policy. (`exists` marks the copy kept
when a host enrolls again over its old row, which removes nothing.) The node's key is
then revoked. Nothing is uninstalled from the host, so one that still runs osquery
enrolls again.

A host that enrolls again with the same UUID in the same environment is the same
node. If its row was archived, the new row gets the node ID of the newest archived
copy (`NodeManager.ArchivedID`). Tags, queries, carves, and console and file explorer
sessions refer to that ID, so the node has them again: it keeps its sensitive tag and
stays in the scope of the same users, and queries that are still active for it run.
Its per-node overrides, osquery pin, and extension assignments were deleted with it
and do not come back. An ID that is in use, or that was recorded for two UUIDs, is not
restored. A host that returns with another UUID is a new node.

`POST /api/v1/nodes/{env}/archive`, the nodes page, and `osctrl-cli node archive`
archive many nodes at once, for environment admins. A request takes up to 500 UUIDs
and returns what became of each; one that fails does not stop the others, and each
archived node gets its own audit entry. With `preview` nothing changes, and the
answer says which nodes were found and which still count as active.

A saved node view (`node_views`, migration 2800) is a named set of the node list's
filters, sort order, and page size in one environment. It holds no nodes: opening it
runs the normal list with the caller's own access. A view is private to its owner, or
shared (empty owner) with everyone who can list the environment's nodes; only
environment admins save or delete shared views, and that is audited. `GET` and `PUT
/api/v1/nodes/{env}/views` list and save them (a save replaces the view with the same
name), and `DELETE .../views/{id}` removes one. Private views are deleted with their
user, and all views with their environment.

Node filters, health, dashboard counts, CLI, active query/carve selectors, and TLS
inactivity alerts use the node's environment threshold. Per-environment stats
include their effective `inactive_hours`; the top-level field is retained as the
global default, not a universal fleet cutoff. A node is inactive at or before
`now - inactive_hours`, including never-seen nodes.

Inactivity thresholds are read directly from SQL by API and TLS (not the TLS
settings cache), so no restart is needed. Browser views refresh on their normal
polling interval and invalidate relevant queries after saves. Alert sweeps use
the new threshold on their next pass: shortening it may emit inactive alerts;
lengthening it may emit recovery alerts even without a new check-in. Existing
alert transition deduplication remains in effect. Update all service/client
consumers before configuring overrides during a rolling deployment.

## Logs / Activity Data

There are three different operational data streams:

### osquery runtime data

Handled by `pkg/logging`.

- `osctrl-tls` receives logs on `POST /{env}/log`.
- `LoggerTLS.ProcessLogs(...)` parses metadata and dispatches to the configured sink.
- Database sink models in [`pkg/logging/db.go`](./pkg/logging/db.go):
  - `OsqueryStatusData` -> `osquery_status_data`
  - `OsqueryResultData` -> `osquery_result_data`
  - `OsqueryQueryData` -> `osquery_query_data`

These records are keyed primarily by node UUID and environment name.

### node activity rollups

Handled by `pkg/activity`.

- `osctrl-tls` batches enroll/config/log/query endpoint counters into compact hourly Redis buckets.
- Per-node and per-environment series, plus status-error rankings, are read by API dashboard endpoints.
- Keys expire after eight days; API reads are capped to the seven-day reporting window.

### audit activity

Handled by `pkg/auditlog`.

- Model: `AuditLog`
- GORM table: `audit_logs`
- Created from API and hosted MCP actions such as login, node/query/carve mutations, explicit downloads, settings changes, and MCP tool calls. Routine successful REST reads and polling do not create audit rows. TLS records successful and failed enrollment and consumed service-control events.
- Successful enrollment/re-enrollment uses `LogTypeEnroll` (12), after node persistence succeeds. The audit-backed environment activity endpoint counts only that type as enrollment; generic node events, including historical viewed rows, are excluded. Query actions use `LogTypeQuery`. Earlier successful enrollments were not audited, so historical enrollment counts are not reconstructed from generic node events.
- The API seeds the global `api/audit_log_retention_days` integer setting (90 days; valid range 1–36500). It can be edited through the settings API. If older audit history must be retained on upgrade, preconfigure its global `setting_values` row before starting the upgraded API. At startup and hourly, the API physically deletes expired rows from all services, including soft-deleted rows, in batches of 1,000, with a 100 ms pause and five-minute sweep limit. Pruning runs even if new audit writes are disabled. Invalid settings or setting-read failures stop cleanup. API replicas may safely race; no cleanup worker runs when the API is stopped.
- DB log startup builds `(uuid, created_at)` indexes before removing the redundant status/result UUID indexes. PostgreSQL replacement indexes must be valid and not building before removal; drops use `CONCURRENTLY`. The UUID column retains its original `varchar(191)` type on MySQL and `text` type on PostgreSQL/SQLite, avoiding a column rewrite. The query-log UUID index stays because `(name, created_at)` does not cover it. Complete rollout of the new logger code before relying on removal: an older process can recreate the old indexes at startup.

## Request Flow

### osquery enrollment and steady-state flow

```text
osquery agent
  -> POST /{env}/enroll
  -> EnvCache.GetByUUID(env UUID)
  -> validate enroll secret
  -> create/update OsqueryNode
  -> return node_key

agent with node_key
  -> POST /{env}/config | /log | /read | /write | /init | /block
  -> look up node by node_key
  -> update node metadata / read env config / ingest logs / read queries / store query results / store carve blocks
```

Concrete example for config:

1. `ConfigHandler` reads `{env}` from the route.
2. It validates that `{env}` is a UUID.
3. It loads the environment via `EnvCache.GetByUUID(...)`.
4. It reads the request body into `types.ConfigRequest`.
5. It resolves the node by `node_key`.
6. It queues a `lastSeenUpdate` in the batch writer.
7. It returns `env.Configuration` as the osquery config payload, with the node's per-node override (`pkg/nodeconfig`) deep-merged on top when one exists and has not expired, and without the scheduled queries and packs that are for other tags.

Per-node configuration overrides are admin-only (environment admin, enforced server-side and audited) and layered on the environment configuration: objects merge key by key, other values replace, and environment changes keep reaching the node. Options that keep the host connected to osctrl (e.g. config/logger/distributed/enroll TLS settings, host identifier) and `null` values are refused. The override applies only while the node is in the environment it was saved for, and an invalid stored override falls back to the environment configuration. An override may carry an expiry (none by default); an expired one stops applying and stays listed until removed. Changes take effect on the host's next config fetch; osquery does not reset options that the environment doesn't set, so those keep their overridden value until osquery restarts.

A scheduled query or a pack can be sent only to hosts with certain tags: its `osctrl_tags` key lists tag names, and a host needs any one of them. No key, or an empty list, is every host. A query in a pack follows its pack. The key is stored in the schedule and packs sections, so versions, restores, audit, import and export cover it, and it stays in `env.Configuration`. `osctrl-tls` applies it on each config fetch (`environments.TargetedConfiguration`), after the per-node override, and removes the key, so hosts never see tag names. A tag change reaches the host on its next fetch. The host's tags are only read when the environment targets something, from the database and not from a cache. If they cannot be read the fetch fails with 500 and osquery keeps the configuration it has: a targeted query is never sent to a host that may not be meant to get it. Malformed targets are refused on save (`CheckTargets`). A tag that does not exist matches no host. Upgrade every `osctrl-tls` before targeting anything: older ones ignore the key and send the query to every host.

Every change to an environment's osquery configuration (options, schedule, packs, decorators, ATC) is recorded as a version in `environment_config_versions` (migration 2790), whichever path wrote it: the API, the CLI in either mode, or the config endpoint of `osctrl-tls`. The write locks the environment row, so concurrent edits do not overwrite each other. The state being replaced is recorded first when no version holds it, and the newest 50 versions per environment are kept. Environment admins list, read, and restore versions under `/api/v1/environments/config-versions/{env}`; a restore is audited and recorded as a new version. The flagfile is not part of a version, because osctrl also generates it from other environment settings.

`GET /api/v1/environments/schedule-status/{env}` says how each scheduled and pack query is doing. Nothing is stored for it: it is worked out on request from `osquery_result_data` and `osquery_status_data` for the last 1 to 168 hours, so log retention bounds it, and it has nothing to say (`has_logs: false`) when logs go only to another destination. It counts the hosts seen in that time whose tags, platform and osquery version match the query, those that sent a result, and those that logged `Error executing scheduled query`. A query that is not a snapshot sends results only when something changed, so a silent host is not reported as a fault. Per-node configuration overrides, discovery queries, and packs that are files on the hosts are not taken into account.

`GET /api/v1/environments/schedule-results/{env}` pages through the results of one of those queries across all hosts, newest first, from the same tables and for the same period. Only queries in the current configuration can be read, and each result carries its first 20 rows and the total.

The configuration page edits the schedule and packs with forms (`QueryForms.tsx`) or as JSON. Both change the same unsaved text and save it through `PATCH /api/v1/environments/config/{env}`, so history, checks, and audit do not depend on which was used. A form edit changes only the edited fields and keeps keys the form does not know. Pack discovery queries are edited as JSON.

Scheduled and pack queries, including pack discovery queries, are checked with `pkg/osquery.CheckQueries` whenever `osctrl-api` returns an environment's configuration, so after every save. osquery's SQL is SQLite's: each query is compiled, never run, against an empty in-memory database holding the tables of `osquery.tablesFile` and the environment's ATC tables. SQL that does not parse and unknown tables or columns come back as `warnings` next to the sections. They never stop a save, because the table list has gaps (`yara`, for example) and does not include extension tables. The UI lists them on the configuration page and the CLI prints them to stderr. `osctrl-cli --db` has no table list, so it only checks the SQL.

Per-node flags overrides (`GET|PUT|DELETE /api/v1/nodes/{env}/node/{uuid}/flags`, same admin/audit/expiry rules) follow the same model for the osquery flagfile. The text is one flag per line (`--name` or `--name=value`); connection flags (including their `no<name>` forms) are refused, while flags also set as configuration options are listed as conflicts (a warning, not refused). The override merges into the environment flags by name (replacing a flag in place, appending new ones). Only `osctrld` reads flags, and only in service mode, so the override reaches a host when osctrld's sync request carries that host's osquery UUID (`uuid`, from `system_info.uuid`) and the UUID matches the node: `osctrl-tls` then merges the active override into the osctrld `flags` and `verify` responses and records the fetch in `node_osctrld_status`. osctrld reports the outcome of its last flags change (`apply`); because osquery exits on a flag it rejects, osctrld checks that `osqueryd` stays running after a restart, otherwise restores the environment flags, restarts, reports `rejected` and does not re-apply that content while it is served. Flags apply on the next sync (default 60 minutes) with an osquery restart and fully revert on removal or expiry. Deleting a node (API or CLI) removes its overrides and osctrld status.


### osquery extensions

`pkg/extensions` delivers osquery extension binaries to hosts through `osctrld`. Only super admins manage the library under `/api/v1/extensions`: `POST` creates an extension (JSON), and a multipart `PUT /api/v1/extensions/{id}/files/{platform}/{arch}` (field `file`, ≤ 64 MB) uploads the binary for one platform/architecture. A file is stored in the database as 1 MiB chunks keyed by SHA-256, so identical content is stored once. Assignment follows the risk of the extension: environment admins assign ordinary extensions to an environment (`/api/v1/environments/extensions/{env}[/{id}]`), while extensions marked as executing commands are assigned only by super admins, per host and with an optional expiry (`/api/v1/nodes/{env}/node/{uuid}/extensions[/{id}]`; environment admins can view them, and the expiry key must be present in the request). The split is enforced when serving, not only in the API: an environment assignment never delivers a command-execution extension, and each host's list is computed per host (the environment's extensions plus that host's own unexpired command-execution assignments). Downloads are authorised by the environment secret and limited, by content hash, to files assigned in that environment, not per host. Extension names are unique ignoring case, since hosts may have case-insensitive file systems. Deleting a node removes its assignments and statuses; deleting an extension removes the statuses reported for it; removing a host assignment removes that host's status for it, unless the status is `kept`. `osctrld` reports a removal as `removed`, or as `kept` when it failed and the extension is still on the host (repeated every sync while it stays); a `kept` command-execution extension the host has no unexpired assignment for (removed or expired) is flagged on the node page, ahead of the expired wording, until a later report replaces it, and meanwhile the extension cannot be deleted from the library or have command execution switched off.

`osctrl-tls`, under `osctrld.enabled`, serves `POST /{env}/osctrld-extensions` (the list for the host's UUID and platform/architecture, which also records the status `osctrld` reports; a request without platform and architecture, from an `osctrld` that predates extensions, gets an empty list) and `POST /{env}/osctrld-extension` (download, body `{secret, sha256}`; the hash must belong to a file assigned to the environment or, unexpired, to a host in it). Hosts must run `osctrld` in service mode and pick up changes on its next sync (default 60 minutes). `osctrld` verifies size and SHA-256, installs files root-owned, manages only its own autoload lines (the autoload file must be a `*.load` file directly in osquery's base directory, otherwise it is refused and reported), checks that each extension's process runs after the osquery restart, and rolls back failures and reports them; the node page shows the per-extension status. The operator UI exposes Admin › Extensions (library), the environment Configuration › Extensions tab and the node Configuration › Extensions view.

Because uploads go through nginx, the `/api/` location in the frontend configs allows 65 MB bodies. The direct API vhost that `deploy/provision.sh` builds from `deploy/nginx/ssl.conf` inherits the global `client_max_body_size 20M` from `deploy/nginx/nginx.conf`, so uploads over 20 MB through it fail until `client_max_body_size` is raised for that vhost.

### Steady-state database load

- Node check-ins are coalesced per TLS process and persisted in parameterized bulk updates of at most 100 nodes. Each node retains its observation timestamp, normalized to database precision; older observations cannot replace newer timestamps or IPs. Equal stored timestamps keep the first persisted IP. The existing writer batch size, timeout, and buffer settings still control collection. The queue remains process-local and best-effort on shutdown or database errors; it is not a durable heartbeat store.
- Empty distributed-query results are cached in Redis for two minutes by default, configurable through `osquery.queryDispatchTTL`, `--query-dispatch-ttl`, or `QUERY_DISPATCH_TTL`. Non-positive values select the default. Query creation invalidates targeted nodes; Redis `WATCH` prevents an in-flight empty SQL result from refilling an invalidated entry. SQL errors are not cached, and TLS returns HTTP 503 so agents can retry.
- When acceleration is disabled, query reads skip session checks entirely. Otherwise, shared console/file-explorer hints cache absence for two minutes and presence for at most five seconds, bounded by the existing 30-second session freshness window. Session mutations invalidate hints after committing; token-checked refills reject obsolete lookups. These hints control polling only, never authorization.
- Redis failures fall back to SQL. Failed invalidations can delay query discovery by the configured dispatch TTL or session acceleration by two minutes. Direct-database CLI mode has no Redis connection and also relies on dispatch TTL expiry; use API-mode query/carve submission for immediate invalidation. Upgrade all API/TLS replicas before relying on race-safe invalidation; old replicas do not implement the new refill protocol. Longer TTLs trade fewer SQL reads for a larger failure-time staleness window.
- An optional read replica (`db.read`, `--db-read-*`, `DB_READ_*`; off by default, per service, refused with SQLite) opens a second pool in `pkg/backend` (`DBManager.Read`, the primary itself when disabled). Nothing is routed automatically: a manager's `Replica()` returns a copy on the replica (no caches, publishers or audit recording), and only call sites that tolerate replication lag use it. `osctrl-api` routes the dashboard, node lists, node activity charts, the audit log list, posture node data and vulnerability views; `osctrl-tls` routes the alert rule node scans and the osctrld Prometheus gauges. Authentication, enrollment, node-key lookups, permissions, the osquery and osctrld request paths, and query/carve lifecycle reads stay on the primary, as do pages users land on right after a write (query and carve lists and details, posture checks, node tags). The DB health check pings both pools.
- Real-engine regression tests are opt-in: `OSCTRL_TEST_POSTGRES_DSN` and `OSCTRL_TEST_MYSQL_DSN` exercise bulk updates using temporary prefixed tables. `OSCTRL_TEST_REDIS_ADDR` exercises query/session cache races against a disposable Redis instance; the optional `OSCTRL_TEST_REDIS_CONTAINER` test restarts that disposable container and requires a fixed host port. `OSCTRL_TEST_REDIS_CLUSTER_URL` runs the `TestKeyPrefix` tests against a disposable cluster with the prefix `deploy-a:`; use a login limited to it.

### Redis cluster and key prefix

- `redis.cluster` (`--redis-cluster`, `REDIS_CLUSTER`) connects to a Redis or Valkey cluster, discovering its nodes from the configured address. It rejects a database other than 0. Over `rediss://`, every node's certificate must be valid for the configured hostname, since nodes are reached by IP. Without the setting, a cluster still answers the startup `PING`, but most commands then fail with `MOVED`.
- `redis.keyPrefix` (`--redis-key-prefix`, `REDIS_KEY_PREFIX`) is prepended as written to every key and channel. `osctrl-tls`, `osctrl-api` and `osctrl-cli --db` must use the same value. With different ones, key revocations, environment changes and new queries reach the other service only when its cached entries expire, and live updates stop.
- Code never passes a literal key to a command: it builds the name with `cache.Client.Key`. The `TestKeyPrefix` tests, run by `pkg/cache/cachetest` against a single node and a cluster, fail on a name without the prefix. Scripts and transactions that use several keys need a shared hash tag on a cluster, as alert digests do.
- A restricted login needs the prefix as key and channel pattern (`~<prefix>*`, `&<prefix>*`) and these commands: `GET SET DEL EXPIRE PEXPIRE EXISTS INCRBY BITFIELD HSET HMGET SADD SMEMBERS ZADD ZREM ZINCRBY ZRANGEBYSCORE ZREVRANGE EVAL EVALSHA WATCH UNWATCH MULTI EXEC DISCARD PUBLISH SUBSCRIBE UNSUBSCRIBE PING`, plus `COMMAND`, `ASKING` and `CLUSTER SLOTS` on a cluster. osctrl falls back to SQL or memory when a cache or rate-limit command is refused, so a missing permission shows up as load or warnings, not as a failed start.

### operator/API flow

```text
browser -> React frontend -> osctrl-api
CLI / automation ---------> osctrl-api
  -> JWT auth wrapper
  -> handler in cmd/api/handlers
  -> manager in pkg/*
  -> GORM persistence
```

Examples:

- API node detail: `GET /api/v1/nodes/{env}/node/{node}` -> JWT auth -> admin-level environment permission -> node lookup -> JSON response.
- API query run: `POST /api/v1/queries/{env}` -> JWT auth -> create `distributed_queries` row plus `distributed_query_targets` and `node_queries`.

### MCP flow

```text
standalone MCP client
  -> stdio -> osctrl-mcp
  -> bearer-authenticated REST request -> osctrl-api handler
  -> existing environment permission check
  -> pkg/* manager -> database/cache

hosted MCP client
  -> HTTP /api/v1/mcp -> osctrl-api MCP transport
  -> in-process dispatch -> existing osctrl-api handler
  -> existing environment permission check
  -> pkg/* manager -> database/cache
```

The standalone process holds the configured API token in memory but stores no fleet state. Values returned from nodes, including hostnames and query rows, are treated as untrusted model context. Write tools are disabled by default to keep endpoint-controlled text from closing a read-to-write loop without an explicit operator decision.

## Persistence Model

Persistence is direct GORM CRUD plus versioned schema migrations. `pkg/migrations` owns the ordered registry and `schema_migrations` ledger; `pkg/migrations/all` registers the domain migrations and applies feature-gated tables only when the feature is enabled. `osctrl-cli migrate --db` runs every registered migration, including feature tables, for bootstrap and maintenance; `osctrl-cli migrate --db --down` reverts the most recent migration that defines a safe inverse.

Primary database models/tables:

Feature-owned tables are migrated only when their manager is initialized. In particular, posture, alert, vulnerability, baseline and Santa tables require those features to be enabled; osquery log tables require a DB logger.

- Environments:
  - `pkg/environments.TLSEnvironment` -> `tls_environments`
  - `pkg/environments.EnvironmentPackage` -> `environment_packages`
- Nodes:
  - `pkg/nodes.OsqueryNode` -> `osquery_nodes`
  - `pkg/nodes.ArchiveOsqueryNode` -> `archive_osquery_nodes`
  - `pkg/nodes.NodeView` -> `node_views`
  - `pkg/nodeconfig.Override` -> `node_config_overrides`
  - `pkg/nodeconfig.FlagsOverride` -> `node_flags_overrides`
  - `pkg/nodeconfig.OsctrldStatus` -> `node_osctrld_status`
- Extensions:
  - `pkg/extensions.Extension` -> `extensions`; `ExtensionFile` -> `extension_files`; `ExtensionChunk` -> `extension_chunks`
  - `pkg/extensions.EnvExtension` -> `env_extensions`; `NodeExtension` -> `node_extensions`; `NodeExtensionStatus` -> `node_extension_statuses`
- Users and auth:
  - `pkg/users.AdminUser` -> `admin_users`
  - `pkg/users.UserPermission` -> `user_permissions`
  - `pkg/authproviders.AuthProvider` -> `auth_providers`
  - `pkg/mfa.*` -> `user_mfa_totp`, `user_mfa_recovery_codes`, `user_mfa_credentials`, `user_mfa_challenges`
- Queries:
  - `pkg/queries.DistributedQuery` -> `distributed_queries`
  - `pkg/queries.NodeQuery` -> `node_queries`
  - `pkg/queries.DistributedQueryTarget` -> `distributed_query_targets`
  - `pkg/queries.SavedQuery` -> `saved_queries`
- Carves:
  - `pkg/carves.CarvedFile` -> `carved_files`
  - `pkg/carves.CarvedBlock` -> `carved_blocks`
- Interactive workflows:
  - `pkg/console.Session` / `Command` -> `console_sessions`, `console_commands`
  - `pkg/fileexplorer.Session` / `Request` -> `file_explorer_sessions`, `file_explorer_requests`
- Tags:
  - `pkg/tags.AdminTag` -> `admin_tags`
  - `pkg/tags.TaggedNode` -> `tagged_nodes`
- Settings:
  - `pkg/settings.SettingValue` -> `setting_values`
  - `pkg/serviceconfig.ServiceConfig` -> `service_configs`
  - `pkg/serviceconfig.ConfigFileStatus` -> `config_file_statuses`
  - `pkg/servicecommands.ServiceCommand` -> `service_commands`
  - `pkg/logsinks.LogSink` -> `log_sinks`
- Posture:
  - `pkg/posture.NodePosture` -> `node_posture`
  - `pkg/posture.PostureCheck` -> `posture_checks`
- Santa (only with `--santa-enabled`):
  - `pkg/santa.EnvConfig` -> `santa_env_configs`
  - `pkg/santa.Rule` -> `santa_rules`
  - `pkg/santa.Machine` -> `santa_machines`
  - `pkg/santa.Event` -> `santa_events`
  - `pkg/santa.ModeOverride` -> `santa_mode_overrides`
  - `pkg/santa.Request` -> `santa_requests`
  - `pkg/santa.RequestLink` -> `santa_request_links`
  - `pkg/santa.Vote` -> `santa_votes`
  - `pkg/santa.Verdict` -> `santa_verdicts` (risk check cache)
- Baselines (only with `--baseline-enabled`):
  - `pkg/baselines.Baseline` -> `baselines`
  - `pkg/baselines.Evidence` -> `baseline_evidence`
  - `pkg/baselines.Status` -> `baseline_status`
- Vulnerabilities (only with `--vuln-enabled`):
  - `pkg/vulns.NodeSoftware` -> `node_software`
  - `pkg/vulns.NodeState` -> `vuln_node_state`
  - `pkg/vulns.Advisory` -> `vuln_advisories`
  - `pkg/vulns.Alias` -> `vuln_aliases`
  - `pkg/vulns.Affected` -> `vuln_affected`
  - `pkg/vulns.KEV` -> `vuln_kev`
  - `pkg/vulns.CPEProduct` -> `vuln_cpe_products`
  - `pkg/vulns.Finding` -> `vuln_findings`
  - `pkg/vulns.Escalation` -> `vuln_escalations`
  - `pkg/vulns.SyncState` -> `vuln_sync_state`
  - `pkg/vulns.WorkerState` -> `vuln_worker_state`
- Alerts:
  - `pkg/alerts.AlertRule` -> `alert_rules`
  - `pkg/alerts.AlertChannel` -> `alert_channels`
  - `pkg/alerts.AlertHistory` -> `alert_history`
  - `pkg/alerts.AlertSilence` -> `alert_silences`
  - `pkg/alerts.AlertAcknowledgement` -> `alert_acknowledgements`
- Logs:
  - `pkg/logging.OsqueryStatusData` -> `osquery_status_data`
  - `pkg/logging.OsqueryResultData` -> `osquery_result_data`
  - `pkg/logging.OsqueryQueryData` -> `osquery_query_data`
- Audit:
  - `pkg/auditlog.AuditLog` -> `audit_logs`
- Health:
  - `pkg/health.ServiceStatus` -> `service_status` (one upserted row per reporting service; created only when `--health-enabled` is set)

Redis-only state such as activity rollups, query-dispatch hints, and alert cooldown/inactive markers is not represented in these tables. Important relationships are implemented through indexed ID/UUID fields and application code rather than database foreign-key constraints.

### Backup and restore

`pkg/backup` writes a gzipped tar: JSON lines per table, then a manifest with the row count and SHA-256 of each table, the environments and the applied migrations. It learns the tables and column types by running the registered migrations on an in-memory SQLite database, so a new table or column is covered without touching the package, and a backup does not depend on the database it came from. A new column type needs an entry in `kindOf`; `layout` fails until it has one.

- `backup` reads everything in one read-only, repeatable-read transaction. Tables of disabled features that do not exist are left out.
- `restore` checks the whole file, refuses a database with osctrl rows, creates the tables with the migrations, loads the rows in one transaction, and runs the migrations again. The second run applies those that are newer than the backup to its rows, so a migration must cope with having run on empty tables first.
- Blocks of carves in S3 are copied after the transaction ends, as `carves/<key>` entries. `restore` uploads them before it loads the rows, never replaces an object, and points the rows at the configured bucket. The archive joined from the blocks is not copied: its record is cleared, and the next download makes it again.
- Both exist only in `osctrl-cli --db`. There is no API route, because a backup holds every secret. See the [guide](./docs/backup.md).

## Deployment Notes

- Dev stack: [`docker-compose-dev.yml`](./docker-compose-dev.yml) runs nginx, the React frontend, `osctrl-tls`, `osctrl-api`, Postgres, Redis, CLI bootstrap, and sample osquery clients.
- Packages stack: [`docker-compose-packages.yml`](./docker-compose-packages.yml) runs the same topology with osctrl installed from `packages.osctrl.net` on a chosen distribution (APT, dnf or pacman), plus the `osctrl` single-machine package under systemd. `make docker_packages_check` tests it end to end.
- Production-oriented assets live under `deploy/`:
  - sample YAML configs in `deploy/config/*.yml`
  - systemd unit template in `deploy/config/systemd.service`
  - nginx config in `deploy/nginx/` (extension uploads need `client_max_body_size` of 65m on the API location; the direct API vhost from `provision.sh` inherits 20M, see the osquery extensions section)
  - Dockerfiles in `deploy/cicd/docker/` and `deploy/docker/dockerfiles/`
- Tagged releases publish direct `osctrl-mcp` binaries for Linux, macOS, and Windows on amd64 and arm64. Branch CI retains snapshot MCP binaries as workflow artifacts. MCP is not currently shipped as a container.
- GoReleaser creates DEB, RPM and Arch Linux packages for `osctrl-tls`, `osctrl-api`, `osctrl-cli`, `osctrl-mcp`, and `osctrl-frontend`, plus an `osctrl` package (DEB and Arch Linux) for a single machine.
  - Binaries install under `/opt/osctrl/bin` with their build name (`osctrl-api-linux-amd64`), and the plain name (`osctrl-api`) is a symlink to it.
  - `osctrl-frontend` is architecture-independent: it installs the built React bundle under `/opt/osctrl/frontend`, depends on nginx, and installs `deploy/nginx/frontend.conf` as `/opt/osctrl/config/nginx-frontend.conf.example` without enabling it.
  - `osctrl-api` also installs the osquery table schemas from `deploy/osquery/data` under `/opt/osctrl/data`, where `osquery.tablesFile` looks for them.
  - TLS/API packages only recommend PostgreSQL and Redis/Valkey, since many deployments use remote ones, and suggest osquery.
  - Live configuration and `.yml.example` files install under `/opt/osctrl/config` with mode `0640` and `config|noreplace` upgrade semantics.
  - TLS/API systemd units are rendered from `deploy/config/systemd.service` and installed under `/usr/lib/systemd/system`.
  - Package hooks create the shared unprivileged `osctrl` account, reload systemd, and stop/disable the relevant service on removal without deleting the shared account.
- Packages do not start services automatically because the samples need deployment-specific settings and an API JWT secret. Configure them first, then use `systemctl enable --now osctrl-tls.service` and `systemctl enable --now osctrl-api.service`.
- The sample configs default to a local setup: PostgreSQL over its Unix socket (`/run/postgresql`) as role `osctrl` with peer authentication, Redis on 127.0.0.1, `osctrl-tls` on port 9000, `osctrl-api` on port 9002, and only 127.0.0.1 as a trusted proxy.
- The `osctrl` package (DEB and Arch Linux) depends on all of the above, PostgreSQL, Redis or Valkey, nginx and OpenSSL, and suggests osquery. It adds `osctrl.target`, which still starts nothing until an admin runs `systemctl enable --now osctrl.target`. Each step is its own unit under `deploy/cicd/package/setup/`, adapted from the Arch package's design:
  - `osctrl-db`: the PostgreSQL role and database, if missing;
  - `osctrl-keys`: the JWT secret in `api.yml` if empty, and a self-signed certificate for localhost in `/opt/osctrl/config/osctrl.{crt,key}` if missing;
  - `osctrl-migrate`: `osctrl-cli migrate`, at each start;
  - `osctrl-env`: the environment from `/opt/osctrl/config/setup.env` (`local`), if missing;
  - `osctrl-web`: its own nginx instance run as `osctrl` from `/opt/osctrl/config/osctrl-web.conf`, osquery on 127.0.0.1:8443 and the UI on 127.0.0.1:8444; the system nginx is not touched;
  - `osctrl-enroll` and `osctrl-osqueryd`, only when `/usr/bin/osqueryd` exists: enroll this machine with its own osqueryd, flags in `/run/osctrl-enroll`, leaving `/etc/osquery` and `osqueryd.service` alone.
  - Drop-ins make `osctrl-tls` and `osctrl-api` part of the target. `systemctl disable --now osctrl.target` stops all of it and keeps the data. The admin user is then `sudo -u osctrl /opt/osctrl/bin/osctrl-cli --db --db-file /opt/osctrl/config/api.yml user add --admin ...`.
  - Removing the package stops the target and its units; purging it also deletes the generated certificate and key. The database is kept.
- Arch Linux packages are built from the same nfpm entries (`archlinux` format), with the same layout, scripts and `osctrl.target`. `osctrl-initdb` creates the PostgreSQL cluster there, since Arch's package makes none, and is skipped elsewhere. nfpm's Arch writer ignores file owners, so `post-install.sh` (also Arch's `post_upgrade`) sets group `osctrl` on the configs, and the pre-remove scripts also act on pacman's argument, the old version.
- [`.github/workflows/packages.yml`](./.github/workflows/packages.yml) tests the DEB, Arch Linux and RPM packages on pull requests that touch packaging, and gates `release.yml` before anything is published. It runs [`deploy/cicd/package/test/install-test.sh`](./deploy/cicd/package/test/install-test.sh) in systemd containers of Debian 12 and 13 and Ubuntu 22.04 and 24.04, on amd64 and arm64, of Arch Linux on amd64, and of AlmaLinux 8 (amd64) and 9 (amd64 and arm64): install, `osctrl.target`, local osqueryd enrollment, an on-demand query, off and on again, purge. RPM has no `osctrl` package, so there it checks install and removal only. Two jobs install over the latest published release first.
- After a release, the `apt` job of `release.yml` adds its DEB packages to the APT repository at `packages.osctrl.net` with [`deploy/cicd/apt/publish.sh`](./deploy/cicd/apt/publish.sh): the signed index (one `stable` suite, `main`, amd64 and arm64) goes to `web/` of the GitHub Pages repository `jmpsec/packages.osctrl.net`, and lists each package as `pool/<tag>/<file>`. Cloudflare redirects that to the release asset on GitHub. Every version stays installable. The job then installs from the live URL. Setup and key rotation: [`deploy/cicd/apt/README.md`](./deploy/cicd/apt/README.md).
- The `pacman` job of `release.yml` rebuilds the pacman repository `[osctrl]` at `packages.osctrl.net/arch/$arch` with [`deploy/cicd/pacman/publish.sh`](./deploy/cicd/pacman/publish.sh), for the latest release only: the signed database and package signatures go to `web/arch/` of the same Pages repository, and Cloudflare redirects the packages to the latest release's assets. Setup: [`deploy/cicd/pacman/README.md`](./deploy/cicd/pacman/README.md).
- RPM packages are signed by GoReleaser with `RPM_GPG_PRIVATE_KEY`, an RSA key (EL8's rpm cannot verify Ed25519), when that secret is set. The `rpm` job of `release.yml` adds them to the dnf repository at `packages.osctrl.net/rpm` with [`deploy/cicd/rpm/publish.sh`](./deploy/cicd/rpm/publish.sh): the signed metadata goes to `web/rpm/` of the same Pages repository and lists each package at `pool/<tag>/<file>`, through the APT repository's redirect, so every version stays installable. Unsigned packages are refused. Setup: [`deploy/cicd/rpm/README.md`](./deploy/cicd/rpm/README.md).
- TLS termination can happen in the service itself (`tls.termination=true`) or at nginx.
- `osctrl-api` commonly runs with `service.auth=jwt`.
- `osctrl-tls` commonly runs with `service.auth=none`; osquery trust is based on per-environment secrets and `node_key` exchange rather than user auth.
- The CLI is used in the dev stack to create the initial environment/admin user.

## Known Constraints

- Service-config pins are per top-level field, and a nested value pins as a unit. Rows created before per-field overrides pin every field in their section until an operator releases them (the startup log names each such row); there is no automatic migration because the information needed to infer which fields were really edited no longer exists. During a rolling upgrade an older process treats any row as a whole-section override, which is exactly the old behavior. `configEndpoints`, an array section, cannot be pinned per field and is neither refreshed on boot nor patchable.
- Schema evolution uses the ordered migration registry in `pkg/migrations`. The runner acquires a database-level lock, records applied versions in `schema_migrations`, and aborts startup on failure. Fingerprints are static migration identities (`<name>-v1`), never hashes of the live Go models, so adding a field to a shared model does not invalidate already-applied migrations; a schema change must be registered as a new version. Existing installations are baselined by running the idempotent `AutoMigrate`-backed migrations once; `Down` is supported for future migrations that define a safe inverse, while the initial table-creation migrations are forward-only. Feature-gated tables are registered only when the feature is enabled; log tables are always registered because per-environment DB sinks can be enabled without changing the global logger type.
- A configured SQL backend (PostgreSQL, MySQL, or SQLite) and Redis are startup dependencies for both HTTP services. Redis failures are not treated as an optional cache outage.
- DB degraded mode is opt-in and only helps paths whose required environment/settings entries are already warm in Redis. It does not make general API CRUD or other database-backed operations available; continued TLS ingestion also depends on warm node state and the configured log sink.
- The node-key cache, alert rule snapshots, live exporter state, and rate-limit buckets are process-local. Several refresh, retention, stats, inactive-node, and service-command workers run inside their owning service process; there is no general leader-election layer for horizontally replicated services.
- The API and TLS services share tables and packages directly. API config restart is signaled in-process; restart/reload/persist requests targeting TLS use the database-backed `service_commands` queue rather than a service-to-service API.
- Database-backed auth-provider activation is incomplete. Provider discovery advertises ID-scoped login URLs, but the API registers only the legacy YAML-gated OIDC/SAML public routes. In addition, `POST /api/v1/auth-providers/apply` targets `osctrl-tls` with `reload-auth-providers`; the TLS watcher does not handle that action and the API has no command consumer. Use YAML/flag providers for working federated login until the ID-scoped routes and API-side reload path are completed.
- Authentication is centralized in route wrappers, but environment authorization remains a handler-by-handler `CheckPermissions` responsibility. There is no declarative policy layer to prevent permission drift between related endpoints.
- Scalar-setting changes do not explicitly invalidate `osctrl-tls`'s Redis settings entry, so cached TLS settings change after its cache TTL. Inactivity thresholds bypass this cache. Environment mutations through `osctrl-api` invalidate the shared Redis environment cache (`osctrl:tls:environment:<uuid>`) immediately, but `osctrl-cli --db` edits (environment update/add/delete, config edits, rotate/extend/expire actions, new-flags) have no Redis connection and cannot: `osctrl-api` and `osctrl-tls` may serve the old environment until the entry expires (5 minutes, 60 while the database health monitor reports degraded). Use API-mode CLI commands for immediate effect.
- Retention is feature-specific: activity rollups expire in Redis and alert history is pruned daily when alerting is enabled, but osquery log rows, distributed-query/carve records, and console/file-explorer rows have no uniform background retention policy. Query expiration changes lifecycle state rather than deleting rows.
- Alert acknowledgements, silences, and maintenance windows are evaluated by each dispatch worker against the primary database before the Redis cooldown claim, so a muted hit neither contacts a channel nor consumes the cooldown window another alert needs. Scope is environment, rule, tag, node, and entity. A tag-scoped silence (`alert_silences.tag_id`, migration 2760) matches a hit when the hit's node carries the tag, through a correlated `EXISTS` over `tagged_nodes` joined to `admin_tags`: deleting a tag removes its row, so a silence that named it stops matching instead of muting the nodes that carried it. Acknowledgements are not tag-scoped. A suppressed hit is recorded in `alert_history` with `outcome=acknowledged|silenced` at most once per suppression/rule/entity per cooldown window, and the suppression rows themselves are soft-deleted rather than removed, so expiry and revocation stay auditable.
- Rules reduce noise with two per-rule settings (`alert_rules.group_by` and `alert_rules.digest_minutes`, migration 2770). `group_by` narrows the Redis cooldown key from the default `detail` (rule + entity + match detail) to `entity`, `node`, or `rule`, so a wider group collapses more hits into one notification. `digest_minutes` replaces immediate notification with a Redis-backed window: the first hit opens it, later hits increment a counter, and a flusher atomic-claims expired windows and sends one summarized notification with its count. Because the window lives in Redis, every `osctrl-tls` replica sees it and exactly one flushes it; the digest runs the acknowledgement/silence check again at flush time, so a silence created mid-window still mutes it. A delivery failure requeues the window instead of dropping it, and per-channel history rows carry `digest_count` and `digest_minutes` so a digest is distinguishable from an ordinary alert. Hits carrying Slack actions (Santa approval buttons) are never digested.
- Relationships mostly use indexed numeric IDs, UUIDs, or names without database foreign-key constraints. External routes also mix environment names/UUIDs, node UUIDs/names, and numeric configuration IDs, which matters when integrating or troubleshooting.
- SAML assertion replay protection uses a per-process TTL cache. In a multi-replica API deployment, the same assertion can be presented once to each replica within its validity window unless a shared replay layer is added.
- Graceful shutdown is limited. `osctrl-api` closes event streams and drains HTTP requests for config restart, SIGINT, or SIGTERM. `osctrl-tls` exits for its restart command and has no general OS-signal drain path.
- Health reporting needs `--health-enabled` on both services to show a complete picture: with only `osctrl-api` enabled, the page shows `osctrl-tls` as "not reporting" (unknown), never "down", since there is no heartbeat row to compare against. Multiple `osctrl-tls` replicas share the single `service_status` row for `"tls"` — the last writer wins, so overall liveness stays correct but per-replica detail (which instance, how many) is lost. The health page is a point-in-time snapshot with no history.
