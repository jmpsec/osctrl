# osctrl

<p align="center">
  <img alt="osctrl" src="logo.png" width="300" />
  <p align="center">
    Fast and efficient osquery management.
  </p>
  <p align="center">
    <a href="https://github.com/jmpsec/osctrl/blob/main/LICENSE">
      <img alt="Software License" src="https://img.shields.io/badge/license-MIT-green?style=flat-square&fuckgithubcache=1">
    </a>
    <a href="https://github.com/jmpsec/osctrl">
      <img alt="Build Status" src="https://github.com/jmpsec/osctrl/actions/workflows/build_and_test_main_merge.yml/badge.svg?branch=main&fuckgithubcache=1">
    </a>
  </p>
</p>

## What is osctrl?

**osctrl** is a fast and efficient [osquery](https://osquery.io) management solution that implements the [osquery remote API](https://osquery.readthedocs.io/en/stable/deployment/remote/) through a TLS endpoint.

With **osctrl** you can:

- Monitor systems running osquery
- Distribute osquery configuration
- Collect status and result logs
- Run on-demand distributed queries
- Open a read-only, shell-like node console backed by osquery
- Browse node files through accelerated, permission-checked requests
- Carve files and directories
- Alert on log matches and node state through webhook, email, Slack, Microsoft Teams, PagerDuty, Opsgenie or AWS SNS channels
- Track node posture, GeoIP country metadata, and node activity
- Act as a sync server for [Santa](https://github.com/northpolesec/santa) on macOS: allow/block rules, execution events, and client mode
- Check deployment health: database, Redis, services, workers, and upgrade status
- Scale from hundreds to hundreds of thousands of nodes

> [!WARNING]
> **osctrl** is a rapidly evolving project. It is used in production, but remains under active development. Review the documentation and known constraints before deploying it in a critical environment.

### Why osctrl?

Whether you’re running a small deployment or managing large fleets, **osctrl** gives you visibility and control over your osquery endpoints without compromising security or performance.

## Current Highlights

- **Modern operator UI**: React SPA powered by `osctrl-api`, with views for nodes, environments, queries, saved queries, carves, tags, users, enrollment, audit log, service configuration, log sinks, auth providers, alerting, node activity, and optional posture data.
- **Node console**: Read-only console for a specific node using hidden accelerated distributed queries. It supports shell-like commands such as `pwd`, `cd`, `ls`, `stat`, `ps`, `sql`, `osquery`, `.tables`, and `get` for permission-checked file carves.
- **Configuration history**: Every change to an environment's osquery configuration is kept as a version (the newest 50) with who made it. Environment admins can compare a version with the current configuration and restore it, from the UI, API, or `osctrl-cli env config-history`.
- **Query status**: For each scheduled and pack query, environment admins see how many hosts sent results, when the last one came, and which errors hosts hit running it, in the UI, API, or `osctrl-cli env schedule-status`. From there they can open the results of a query across all hosts, also with `osctrl-cli env schedule-results`. Both read the logs in the database, so they need the database log destination.
- **Saved node views**: Keep the node list's filters, search, and sort order under a name, for yourself or, as an environment admin, for everyone who can see the environment.
- **Bulk archive**: Remove many nodes at once from the nodes page, the API, or a list of UUIDs with the CLI. A preview shows which nodes are found and which are still active, and each node gets its own result and audit entry.
- **Returning hosts**: An archived host that enrolls again with the same UUID gets its tags, query history, and access restrictions back.
- **Auto-archive**: Environment admins can have nodes archived after a number of days without a check-in. It is off by default, shows how many nodes it would archive before it is saved, audits each one, and pauses while no node of the environment checks in.
- **Schedule and pack forms**: Add, edit, and remove scheduled queries and packs in the UI without writing JSON, including platforms, the minimum osquery version, and the percentage of hosts. Send a query or pack only to hosts with certain tags. Import and export osquery pack files, also with `osctrl-cli env import-pack` and `export-pack`. The JSON editor is one click away.
- **Query checks**: Scheduled and pack queries with broken SQL, or with tables or columns osquery doesn't have, are reported when an environment's configuration is saved, in the UI, API, and CLI.
- **Per-node configuration and flags overrides**: Environment admins can layer a JSON override on one node's osquery configuration, or a flags override on its flagfile, from the node page, with optional expiry. Connection settings are protected, every change is audited, and options the environment doesn't set keep their overridden value on the host until osquery restarts. Flags overrides reach hosts managed by osctrld's service mode on its next sync with an osquery restart; if osquery rejects them, osctrld rolls back and reports it. Removing or expiring a flags override reverts the host on osctrld's next sync.
- **osquery extensions**: Super admins upload extension binaries (up to 64 MB per platform) to a database-backed library. Environment admins assign ordinary extensions to an environment; super admins assign command-execution extensions to single hosts, with optional expiry. osctrld's service mode installs them on its next sync, verifies hashes, rolls back failures, and the node page shows per-extension status.
- **File explorer**: Accelerated per-node directory listing and stat requests backed by osquery distributed queries.
- **Accelerated distributed queries**: Optional osquery accelerated query reads, defaulting to a 5 second interval when enabled. Console acceleration is scoped to the target node and fresh active console sessions.
- **osquery schema awareness**: Ships osquery table metadata through 5.24.1 and exposes authenticated table metadata to the UI/API for query authoring and console `.tables`.
- **Security-sensitive API defaults**: JWT authentication by default for `osctrl-api`, optional multi-factor authentication (TOTP, passkeys/security keys, recovery codes) for password logins, trusted proxy controls, audit logging, authenticated access to query/carve sample libraries, and Redis-shared rate limits for login, enrollment, and osctrld when Redis is available.
- **Versioned database migrations**: Ordered, ledger-backed migrations run at service startup and through `osctrl-cli migrate --db` (`--down` reverts the latest reversible step); primary schema creation no longer depends on manager-constructor `AutoMigrate`.
- **Observability**: Optional OpenTelemetry tracing over OTLP HTTP for API/TLS requests, GORM, Redis, and retention workers, alongside Prometheus metrics and the deployment health page.
- **Model Context Protocol**: A standalone `osctrl-mcp` stdio server and an optional hosted `/api/v1/mcp` endpoint expose permission-checked fleet inspection tools to MCP clients. Mutating tools are separately gated and disabled by default.
- **Alerting**: Optional rule-based alerting on result/status/query logs and node state (inactive/recovered), scoped globally, per environment, or to a single node. Notifications fan out to webhook, email, Slack, Microsoft Teams, PagerDuty, Opsgenie and AWS SNS channels with Redis-backed cooldown/dedupe, per-rule grouping (`detail`, `entity`, `node`, or `rule`) and digest windows that send one summarized notification, dispatched history, and hot reload without a restart. Operators can acknowledge an alert or create a time-bounded silence / maintenance window scoped by environment, rule, tag, node, or entity — from the Alerts page (its Suppressions tab, or straight from a history row), `osctrl-cli alert silence-create` / `ack-create` (with `--db` or `--api`, like every other command; `--tag` takes a tag name), the MCP tools, or the `/api/v1/alerts/silences` and `/acknowledgements` endpoints; muted hits are auditable in history and never consume the cooldown window, and a tag-scoped silence stops matching as soon as its tag is deleted. Rules can be created straight from a node's page, and a node shows a marker when any rule covers it. See [alert channel payloads and rate limits](./docs/alert-channels.md) for what each provider receives and how retries and grouping interact with provider quotas.
- **Backup and restore**: `osctrl-cli --db backup` copies the whole database, and carves in S3, to one checksummed file while the services keep running, and `restore` checks it and puts it into an empty PostgreSQL, MySQL, or SQLite database. See the [backup guide](./docs/backup.md).
- **Data retention**: The `log_retention_days` setting prunes database-backed status, result and on-demand query rows on a daily TLS worker. A daily API worker also applies `santa_event_retention_days` (default 30), `carve_retention_days`, `query_metadata_retention_days`, and `session_retention_days` to completed carves, Santa events, completed query metadata, and inactive console/file-explorer sessions. `0` keeps a class forever, which is the safe upgrade default for every class except Santa. The S3 carver also supports a report-only orphan scan through `osctrl-cli carve orphans` and `GET /api/v1/carves/{env}/orphans`. See [the data retention section](./ARCHITECTURE.md#data-retention).
- **Posture and enrichment hooks**: Optional posture ingestion and [device risk checks mapped to SOC 2 and ISO 27001 objectives](pkg/posture/README.md), optional MaxMind GeoIP country enrichment, Redis-backed activity tracking, and API-managed service configuration sections.
- **Santa sync server**: Optional [Santa](https://github.com/northpolesec/santa) sync server behind `--santa-enabled` (disabled by default). `osctrl-tls` serves the Santa sync protocol for macOS nodes already enrolled in osquery, authenticated with a per-environment token. Environment admins manage allow/block rules scoped to the environment, a tag, or a node, review execution events and turn them into rules, see syncing machines, and switch clients between MONITOR and LOCKDOWN, and set the removable media policy (allow, block, or remount with options) from the Santa page. See the [Santa guide](pkg/santa/README.md) for setup and macOS rollout.
- **Health / system status**: Optional deployment health page behind `--health-enabled` (disabled by default), fusing a live database ping, a Redis PING, per-service runtime stats, an `osctrl-tls` heartbeat, and cached upgrade status. Both services expose unauthenticated `/livez` and `/readyz` probes, and `--metrics-enabled` starts a separate Prometheus listener with HTTP, cache, alert-worker, vulnerability-worker, and TLS pipeline metrics.

## Documentation

The published project documentation is available at [docs.osctrl.net](https://docs.osctrl.net). Repository-level references include [ARCHITECTURE.md](./ARCHITECTURE.md), [MCP.md](./MCP.md), the [identity-provider guide](./docs/auth-providers.md), and the [backup and restore guide](./docs/backup.md).

## Project Structure

```text
osctrl/
├── cmd/                         # Service and CLI entrypoints
│   ├── api/                     # osctrl-api (REST API service + generated docs)
│   ├── cli/                     # osctrl-cli (operator CLI)
│   ├── mcp/                     # osctrl-mcp (standalone MCP stdio server)
│   └── tls/                     # osctrl-tls (osquery remote API endpoint)
├── frontend/                    # React SPA frontend for the operator UI
├── pkg/                         # Shared application packages
│   ├── activity/                # Redis-backed node/environment activity tracking
│   ├── alerts/                  # Alert rules/channels, log+node-state matcher, dispatch worker
│   ├── auditlog/                # Audit log manager
│   ├── auth/                    # Shared OIDC/SAML auth state and provider helpers
│   ├── authproviders/           # Persisted federated auth provider configs (OIDC, SAML)
│   ├── backend/                 # DB manager/bootstrap + health canary
│   ├── cache/                   # Redis, typed JSON, and in-memory cache helpers
│   ├── carves/                  # File carve logic/storage integrations
│   ├── config/                  # Config structs/flags validation
│   ├── console/                 # Node console sessions/commands/parser
│   ├── dbutil/                  # Database query helpers
│   ├── environments/            # Environment management, packages, and cache
│   ├── fileexplorer/            # Accelerated per-node file explorer
│   ├── filequery/               # File query helpers
│   ├── geoip/                   # MaxMind GeoIP enrichment
│   ├── health/                  # Deployment health: service heartbeats, component status
│   ├── handlers/                # Shared HTTP handler helpers (query/carve targeting)
│   ├── logging/                 # Log pipeline, readers, and logger backends
│   ├── logsinks/                # Per-environment persisted log sink configs
│   ├── mfa/                     # TOTP, WebAuthn, and recovery-code second factors
│   ├── mcp/                     # MCP tools shared by standalone and hosted servers
│   ├── nodes/                   # Node state/registration/cache
│   ├── osquery/                 # osquery schema/table metadata helpers
│   ├── posture/                 # Optional posture ingestion, storage, and scoring
│   ├── queries/                 # Query management/scheduling/results/cache
│   ├── ratelimit/               # HTTP rate limiting helpers
│   ├── santa/                   # Optional Santa sync server: rules, machines, events, sync protocol
│   ├── servicecommands/         # Service restart and hot-reload command handoff
│   ├── serviceconfig/           # Persisted service configuration sections
│   ├── settings/                # Runtime settings + Redis-backed cache
│   ├── tags/                    # Tag management
│   ├── types/                   # Shared type definitions
│   ├── users/                   # User and permissions management
│   ├── utils/                   # Utility helpers
│   └── version/                 # Version metadata
├── deploy/                      # Deployment configs/scripts (docker/nginx/osquery/systemd, CI/CD, redis, config, helpers, etc.)
├── tools/                       # Dev/release helpers (OpenAPI, Bruno, packages, load/debug tools)
├── bin/                         # Built binaries (from make)
├── docker-compose-dev.yml       # Local multi-service development stack
├── Makefile                     # Build/test/dev targets
└── osctrl-api.yaml              # OpenAPI specification for osctrl-api
```

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Clients"]
        Agents["osquery agents"]
        Ops["Operators"]
        Tools["Automation / CLI"]
        MCPClients["MCP clients"]
    end

    subgraph Interfaces["Interfaces"]
        TLS["osctrl-tls"]
        Frontend["osctrl frontend"]
        API["osctrl-api<br/>REST + hosted MCP"]
        CLI["osctrl-cli"]
        MCP["osctrl-mcp"]
    end

    subgraph Core["Shared backend"]
        Shared["Shared packages (pkg/*)"]
    end

    subgraph Data["State and integrations"]
        DB["PostgreSQL backend"]
        Redis["Redis cache"]
        Logs["Log destinations"]
        Carves["Carve storage"]
    end

    Agents -->|TLS remote API| TLS
    Ops -->|Browser UI| Frontend
    Tools -->|REST API| API
    Tools -->|CLI| CLI
    MCPClients -->|stdio| MCP
    MCPClients -->|HTTP MCP| API

    Frontend -->|HTTP API| API
    CLI -->|HTTP API| API
    MCP -->|Authenticated REST API| API

    TLS --> Shared
    API --> Shared
    CLI --> Shared

    Shared --> DB
    Shared --> Redis
    Shared --> Logs
    Shared --> Carves
    CLI -.->|Direct DB mode| DB
```

## Development

The fastest way to get started with **osctrl** development is by using [Docker](https://www.docker.com/) and [Docker Compose](https://docs.docker.com/compose/). But you can find other methods below.

### Docker development

The root `docker-compose-dev.yml` runs nginx, the frontend, API, TLS service, CLI bootstrap, PostgreSQL, Redis, and sample osquery clients.

Prepare the local environment and certificate before the first build:

```bash
cp .env.example .env
make docker_dev_certs
make docker_dev_build
make docker_dev_up
```

The docker development stack exposes:

- `https://localhost:8444` for the frontend

For the complete stack workflow, endpoints, logs, and reset commands, see [deploy/docker/README.md](./deploy/docker/README.md). For frontend-only development, see [frontend/README.md](./frontend/README.md).

### Docker staging from a published release

Use `docker-compose-staging.yml` to run a selected Docker Hub release without building local source. Staging has a separate Compose project, database, cache, and HTTPS ports (`9443` for agents, `9444` for the frontend).

```bash
cp .env.staging.example .env.staging
# Set OSCTRL_VERSION and independent JWT_SECRET, POSTGRES_DB_PASSWORD, OSCTRL_PASS.
make docker_staging_certs
make docker_staging
```

See [the staging instructions](./deploy/docker/README.md#staging-published-release) for configuration, release changes, and shutdown.

To try the published Linux packages instead, `make docker_packages` runs the development stack with osctrl installed from `packages.osctrl.net`. See [the packages instructions](./deploy/docker/README.md#packages-published-linux-packages).

### Runtime and tooling versions

- Go module target: **Go 1.27.5**
- Backend stack: **GORM** (PostgreSQL/MySQL/SQLite), **go-redis**, **zerolog**, **Viper** (YAML config), **urfave/cli**, **Prometheus client**, **JWT/SAML/OIDC auth**, **go-webauthn** (passkeys & security keys), **AWS SDK v2** (S3 + Kinesis), **franz-go** (Kafka), **Elasticsearch v8**, **MaxMind GeoIP**
- Frontend runtime: **Node.js 22+**
- Frontend stack: **React 19**, **TypeScript 7**, **Vite 8**, **Tailwind CSS 4**, **TanStack Router/Query/Table**, **zod 4**, **Monaco Editor**
- Frontend testing: **Vitest 4**, **@testing-library/react 16**, **jsdom 30**, **Playwright 1**
- osquery schema data included through **osquery 5.24.1**
- Default database/cache stack: **PostgreSQL** and **Redis**

### Provisioning script

The `deploy/provision.sh` script installs dependencies and configures an `osctrl` deployment on supported Ubuntu systems.

Check the [documentation](https://docs.osctrl.net/deployment/natively/) for more details on how to use the provisioning script.

The script can also provision production systems; review every generated credential and service configuration before exposing the deployment.

### Building from source

To build **osctrl** from source, ensure you have [Go](https://golang.org/dl/) installed (version 1.27.5 is recommended). Then, clone the repository and run the following commands:

```bash
git clone https://github.com/jmpsec/osctrl.git
cd osctrl
make build
```

This will compile all the **osctrl** [components](https://docs.osctrl.net/components/) (`osctrl-tls`, `osctrl-api`, `osctrl-cli`, `osctrl-mcp`), placing the binaries in the `bin/` directory.

The default `make`/`make build` target also builds the frontend bundle. If you are working on the operator UI directly, the frontend SPA lives in `frontend/` and can be run with `make frontend-dev` or `cd frontend && npm run dev`.

Build only the standalone MCP server with `make mcp`.

### Model Context Protocol

MCP clients can connect in either of two modes:

- `osctrl-mcp` is a cross-platform stdio binary launched by an MCP client. It calls `osctrl-api` with `OSCTRL_API_URL` and `OSCTRL_API_TOKEN`, and inherits that token's environment permissions.
- `osctrl-api` can host MCP over HTTP at `/api/v1/mcp`. Enable it with `mcp.enabled: true` in `api.yml`; `mcp.allowWrites` remains `false` unless mutating tools are explicitly required.

Use a dedicated, narrowly scoped service-user token for the standalone server. Fleet values returned by monitored endpoints are untrusted data, and write tools should only be enabled for trusted operators and deliberate workflows.

See [MCP.md](./MCP.md) for the complete tool list, authentication model, and client configuration examples.

### Release binaries and packages

Tagged releases publish platform archives for `osctrl-tls`, `osctrl-api`, and `osctrl-cli`, plus standalone `osctrl-mcp` binaries for Linux, macOS, and Windows on amd64 and arm64. Continuous builds from `main` and `develop` retain the MCP binaries as downloadable workflow artifacts.

Linux releases also include DEB, RPM, and Arch Linux packages for `osctrl-tls`, `osctrl-api`, `osctrl-cli`, `osctrl-mcp`, and `osctrl-frontend`, plus an `osctrl` package (DEB and Arch Linux) that sets up a single machine. On Debian 12 or later and Ubuntu 22.04 or later (amd64 and arm64), install them from the signed APT repository to get updates with `apt upgrade`:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/osctrl.gpg https://packages.osctrl.net/osctrl.gpg
sudo curl -fsSL -o /etc/apt/sources.list.d/osctrl.sources https://packages.osctrl.net/osctrl.sources
sudo apt-get update
sudo apt-get install osctrl-tls osctrl-api osctrl-cli osctrl-frontend
```

On Arch Linux (x86_64 and aarch64), the signed pacman repository has the latest release, so `pacman -Syu` keeps it current. Check the key fingerprint against [packages.osctrl.net/arch](https://packages.osctrl.net/arch/):

```bash
curl -fsSL -o /tmp/osctrl.asc https://packages.osctrl.net/arch/osctrl.asc
sudo pacman-key --add /tmp/osctrl.asc
sudo pacman-key --lsign-key <fingerprint>
printf '[osctrl]\nSigLevel = Required\nServer = https://packages.osctrl.net/arch/$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu osctrl-tls osctrl-api osctrl-cli osctrl-frontend
```

On RHEL, Rocky Linux and AlmaLinux 8 or later and Fedora (x86_64 and aarch64), use the signed dnf repository; dnf asks to import its key, whose fingerprint is on [packages.osctrl.net/rpm](https://packages.osctrl.net/rpm/):

```bash
sudo curl -fsSL -o /etc/yum.repos.d/osctrl.repo https://packages.osctrl.net/rpm/osctrl.repo
sudo dnf install osctrl-tls osctrl-api osctrl-cli osctrl-frontend
```

The TLS and API packages install:

- the executable under `/opt/osctrl/bin`
- an editable configuration and `.yml.example` under `/opt/osctrl/config`
- a generated systemd unit under `/usr/lib/systemd/system`

Package installation creates the unprivileged `osctrl` account and reloads systemd. Review the database credentials, API JWT secret, and other deployment-specific settings before enabling a service:

```bash
sudo systemctl enable --now osctrl-tls.service
sudo systemctl enable --now osctrl-api.service
```

Configuration files use package-manager `noreplace` semantics, so upgrades preserve operator changes. Services are stopped and disabled on package removal; the shared `osctrl` account is retained for other installed components.

## Slack

Find us in the #osctrl channel in the official osquery Slack community ([Request an auto-invite!](https://join.slack.com/t/osquery/shared_invite/zt-1wipcuc04-DBXmo51zYJKBu3_EP3xZPA))

## License

**osctrl** is licensed under the [MIT License](https://github.com/jmpsec/osctrl/blob/main/LICENSE).

## Security and Reporting

This is a security-sensitive project. Read [SECURITY.md](./SECURITY.md) for vulnerability reporting and responsible disclosure guidelines.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) for the current development and pull-request workflow. For substantial changes, open an issue first to discuss the approach and compatibility impact.
