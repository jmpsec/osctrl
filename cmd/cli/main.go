package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/apiclient"
	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/mfa"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/schema"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/term"
	"gorm.io/gorm/logger"

	"github.com/urfave/cli/v3"
)

const (
	// Project name
	projectName string = "osctrl"
	// Application name
	appName string = projectName + "-cli"
	// Application version
	appVersion string = version.OsctrlVersion
	// Application usage
	appUsage string = "CLI for " + projectName
	// Application description
	appDescription string = appUsage + ", a fast and efficient osquery management"
	// JSON file with API token
	defaultApiConfigFile = projectName + "-api.json"
)

// Build-time metadata (overridden via -ldflags "-X main.buildVersion=... -X main.buildCommit=... -X main.buildDate=...")
var (
	buildVersion = appVersion
	buildCommit  = "unknown"
	buildDate    = "unknown"
)

const (
	// Values for output format
	jsonFormat   = "json"
	csvFormat    = "csv"
	prettyFormat = "pretty"
)

// Global variables
var (
	err          error
	app          *cli.Command
	dbConfig     *config.YAMLConfigurationDB
	apiConfig    apiclient.JSONConfigurationAPI
	flags        []cli.Flag
	commands     []*cli.Command
	settingsmgr  *settings.Settings
	nodesmgr     *nodes.NodeManager
	queriesmgr   *queries.Queries
	filecarves   *carves.Carves
	adminUsers   *users.UserManager
	tagsmgr      *tags.TagManager
	envs         *environments.EnvManager
	db           *backend.DBManager
	auditlogsmgr *auditlog.AuditLogManager
	mfamgr       *mfa.Manager
	osctrlAPI    *apiclient.OsctrlAPI
	formats      map[string]bool
)

func quietDBLogger() {
	if db != nil && db.Conn != nil {
		db.Conn.Logger = logger.Discard
	}
}

// Variables for flags
var (
	dbFlag           bool
	apiFlag          bool
	formatFlag       string
	silentFlag       bool
	insecureFlag     bool
	verboseFlag      bool
	writeApiFileFlag bool
	dbConfigFile     string
	apiConfigFile    string
)

// Initialization code
func init() {
	// Initialize db config
	dbConfig = &config.YAMLConfigurationDB{}
	// Initialize logging
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	zerolog.CallerMarshalFunc = func(pc uintptr, file string, line int) string {
		return filepath.Base(file) + ":" + strconv.Itoa(line)
	}
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: logging.LoggerTimeFormat}).With().Caller().Logger()
	// Initialize CLI flags
	flags = []cli.Flag{
		&cli.BoolFlag{
			Name:        "db",
			Aliases:     []string{"d"},
			Value:       false,
			Usage:       "Connect to local osctrl DB using YAML config file (required by db-only commands: settings add, settings delete). DB-mode environment edits do not invalidate the shared Redis environment cache: osctrl-api/osctrl-tls may serve the old environment for up to 5 minutes. Query and carve runs clear the osctrl-tls query dispatch cache only when the --db-file has a redis section; otherwise nodes may get them up to 2 minutes late",
			Sources:     cli.EnvVars("DB_CONFIG"),
			Destination: &dbFlag,
		},
		&cli.BoolFlag{
			Name:        "api",
			Aliases:     []string{"a"},
			Value:       true,
			Usage:       "Connect to remote osctrl using JSON config file (the default; every command except settings add/delete also works with --db; ignored when --db is set)",
			Sources:     cli.EnvVars("API_CONFIG"),
			Destination: &apiFlag,
		},
		&cli.StringFlag{
			Name:        "api-file",
			Aliases:     []string{"A"},
			Value:       defaultApiConfigFile,
			Usage:       "Load API JSON configuration from `FILE`",
			Sources:     cli.EnvVars("API_CONFIG_FILE"),
			Destination: &apiConfigFile,
		},
		&cli.StringFlag{
			Name:        "api-url",
			Aliases:     []string{"U"},
			Usage:       "The URL for osctrl API to be used",
			Sources:     cli.EnvVars("API_URL"),
			Destination: &apiConfig.URL,
		},
		&cli.StringFlag{
			Name:        "api-token",
			Aliases:     []string{"T"},
			Usage:       "Token to authenticate with the osctrl API",
			Sources:     cli.EnvVars("API_TOKEN"),
			Destination: &apiConfig.Token,
		},
		&cli.StringFlag{
			Name:        "db-file",
			Aliases:     []string{"D"},
			Value:       "",
			Usage:       "Load DB YAML configuration from `FILE`",
			Sources:     cli.EnvVars("DB_CONFIG_FILE"),
			Destination: &dbConfigFile,
		},
		&cli.StringFlag{
			Name:        "db-host",
			Value:       "127.0.0.1",
			Usage:       "Backend host to be connected to",
			Sources:     cli.EnvVars("DB_HOST"),
			Destination: &dbConfig.Host,
		},
		&cli.IntFlag{
			Name:        "db-port",
			Value:       5432,
			Usage:       "Backend port to be connected to",
			Sources:     cli.EnvVars("DB_PORT"),
			Destination: &dbConfig.Port,
		},
		&cli.StringFlag{
			Name:        "db-name",
			Value:       "osctrl",
			Usage:       "Database name to be used in the backend",
			Sources:     cli.EnvVars("DB_NAME"),
			Destination: &dbConfig.Name,
		},
		&cli.StringFlag{
			Name:        "db-user",
			Value:       "postgres",
			Usage:       "Username to be used for the backend",
			Sources:     cli.EnvVars("DB_USER"),
			Destination: &dbConfig.Username,
		},
		&cli.StringFlag{
			Name:        "db-pass",
			Value:       "postgres",
			Usage:       "Password to be used for the backend",
			Sources:     cli.EnvVars("DB_PASS"),
			Destination: &dbConfig.Password,
		},
		&cli.IntFlag{
			Name:        "db-max-idle-conns",
			Value:       20,
			Usage:       "Maximum number of connections in the idle connection pool",
			Sources:     cli.EnvVars("DB_MAX_IDLE_CONNS"),
			Destination: &dbConfig.MaxIdleConns,
		},
		&cli.IntFlag{
			Name:        "db-max-open-conns",
			Value:       100,
			Usage:       "Maximum number of open connections to the database",
			Sources:     cli.EnvVars("DB_MAX_OPEN_CONNS"),
			Destination: &dbConfig.MaxOpenConns,
		},
		&cli.IntFlag{
			Name:        "db-conn-max-lifetime",
			Value:       30,
			Usage:       "Maximum amount of time a connection may be reused",
			Sources:     cli.EnvVars("DB_CONN_MAX_LIFETIME"),
			Destination: &dbConfig.ConnMaxLifetime,
		},
		&cli.BoolFlag{
			Name:        "insecure",
			Aliases:     []string{"i"},
			Value:       false,
			Usage:       "Allow insecure server connections when using SSL",
			Destination: &insecureFlag,
		},
		&cli.BoolFlag{
			Name:        "verbose",
			Aliases:     []string{"V"},
			Value:       false,
			Usage:       "Increase output verbosity for debugging",
			Destination: &verboseFlag,
		},
		&cli.StringFlag{
			Name:        "output-format",
			Aliases:     []string{"o"},
			Value:       prettyFormat,
			Usage:       "Format to be used for data output",
			Sources:     cli.EnvVars("OUTPUT_FORMAT"),
			Destination: &formatFlag,
		},
		&cli.BoolFlag{
			Name:        "silent",
			Aliases:     []string{"s"},
			Value:       false,
			Usage:       "Silent mode: suppress output and skip confirmation prompts",
			Destination: &silentFlag,
		},
	}
	// Initialize CLI flags commands
	commands = []*cli.Command{
		{
			Name:    "shell",
			Aliases: []string{"console", "interactive", "repl"},
			Usage:   "Interactive shell session (Metasploit-style) — access nodes, queries, carves, ...",
			Action:  cliWrapper(runShell),
		},
		{
			Name:    "tui",
			Aliases: []string{"dashboard"},
			Usage:   "Full-screen TUI dashboard — fleet health, platforms, environments, queries, audit",
			Action:  cliWrapper(runTUIDashboard),
		},
		{
			Name:   "audit-logs",
			Usage:  "Get all audit logs for actions performed in osctrl",
			Action: cliWrapper(auditLogs),
		},
		{
			Name:  "alert",
			Usage: "Commands for the alerting system",
			Commands: []*cli.Command{
				{
					Name:    "rules",
					Aliases: []string{"r"},
					Usage:   "List alert rules",
					Flags:   []cli.Flag{&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Only rules of this environment ID"}},
					Action:  cliWrapper(alertRulesList),
				},
				{
					Name:    "rule-create",
					Aliases: []string{"rc"},
					Usage:   "Create an alert rule",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Rule name"},
						&cli.StringFlag{Name: "source", Aliases: []string{"s"}, Usage: "Source: result_log | status_log | query_log | node_inactive | node_recovered | vuln_finding | baseline_drift | santa_event | santa_file_access"},
						&cli.StringFlag{Name: "match-type", Aliases: []string{"m"}, Value: "substring", Usage: "Match type: substring | regex"},
						&cli.StringFlag{Name: "match-field", Usage: "Field to match (empty = any field)"},
						&cli.StringFlag{Name: "match-value", Aliases: []string{"v"}, Usage: "Pattern to match"},
						&cli.IntFlag{Name: "cooldown", Value: 0, Usage: "Cooldown minutes between repeat alerts"},
						&cli.StringFlag{Name: "group-by", Value: "detail", Usage: "Collapse dimensions: detail | entity | node | rule"},
						&cli.IntFlag{Name: "digest", Value: 0, Usage: "Buffer minutes before sending one summarized digest (0 = notify immediately)"},
						&cli.StringFlag{Name: "channels", Usage: "Comma-separated channel IDs"},
						&cli.BoolFlag{Name: "enabled", Value: true, Usage: "Create the rule enabled"},
						&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Value: 0, Usage: "Environment ID (0 = global)"},
						&cli.StringFlag{Name: "node-uuid", Usage: "Only match this node (empty = all nodes)"},
						&cli.StringFlag{Name: "status-severity", Usage: "Status log severity: error | warning | any"},
						&cli.StringFlag{Name: "vuln-min-severity", Usage: "Vulnerability threshold: kev | critical | high | medium | low | any"},
						&cli.StringFlag{Name: "info", Usage: "Free-form description"},
					},
					Action: cliWrapper(alertRuleCreate),
				},
				{
					Name:    "rule-delete",
					Aliases: []string{"rd"},
					Usage:   "Delete an alert rule by ID",
					Flags: []cli.Flag{
						&cli.UintFlag{Name: "id", Usage: "Rule ID"},
					},
					Action: cliWrapper(alertRuleDelete),
				},
				{
					Name:    "channels",
					Aliases: []string{"c"},
					Usage:   "List alert channels",
					Action:  cliWrapper(alertChannelsList),
				},
				{
					Name:    "channel-create",
					Aliases: []string{"cc"},
					Usage:   "Create an alert channel",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Channel name"},
						&cli.StringFlag{Name: "type", Aliases: []string{"t"}, Usage: "Channel type: webhook | email | slack | teams | pagerduty | opsgenie | sns"},
						&cli.StringFlag{Name: "config", Usage: "Channel config as JSON"},
						&cli.BoolFlag{Name: "enabled", Value: true, Usage: "Create the channel enabled"},
						&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Value: 0, Usage: "Environment ID (0 = global)"},
						&cli.StringFlag{Name: "info", Usage: "Free-form description"},
					},
					Action: cliWrapper(alertChannelCreate),
				},
				{
					Name:    "channel-delete",
					Aliases: []string{"cd"},
					Usage:   "Delete an alert channel by ID",
					Flags: []cli.Flag{
						&cli.UintFlag{Name: "id", Usage: "Channel ID"},
					},
					Action: cliWrapper(alertChannelDelete),
				},
				{
					Name:    "silences",
					Aliases: []string{"sl"},
					Usage:   "List alert silences and maintenance windows",
					Flags:   []cli.Flag{&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Only silences of this environment ID"}},
					Action:  cliWrapper(alertSilencesList),
				},
				{
					Name:    "silence-create",
					Aliases: []string{"slc"},
					Usage:   "Create an alert silence or maintenance window (applies at once on every osctrl-tls replica; no alert apply needed)",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "reason", Aliases: []string{"r"}, Usage: "Why the alerts are muted (shown to other operators)"},
						&cli.StringFlag{Name: "ends", Usage: "When the silence ends: a duration such as 2h or 7d, or an RFC3339 timestamp"},
						&cli.StringFlag{Name: "starts", Usage: "When it starts (default: now): an RFC3339 timestamp, or a duration from now"},
						&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Value: 0, Usage: "Environment ID (0 = every environment)"},
						&cli.UintFlag{Name: "rule", Value: 0, Usage: "Rule ID to mute (0 = every rule)"},
						&cli.StringFlag{Name: "tag", Usage: "Only alerts from nodes carrying this tag, by tag name; pass --environment when the name exists in more than one environment"},
						&cli.StringFlag{Name: "node-uuid", Usage: "Only this node (empty = every node)"},
						&cli.StringFlag{Name: "entity", Usage: "Only this matched entity (empty = every match)"},
						&cli.StringFlag{Name: "owner", Usage: "Owner on record (default: you; in --db mode, the shell user)"},
					},
					Action: cliWrapper(alertSilenceCreate),
				},
				{
					Name:    "silence-delete",
					Aliases: []string{"sld"},
					Usage:   "Revoke an alert silence early by ID (the row is kept for audit)",
					Flags: []cli.Flag{
						&cli.UintFlag{Name: "id", Usage: "Silence ID"},
					},
					Action: cliWrapper(alertSilenceDelete),
				},
				{
					Name:    "acks",
					Aliases: []string{"ak"},
					Usage:   "List alert acknowledgements",
					Flags:   []cli.Flag{&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Only acknowledgements of this environment ID"}},
					Action:  cliWrapper(alertAcknowledgementsList),
				},
				{
					Name:    "ack-create",
					Aliases: []string{"akc"},
					Usage:   "Acknowledge an alert rule: repeat alerts are muted until the expiry (applies at once; no alert apply needed)",
					Flags: []cli.Flag{
						&cli.UintFlag{Name: "rule", Usage: "Rule ID to acknowledge (required)"},
						&cli.StringFlag{Name: "expires", Usage: "When the acknowledgement ends: a duration such as 24h or 7d, or an RFC3339 timestamp"},
						&cli.StringFlag{Name: "note", Aliases: []string{"n"}, Usage: "Note for other operators"},
						&cli.UintFlag{Name: "environment", Aliases: []string{"e"}, Value: 0, Usage: "Environment ID (0 = every environment)"},
						&cli.StringFlag{Name: "node-uuid", Usage: "Only this node (empty = every node)"},
						&cli.StringFlag{Name: "entity", Usage: "Only this matched entity (empty = every match)"},
					},
					Action: cliWrapper(alertAcknowledgementCreate),
				},
				{
					Name:    "ack-delete",
					Aliases: []string{"akd"},
					Usage:   "Clear an alert acknowledgement early by ID (the row is kept for audit)",
					Flags: []cli.Flag{
						&cli.UintFlag{Name: "id", Usage: "Acknowledgement ID"},
					},
					Action: cliWrapper(alertAcknowledgementDelete),
				},
				{
					Name:   "apply",
					Usage:  "Apply alert changes (hot-reload rules and channels in osctrl-tls)",
					Action: cliWrapper(alertsApply),
				},
			},
		},
		baselineCommand(),
		{
			Name:  "santa",
			Usage: "Commands for the Santa sync server",
			Commands: []*cli.Command{
				{
					Name:  "rules-export",
					Usage: "Export the Santa rules of an environment as JSON, or CSV when --file ends in .csv",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Environment name or UUID"},
						&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: "File to write; a .csv name writes CSV (default: JSON to standard output)"},
					},
					Action: cliWrapper(santaRulesExport),
				},
				{
					Name:  "rules-import",
					Usage: "Import Santa rules from a JSON or CSV export; nothing is imported if a rule is invalid, or conflicting without --skip-conflicts",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Environment name or UUID"},
						&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: "JSON file with the rules, or CSV when it ends in .csv"},
						&cli.BoolFlag{Name: "dry-run", Usage: "Report new, duplicate, conflicting and invalid rules without importing"},
						&cli.BoolFlag{Name: "skip-conflicts", Usage: "Import the clean rules and list the conflicts instead of importing nothing"},
					},
					Action: cliWrapper(santaRulesImport),
				},
			},
		},
		{
			Name:  "carve",
			Usage: "Commands for file carves",
			Commands: []*cli.Command{
				{
					Name:    "complete",
					Aliases: []string{"c"},
					Usage:   "Mark an file carve query as completed",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Carve name to be completed",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(completeCarve),
				},
				{
					Name:    "delete",
					Aliases: []string{"d"},
					Usage:   "Mark a file carve query as deleted",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Carve name to be deleted",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(deleteCarve),
				},
				{
					Name:    "expire",
					Aliases: []string{"e"},
					Usage:   "Mark a file carve query as expired",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Carve name to be expired",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(expireCarve),
				},
				{
					Name:    "run",
					Aliases: []string{"r"},
					Usage:   "Start a new carve for a file or a directory",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "path",
							Aliases: []string{"p"},
							Usage:   "File or directory path to be carved",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
						&cli.StringFlag{
							Name:    "uuid",
							Aliases: []string{"u"},
							Usage:   "Node UUID(s) to be used. Comma separated for multiple values",
						},
						&cli.StringFlag{
							Name:    "host",
							Aliases: []string{"hostname", "H"},
							Usage:   "Node hostname(s) to be used. Comma separated for multiple values",
						},
						&cli.StringFlag{
							Name:    "platform",
							Aliases: []string{"P"},
							Usage:   "Node platform(s) to be used. Comma separated for multiple values",
						},
						&cli.StringFlag{
							Name:    "tag",
							Aliases: []string{"t"},
							Usage:   "Tag(s) to be used. Comma separated for multiple values",
						},
						&cli.IntFlag{
							Name:    "expiration",
							Aliases: []string{"E"},
							Value:   6,
							Usage:   "Expiration in hours (0 for no expiration)",
						},
					},
					Action: cliWrapper(runCarve),
				},
				{
					Name:    "list",
					Aliases: []string{"l"},
					Usage:   "List file carves",
					Description: "With --db it lists carved files (one per node). With --api it lists carve queries " +
						"(one per carve operation: name, creator, query, status), because the API does not list carved files.",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(listCarves),
				},
				{
					Name:    "orphans",
					Aliases: []string{"o"},
					Usage:   "Report S3 carve objects with no matching metadata, and carves whose objects are missing (API mode only)",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
						&cli.IntFlag{
							Name:  "grace",
							Usage: "Ignore objects newer than this many seconds",
							Value: 3600,
						},
					},
					Action: cliWrapperMode(modeAPI, listCarveOrphans),
				},
				{
					Name:    "list-queries",
					Aliases: []string{"l"},
					Usage:   "List file carves queries",
					Flags: []cli.Flag{
						&cli.BoolFlag{
							Name:    "all",
							Aliases: []string{"A"},
							Hidden:  false,
							Usage:   "Show all file carves queries",
						},
						&cli.BoolFlag{
							Name:    "active",
							Aliases: []string{"a"},
							Hidden:  false,
							Usage:   "Show active file carves queries",
						},
						&cli.BoolFlag{
							Name:    "completed",
							Aliases: []string{"c"},
							Hidden:  false,
							Usage:   "Show completed file carves queries",
						},
						&cli.BoolFlag{
							Name:    "expired",
							Aliases: []string{"E"},
							Hidden:  false,
							Usage:   "Show expired file carves queries",
						},
						&cli.BoolFlag{
							Name:    "deleted",
							Aliases: []string{"d"},
							Hidden:  false,
							Usage:   "Show deleted file carves queries",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(listCarveQueries),
				},
			},
		},
		{
			Name:   "check-api",
			Usage:  "Checks API token",
			Action: checkAPI,
		},
		{
			Name:   "check-db",
			Usage:  "Checks DB connection",
			Action: checkDB,
		},
		{
			Name:  "migrate",
			Usage: "Apply all pending database migrations (with --db)",
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "down",
					Usage: "Revert the most recent migration that defines a Down function",
				},
			},
			Action: cliWrapperDB(runMigrations),
		},
		{
			Name:  "backup",
			Usage: "Copy the database, and carves in S3, to a file (with --db). The file holds every secret of osctrl",
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "file",
					Aliases: []string{"f"},
					Usage:   "New file to write, or - for standard output",
				},
				&cli.BoolFlag{
					Name:  "skip-logs",
					Usage: "Leave out the osquery status, result and query logs",
				},
				&cli.BoolFlag{
					Name:  "skip-carves",
					Usage: "Leave out the files of carves in S3",
				},
			},
			Action: cliWrapperDBConn(backupDatabase),
		},
		{
			Name:  "restore",
			Usage: "Put a backup into a database without osctrl data (with --db)",
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "file",
					Aliases: []string{"f"},
					Usage:   "Backup file",
				},
				&cli.BoolFlag{
					Name:  "dry-run",
					Usage: "Check the file and the database, and change nothing",
				},
				&cli.BoolFlag{
					Name:  "skip-carves",
					Usage: "Do not put the files of carves back in S3",
				},
			},
			Action: cliWrapperDBConn(restoreDatabase),
		},
		{
			Name:    "environment",
			Aliases: []string{"env"},
			Usage:   "Commands for TLS environment",
			Commands: []*cli.Command{
				{
					Name:    "add",
					Aliases: []string{"a"},
					Usage:   "Add a new TLS environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Environment name to be added",
						},
						&cli.StringFlag{
							Name:    "hostname",
							Aliases: []string{"host"},
							Usage:   "Environment host to be added",
						},
						&cli.BoolFlag{
							Name:    "debug",
							Aliases: []string{"d"},
							Hidden:  false,
							Usage:   "Environment debug capability",
						},
						&cli.StringFlag{
							Name:    "certificate",
							Aliases: []string{"crt"},
							Value:   "",
							Usage:   "Certificate file to be read",
						},
						&cli.BoolFlag{
							Name:    "config",
							Aliases: []string{"c"},
							Value:   true,
							Usage:   "Generate flags for osquery's config plugin",
						},
						&cli.BoolFlag{
							Name:    "logger",
							Aliases: []string{"l"},
							Value:   true,
							Usage:   "Generate flags for osquery's logger plugin",
						},
						&cli.BoolFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Value:   true,
							Usage:   "Generate flags for osquery's on-demand query plugin",
						},
						&cli.BoolFlag{
							Name:    "carve",
							Aliases: []string{"C"},
							Value:   true,
							Usage:   "Generate flags for osquery's file carve plugin",
						},
					},
					Action: cliWrapper(addEnvironment),
				},
				{
					Name:        "update",
					Aliases:     []string{"u"},
					Usage:       "Update an existing TLS environment (works with --db and through the API; stored flags are regenerated when a plugin flag, --hostname or an interval is given, resetting plugin choices to their defaults, so hand-edited flags are lost)",
					Description: envCacheNote,
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Environment name to be updated",
						},
						&cli.BoolFlag{
							Name:    "debug",
							Aliases: []string{"d"},
							Usage:   "Environment debug capability",
						},
						&cli.BoolFlag{
							Name:    "enroll",
							Aliases: []string{"e"},
							Usage:   "Environment enroll capability",
						},
						&cli.StringFlag{
							Name:    "hostname",
							Aliases: []string{"host"},
							Usage:   "Environment host to be updated",
						},
						&cli.IntFlag{
							Name:    "logging",
							Aliases: []string{"l"},
							Value:   0,
							Usage:   "Logging interval in seconds",
						},
						&cli.IntFlag{
							Name:    "config",
							Aliases: []string{"c"},
							Value:   0,
							Usage:   "Config interval in seconds",
						},
						&cli.IntFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Value:   0,
							Usage:   "Query interval in seconds",
						},
						&cli.StringFlag{
							Name:    "deb",
							Aliases: []string{"deb-package"},
							Usage:   "DEB package to be updated",
						},
						&cli.StringFlag{
							Name:    "rpm",
							Aliases: []string{"rpm-package"},
							Usage:   "RPM package to be updated",
						},
						&cli.StringFlag{
							Name:    "msi",
							Aliases: []string{"msi-package"},
							Usage:   "MSI package to be updated",
						},
						&cli.StringFlag{
							Name:    "pkg",
							Aliases: []string{"pkg-package"},
							Usage:   "PKG package to be updated",
						},
						&cli.BoolFlag{
							Name:  "config-plugin",
							Value: true,
							Usage: "Generate flags for osquery's config plugin",
						},
						&cli.BoolFlag{
							Name:  "logger-plugin",
							Value: true,
							Usage: "Generate flags for osquery's logger plugin",
						},
						&cli.BoolFlag{
							Name:  "query-plugin",
							Value: true,
							Usage: "Generate flags for osquery's on-demand query plugin",
						},
						&cli.BoolFlag{
							Name:  "carve-plugin",
							Value: true,
							Usage: "Generate flags for osquery's file carve plugin",
						},
					},
					Action: cliWrapper(updateEnvironment),
				},
				{
					Name:  "add-scheduled-query",
					Usage: "Add a new query to the osquery schedule for an environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Value:   "",
							Usage:   "Query to be added to the schedule",
						},
						&cli.StringFlag{
							Name:    "query-name",
							Aliases: []string{"Q"},
							Value:   "",
							Usage:   "Query name to be identified in the schedule",
						},
						&cli.IntFlag{
							Name:    "interval",
							Aliases: []string{"i"},
							Value:   0,
							Usage:   "Query interval in seconds",
						},
						&cli.StringFlag{
							Name:    "platform",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Restrict this query to a given platform",
						},
						&cli.StringFlag{
							Name:    "version",
							Aliases: []string{"v"},
							Value:   "",
							Usage:   "Only run on osquery versions greater than or equal-to this version",
						},
						&cli.StringSliceFlag{Name: "tags", Usage: "Only send it to hosts with any of these `TAGS`, separated by commas. Without this, a query that is replaced keeps its tags; empty is every host"},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(addScheduledQuery),
				},
				{
					Name:  "add-posture-queries",
					Usage: "Add posture profile queries to the osquery schedule for an environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "profile",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Posture profile ID to add (win-server, linux-server, macos-laptop, win-laptop, linux-laptop)",
						},
						&cli.StringFlag{
							Name:    "prefix",
							Aliases: []string{"P"},
							Value:   posture.DefaultQueryPrefix,
							Usage:   "Posture query name prefix",
						},
						&cli.IntFlag{
							Name:    "interval",
							Aliases: []string{"i"},
							Value:   0,
							Usage:   "Override posture query interval in seconds; 0 keeps profile defaults",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(addPostureQueries),
				},
				{
					Name:  "remove-scheduled-query",
					Usage: "Remove query from the osquery schedule for an environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "query-name",
							Aliases: []string{"q"},
							Value:   "",
							Usage:   "Query to be removed from the schedule",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(removeScheduledQuery),
				},
				{
					Name:  "add-osquery-option",
					Usage: "Add or change an osquery option to the configuration",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "option",
							Aliases: []string{"o"},
							Value:   "",
							Usage:   "Option name to be added",
						},
						&cli.StringFlag{
							Name:    "type",
							Aliases: []string{"t"},
							Value:   "",
							Usage:   "Option type for the value (string, int, bool)",
						},
						&cli.StringFlag{
							Name:    "string-value",
							Aliases: []string{"s"},
							Usage:   "String value for the option",
						},
						&cli.IntFlag{
							Name:    "int-value",
							Aliases: []string{"i"},
							Usage:   "Integer value for the option",
						},
						&cli.BoolFlag{
							Name:    "bool-value",
							Aliases: []string{"b"},
							Usage:   "Boolean value for the option",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(addOsqueryOption),
				},
				{
					Name:  "remove-osquery-option",
					Usage: "Remove an option for the osquery configuration",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "option",
							Aliases: []string{"o"},
							Value:   "",
							Usage:   "Option name to be added",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(removeOsqueryOption),
				},
				{
					Name:  "add-new-pack",
					Usage: "Add a new query pack to the osquery configuration",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "pack",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Pack name to be added",
						},
						&cli.StringFlag{
							Name:    "platform",
							Aliases: []string{"P"},
							Usage:   "Restrict this pack to a given platform",
						},
						&cli.StringFlag{
							Name:    "version",
							Aliases: []string{"v"},
							Usage:   "Only run on osquery versions greater than or equal-to this version",
						},
						&cli.IntFlag{
							Name:    "shard",
							Aliases: []string{"s"},
							Usage:   "Restrict this query to a percentage (1-100) of target hosts",
						},
						&cli.StringSliceFlag{Name: "tags", Usage: "Only send it to hosts with any of these `TAGS`, separated by commas"},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(addNewPack),
				},
				{
					Name:  "add-local-pack",
					Usage: "Add a new local query pack to the osquery configuration",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "pack",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Pack name to be added",
						},
						&cli.StringFlag{
							Name:    "pack-path",
							Aliases: []string{"P"},
							Usage:   "Local full path to load the query pack within osquery",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(addLocalPack),
				},
				{
					Name:  "import-pack",
					Usage: "Add a query pack from an osquery pack file",
					Description: "The file is JSON with a queries object. The comments and continued lines osquery allows in it are accepted, and not kept. " +
						envConfigEditNote,
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name to be updated"},
						&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: "osquery pack file to be imported"},
						&cli.StringFlag{Name: "pack", Aliases: []string{"p"}, Usage: "Pack name (default: the file name without its extension)"},
						&cli.BoolFlag{Name: "replace", Usage: "Replace the pack that already has this name"},
					},
					Action: cliWrapper(importPack),
				},
				{
					Name:  "export-pack",
					Usage: "Print a query pack as an osquery pack file",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name"},
						&cli.StringFlag{Name: "pack", Aliases: []string{"p"}, Usage: "Pack name"},
					},
					Action: cliWrapper(exportPack),
				},
				{
					Name:  "remove-pack",
					Usage: "Remove query pack from the osquery configuration",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "pack",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Pack name to be removed",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(removePack),
				},
				{
					Name:  "add-query-to-pack",
					Usage: "Add a new query to the given query pack",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "pack",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Environment to be updated",
						},
						&cli.StringFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Value:   "",
							Usage:   "Query to be added to the pack",
						},
						&cli.StringFlag{
							Name:    "query-name",
							Aliases: []string{"Q"},
							Value:   "",
							Usage:   "Query name to be added to the pack",
						},
						&cli.IntFlag{
							Name:    "interval",
							Aliases: []string{"i"},
							Value:   0,
							Usage:   "Query interval in seconds",
						},
						&cli.StringFlag{
							Name:    "platform",
							Aliases: []string{"P"},
							Value:   "",
							Usage:   "Restrict this query to a given platform",
						},
						&cli.StringFlag{
							Name:    "version",
							Aliases: []string{"v"},
							Value:   "",
							Usage:   "Only run on osquery versions greater than or equal-to this version",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(addPackQuery),
				},
				{
					Name:  "remove-query-from-pack",
					Usage: "Remove query from the given query pack",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
						&cli.StringFlag{
							Name:    "pack",
							Aliases: []string{"p"},
							Value:   "",
							Usage:   "Pack name to be updated",
						},
						&cli.StringFlag{
							Name:    "query-name",
							Aliases: []string{"q"},
							Value:   "",
							Usage:   "Query name to be removed",
						},
					},
					Description: envConfigEditNote,
					Action:      cliWrapper(removePackQuery),
				},
				{
					Name:        "import-config",
					Usage:       "Import an osquery configuration file, replacing each section it has",
					Description: envImportConfigNote,
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name to be updated"},
						&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: "osquery configuration file (JSON) to be imported"},
					},
					Action: cliWrapper(importConfig),
				},
				{
					Name:  "auto-archive",
					Usage: "Show or set after how many days without a check-in the nodes of an environment are archived",
					Description: "osctrl-api archives stale nodes every hour. An archived node is deleted. If it comes back, it enrolls again and gets its tags and history back. " +
						"Nothing is archived while no node of the environment checked in during the last day.",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name or UUID"},
						&cli.Int64Flag{Name: "days", Usage: "Days without a check-in (7 to 3650), or 0 to turn it off"},
						&cli.BoolFlag{Name: "preview", Usage: "Only count the nodes --days would archive, without saving"},
					},
					Action: cliWrapper(autoArchive),
				},
				{
					Name:  "schedule-status",
					Usage: "Show how the scheduled and pack queries of an environment are doing on its hosts",
					Description: "For each query: how many hosts can run it, how many sent results, and how many logged an error running it. " +
						"A query that is not a snapshot sends results only when something changed, so hosts without any are not a problem by themselves. " +
						"This reads the logs in the database, not those sent to another destination.",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name or UUID"},
						&cli.IntFlag{Name: "hours", Value: 24, Usage: "Hours to look back (1 to 168)"},
					},
					Action: cliWrapper(scheduleStatus),
				},
				{
					Name:        "schedule-results",
					Usage:       "Show the latest results the hosts of an environment sent for a scheduled or pack query",
					Description: "Newest first, with at most 20 rows of each result. This reads the logs in the database, not those sent to another destination.",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name or UUID"},
						&cli.StringFlag{Name: "query", Aliases: []string{"q"}, Usage: "Name of the scheduled query"},
						&cli.StringFlag{Name: "pack", Usage: "Name of its pack, for a pack query"},
						&cli.IntFlag{Name: "hours", Value: 24, Usage: "Hours to look back (1 to 168)"},
						&cli.IntFlag{Name: "limit", Value: 20, Usage: "Number of results (1 to 100)"},
					},
					Action: cliWrapper(scheduleResults),
				},
				{
					Name:  "config-history",
					Usage: "List, show and restore earlier osquery configurations of an environment",
					Commands: []*cli.Command{
						{
							Name:    "list",
							Aliases: []string{"l"},
							Usage:   "List the recorded configuration versions, newest first",
							Flags:   []cli.Flag{&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name or UUID"}},
							Action:  cliWrapper(listConfigVersions),
						},
						{
							Name:    "show",
							Aliases: []string{"s"},
							Usage:   "Print a version as an osquery configuration file",
							Flags: []cli.Flag{
								&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name or UUID"},
								&cli.UintFlag{Name: "id", Usage: "Version ID"},
							},
							Action: cliWrapper(showConfigVersion),
						},
						{
							Name:        "restore",
							Usage:       "Make a version the configuration of the environment again",
							Description: "Flags are not part of a version and stay as they are. " + envCacheNote,
							Flags: []cli.Flag{
								&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Environment name or UUID"},
								&cli.UintFlag{Name: "id", Usage: "Version ID"},
							},
							Action: cliWrapper(restoreConfigVersion),
						},
					},
				},
				{
					Name: "node-actions",
					Commands: []*cli.Command{
						{
							Name:    "show-flags",
							Aliases: []string{"s"},
							Usage:   "Show the enroll flags for a TLS environment",
							Action:  cliWrapper(showFlagsEnvironment),
						},
						{
							Name:    "new-flags",
							Aliases: []string{"f"},
							Usage:   "Generate new enroll flags and save them for a TLS environment",
							Flags: []cli.Flag{
								&cli.BoolFlag{
									Name:    "config",
									Aliases: []string{"c"},
									Value:   true,
									Usage:   "Generate flags for osquery's config plugin",
								},
								&cli.BoolFlag{
									Name:    "logger",
									Aliases: []string{"l"},
									Value:   true,
									Usage:   "Generate flags for osquery's logger plugin",
								},
								&cli.BoolFlag{
									Name:    "query",
									Aliases: []string{"q"},
									Value:   true,
									Usage:   "Generate flags for osquery's on-demand query plugin",
								},
								&cli.BoolFlag{
									Name:    "carve",
									Aliases: []string{"C"},
									Value:   true,
									Usage:   "Generate flags for osquery's file carve plugin",
								},
							},
							Action: cliWrapper(newFlagsEnvironment),
						},
						{
							Name:    "gen-flags",
							Aliases: []string{"F"},
							Usage:   "Generate and show the enroll flags for a TLS environment",
							Flags: []cli.Flag{
								&cli.StringFlag{
									Name:    "certificate",
									Aliases: []string{"crt"},
									Usage:   "Certificate file path to be used",
								},
								&cli.StringFlag{
									Name:    "secret",
									Aliases: []string{"s"},
									Usage:   "Secret file path to be used",
								},
								&cli.BoolFlag{
									Name:    "config",
									Aliases: []string{"c"},
									Value:   true,
									Usage:   "Generate flags for osquery's config plugin",
								},
								&cli.BoolFlag{
									Name:    "logger",
									Aliases: []string{"l"},
									Value:   true,
									Usage:   "Generate flags for osquery's logger plugin",
								},
								&cli.BoolFlag{
									Name:    "query",
									Aliases: []string{"q"},
									Value:   true,
									Usage:   "Generate flags for osquery's on-demand query plugin",
								},
								&cli.BoolFlag{
									Name:    "carve",
									Aliases: []string{"C"},
									Value:   true,
									Usage:   "Generate flags for osquery's file carve plugin",
								},
							},
							Action: cliWrapper(genFlagsEnvironment),
						},
						{
							Name:    "quick-add",
							Aliases: []string{"q"},
							Usage:   "Generates one-liner for quick enrolling nodes to a TLS environment",
							Flags: []cli.Flag{
								&cli.StringFlag{
									Name:    "target",
									Aliases: []string{"t"},
									Value:   "sh",
									Usage:   "Type of one-liner script",
								},
								&cli.BoolFlag{
									Name:    "insecure",
									Aliases: []string{"i"},
									Value:   false,
									Usage:   "Generate insecure one-liner, without HTTPS",
								},
							},
							Action: cliWrapper(quickAddEnvironment),
						},
						{
							Name:   "extend-enroll",
							Usage:  "Extend the existing enroll URL for a TLS environment",
							Action: cliWrapper(extendEnrollEnvironment),
						},
						{
							Name:   "rotate-enroll",
							Usage:  "Rotate to a new enroll URL for a TLS environment",
							Action: cliWrapper(rotateEnrollEnvironment),
						},
						{
							Name:   "expire-enroll",
							Usage:  "Expire the existing enroll URL for a TLS environment",
							Action: cliWrapper(expireEnrollEnvironment),
						},
						{
							Name:   "notexpire-enroll",
							Usage:  "Set the existing enroll URL for a TLS environment to NOT expire",
							Action: cliWrapper(notexpireEnrollEnvironment),
						},
						{
							Name:    "quick-remove",
							Aliases: []string{"Q"},
							Usage:   "Generates one-liner for quick removing nodes to a TLS environment",
							Flags: []cli.Flag{
								&cli.StringFlag{
									Name:    "target",
									Aliases: []string{"t"},
									Value:   "sh",
									Usage:   "Type of one-liner script",
								},
								&cli.BoolFlag{
									Name:    "insecure",
									Aliases: []string{"i"},
									Value:   false,
									Usage:   "Generate insecure one-liner, without HTTPS",
								},
							},
							Action: cliWrapper(quickRemoveEnvironment),
						},
						{
							Name:   "extend-remove",
							Usage:  "Extend the existing enroll URL for a TLS environment",
							Action: cliWrapper(extendRemoveEnvironment),
						},
						{
							Name:   "rotate-remove",
							Usage:  "Rotate to a new enroll URL for a TLS environment",
							Action: cliWrapper(rotateRemoveEnvironment),
						},
						{
							Name:   "expire-remove",
							Usage:  "Expire the existing remove URL for a TLS environment",
							Action: cliWrapper(expireRemoveEnvironment),
						},
						{
							Name:   "notexpire-remove",
							Usage:  "Set the existing remove URL for a TLS environment to NOT expire",
							Action: cliWrapper(notexpireRemoveEnvironment),
						},
						{
							Name:    "secret",
							Aliases: []string{"x"},
							Usage:   "Output the secret to enroll nodes in an environment",
							Action:  cliWrapper(secretEnvironment),
						},
						{
							Name:    "certificate",
							Aliases: []string{"c", "cert"},
							Usage:   "Output the certificate to enroll nodes in an environment",
							Action:  cliWrapper(certificateEnvironment),
						},
					},
					Usage: "Node enroll actions for an environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Value:   "",
							Usage:   "Environment name to be updated",
						},
					},
				},
				{
					Name:        "delete",
					Aliases:     []string{"d"},
					Usage:       "Delete an existing TLS environment",
					Description: envCacheNote,
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Environment name to be deleted",
						},
						&cli.BoolFlag{
							Name:    "yes",
							Aliases: []string{"y"},
							Usage:   "Delete without asking to type the environment name",
						},
					},
					Action: cliWrapper(deleteEnvironment),
				},
				{
					Name:    "show",
					Aliases: []string{"s"},
					Usage:   "Show a TLS environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Environment name to be displayed",
						},
					},
					Action: cliWrapper(showEnvironment),
				},
				{
					Name:    "list",
					Aliases: []string{"l"},
					Usage:   "List all existing TLS environments",
					Action:  cliWrapper(listEnvironment),
				},
				{
					Name:  "sensitive-paths",
					Usage: "Manage sensitive carve paths of an environment",
					Commands: []*cli.Command{
						{
							Name:    "list",
							Aliases: []string{"l"},
							Usage:   "List the sensitive carve paths",
							Flags:   []cli.Flag{&cli.StringFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Environment name or UUID"}},
							Action:  cliWrapper(listSensitivePaths),
						},
						{
							Name:  "add",
							Usage: "Add a sensitive carve path",
							Flags: []cli.Flag{
								&cli.StringFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Environment name or UUID"},
								&cli.StringFlag{Name: "path", Aliases: []string{"p"}, Usage: "Absolute path prefix to protect"},
							},
							Action: cliWrapper(addSensitivePath),
						},
						{
							Name:  "remove",
							Usage: "Remove a sensitive carve path by ID",
							Flags: []cli.Flag{
								&cli.StringFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Environment name or UUID"},
								&cli.UintFlag{Name: "id", Usage: "Sensitive path ID"},
							},
							Action: cliWrapper(removeSensitivePath),
						},
					},
				},
			},
		},
		{
			Name:  "login",
			Usage: "Login into API and generate JSON config file with token",
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "username",
					Aliases: []string{"u"},
					Usage:   "User to be used in login",
				},
				&cli.StringFlag{
					Name:    "url",
					Aliases: []string{"U"},
					Usage:   "URL to be used in login",
				},
				&cli.StringFlag{
					Name:    "environment",
					Aliases: []string{"e"},
					Usage:   "Environment to be used in login",
				},
				&cli.IntFlag{
					Name:    "expiration",
					Aliases: []string{"E"},
					Value:   6,
					Usage:   "Expiration in hours (0 for server default)",
				},
				&cli.BoolFlag{
					Name:        "write-api-file",
					Aliases:     []string{"w"},
					Destination: &writeApiFileFlag,
					Usage:       "Write API configuration to JSON file",
				},
			},
			Action: loginAPI,
		},
		{
			Name:  "node",
			Usage: "Commands for nodes",
			Commands: []*cli.Command{
				{
					Name:    "delete",
					Aliases: []string{"d"},
					Usage:   "Delete and archive an existing node",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "uuid, u",
							Aliases: []string{"u"},
							Usage:   "Node UUID to be deleted",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(deleteNode),
				},
				{
					Name:        "archive",
					Usage:       "Delete and archive many nodes of an environment",
					Description: "Prints what became of each node. One that fails does not stop the others. A node that still runs osquery enrolls again and gets its tags and history back.",
					Flags: []cli.Flag{
						&cli.StringSliceFlag{Name: "uuid", Aliases: []string{"u"}, Usage: "Node UUID, can be repeated"},
						&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: "File with one node UUID per line; lines that start with # are skipped"},
						&cli.StringFlag{Name: "env", Aliases: []string{"e"}, Usage: "Environment name or UUID"},
						&cli.BoolFlag{Name: "preview", Usage: "Only show what would be archived"},
					},
					Action: cliWrapper(archiveNodes),
				},
				{
					Name:    "tag",
					Aliases: []string{"t"},
					Usage:   "Tag an existing node",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "uuid, u",
							Aliases: []string{"u"},
							Usage:   "Node UUID to be tagged",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n", "tag", "tag-value"},
							Usage:   "Tag name to be used. It will be created if does not exist",
						},
						&cli.StringFlag{
							Name:    "tag-type",
							Aliases: []string{"type"},
							Value:   "",
							Usage:   "Tag type to be used. It can be 'env', 'uuid', 'platform', 'localname', 'tag' and 'custom'",
						},
						&cli.StringFlag{
							Name:    "custom",
							Aliases: []string{"tag-custom", "c"},
							Usage:   "Custom tag value to be used, if tag-type is set to 'custom'",
						},
					},
					Action: cliWrapper(tagNode),
				},
				{
					Name:    "list",
					Aliases: []string{"l"},
					Usage:   "List enrolled nodes",
					Flags: []cli.Flag{
						&cli.BoolFlag{
							Name:    "active",
							Aliases: []string{"a"},
							Hidden:  false,
							Value:   true,
							Usage:   "Show active nodes",
						},
						&cli.BoolFlag{
							Name:    "all, A",
							Aliases: []string{"A"},
							Hidden:  false,
							Usage:   "Show all nodes",
						},
						&cli.BoolFlag{
							Name:    "inactive, i",
							Aliases: []string{"i"},
							Hidden:  false,
							Usage:   "Show inactive nodes",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(listNodes),
				},
				{
					Name:    "show",
					Aliases: []string{"s"},
					Usage:   "Show an existing node",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "uuid",
							Aliases: []string{"u"},
							Usage:   "Node UUID to be shown",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(showNode),
				},
				{
					Name:    "lookup",
					Aliases: []string{"f"},
					Usage:   "Lookup existing nodes by identifier (UUID, hostname or localname)",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "identifier",
							Aliases: []string{"id", "i"},
							Usage:   "Node identifier to be looked up (UUID, hostname or localname)",
						},
					},
					Action: cliWrapper(lookupNode),
				},
			},
		},
		{
			Name:  "query",
			Usage: "Commands for queries",
			Commands: []*cli.Command{
				{
					Name:    "complete",
					Aliases: []string{"c"},
					Usage:   "Mark an on-demand query as completed",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Query name to be completed",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(completeQuery),
				},
				{
					Name:    "delete",
					Aliases: []string{"d"},
					Usage:   "Mark an on-demand query as deleted",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Query name to be deleted",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(deleteQuery),
				},
				{
					Name:    "expire",
					Aliases: []string{"e"},
					Usage:   "Mark an on-demand query as expired",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Query name to be expired",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(expireQuery),
				},
				{
					Name:    "run",
					Aliases: []string{"r"},
					Usage:   "Start a new on-demand query",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Usage:   "Query to be issued",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
						&cli.StringFlag{
							Name:    "uuid",
							Aliases: []string{"u"},
							Usage:   "Node UUID(s) to be used. Comma separated for multiple values",
						},
						&cli.StringFlag{
							Name:    "host",
							Aliases: []string{"hostname", "H"},
							Usage:   "Node hostname(s) to be used. Comma separated for multiple values",
						},
						&cli.StringFlag{
							Name:    "platform",
							Aliases: []string{"p"},
							Usage:   "Node platform(s) to be used. Comma separated for multiple values",
						},
						&cli.StringFlag{
							Name:    "tag",
							Aliases: []string{"t"},
							Usage:   "Tag(s) to be used. Comma separated for multiple values",
						},
						&cli.BoolFlag{
							Name:    "hidden",
							Aliases: []string{"x"},
							Hidden:  false,
							Usage:   "Mark query as hidden",
						},
						&cli.IntFlag{
							Name:    "expiration",
							Aliases: []string{"E"},
							Value:   6,
							Usage:   "Expiration in hours (0 for no expiration)",
						},
					},
					Action: cliWrapper(runQuery),
				},
				{
					Name:    "list",
					Aliases: []string{"l"},
					Usage:   "List on-demand queries",
					Flags: []cli.Flag{
						&cli.BoolFlag{
							Name:    "all",
							Aliases: []string{"A"},
							Hidden:  false,
							Usage:   "Show all queries",
						},
						&cli.BoolFlag{
							Name:    "active",
							Aliases: []string{"a"},
							Hidden:  false,
							Usage:   "Show active queries",
						},
						&cli.BoolFlag{
							Name:    "completed, c",
							Aliases: []string{"c"},
							Hidden:  false,
							Usage:   "Show completed queries",
						},
						&cli.BoolFlag{
							Name:    "deleted",
							Aliases: []string{"d"},
							Hidden:  false,
							Usage:   "Show deleted queries",
						},
						&cli.BoolFlag{
							Name:    "hidden",
							Aliases: []string{"x"},
							Hidden:  false,
							Usage:   "Show hidden queries",
						},
						&cli.BoolFlag{
							Name:    "expired",
							Aliases: []string{"E"},
							Hidden:  false,
							Usage:   "Show expired queries",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment to be used",
						},
					},
					Action: cliWrapper(listQueries),
				},
			},
		},
		{
			Name:  "settings",
			Usage: "Commands for settings",
			Commands: []*cli.Command{
				{
					Name:    "add",
					Aliases: []string{"a"},
					Usage:   "Add a new settings value",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Value name to be added",
						},
						&cli.StringFlag{
							Name:    "service",
							Aliases: []string{"s"},
							Usage:   "Value service to be added",
						},
						&cli.StringFlag{
							Name:    "type, t",
							Aliases: []string{"t"},
							Usage:   "Value type to be added",
						},
						&cli.StringFlag{
							Name:  "string",
							Value: "",
							Usage: "Value string",
						},
						&cli.Int64Flag{
							Name:  "integer",
							Value: 0,
							Usage: "Value integer",
						},
						&cli.BoolFlag{
							Name:   "boolean",
							Hidden: false,
							Usage:  "Value boolean",
						},
						&cli.StringFlag{
							Name:    "info",
							Aliases: []string{"i"},
							Value:   "",
							Usage:   "Setting info",
						},
					},
					Action: cliWrapperDB(addSetting),
				},
				{
					Name:    "update",
					Aliases: []string{"u"},
					Usage:   "Update a configuration value",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Value name to be updated",
						},
						&cli.StringFlag{
							Name:    "service",
							Aliases: []string{"s"},
							Usage:   "Value service to be updated",
						},
						&cli.StringFlag{
							Name:    "type",
							Aliases: []string{"t"},
							Usage:   "Value type to be updated",
						},
						&cli.StringFlag{
							Name:  "string",
							Value: "",
							Usage: "Value string",
						},
						&cli.Int64Flag{
							Name:  "integer",
							Value: 0,
							Usage: "Value integer",
						},
						&cli.BoolFlag{
							Name:   "true",
							Hidden: false,
							Usage:  "Value boolean true",
						},
						&cli.BoolFlag{
							Name:   "false",
							Hidden: false,
							Usage:  "Value boolean false",
						},
						&cli.StringFlag{
							Name:    "info",
							Aliases: []string{"i"},
							Value:   "",
							Usage:   "Setting info",
						},
					},
					Action: cliWrapper(updateSetting),
				},
				{
					Name:    "delete",
					Aliases: []string{"d"},
					Usage:   "Delete an existing configuration value",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Value name to be deleted",
						},
						&cli.StringFlag{
							Name:    "service",
							Aliases: []string{"s"},
							Usage:   "Value service to be deleted",
						},
					},
					Action: cliWrapperDB(deleteSetting),
				},
				{
					Name:    "show",
					Aliases: []string{"s"},
					Usage:   "Show all configuration values",
					Action:  cliWrapper(listConfiguration),
				},
			},
		},
		{
			Name:  "tag",
			Usage: "Commands for tags",
			Commands: []*cli.Command{
				{
					Name:    "add",
					Aliases: []string{"a"},
					Usage:   "Add a new tag",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Tag name to be used",
						},
						&cli.StringFlag{
							Name:    "env",
							Aliases: []string{"e"},
							Usage:   "Environment UUID or name to be used",
						},
						&cli.StringFlag{
							Name:    "icon",
							Aliases: []string{"i"},
							Value:   tags.DefaultTagIcon,
							Usage:   "Fontawesome icon to be used",
						},
						&cli.StringFlag{
							Name:    "color",
							Aliases: []string{"c"},
							Usage:   "HTML color to be used. If not provided it will be randomly generated",
						},
						&cli.StringFlag{
							Name:    "description, d",
							Aliases: []string{"d"},
							Usage:   "Tag description to be used",
						},
						&cli.StringFlag{
							Name:    "tag-type",
							Aliases: []string{"t", "type"},
							Value:   "custom",
							Usage:   "Tag type to be used. It can be 'env', 'uuid', 'platform', 'localname', 'tag' and 'custom'",
						},
						&cli.StringFlag{
							Name:    "tag-custom",
							Aliases: []string{"C", "custom"},
							Usage:   "Tag custom value to be used. It is only used if tag-type is set to 'custom'",
						},
						&cli.BoolFlag{
							Name:  "sensitive",
							Usage: "Mark the tag as sensitive: it is removed from every scope grant and cannot be granted (env admins only)",
						},
					},
					Action: cliWrapper(addTag),
				},
				{
					Name:    "edit",
					Aliases: []string{"e"},
					Usage:   "Edit values for an existing tag",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Tag name to be used",
						},
						&cli.StringFlag{
							Name:    "env-uuid",
							Aliases: []string{"e"},
							Usage:   "Environment UUID to be used",
						},
						&cli.StringFlag{
							Name:    "icon",
							Aliases: []string{"i"},
							Usage:   "Fontawesome icon to be used",
						},
						&cli.StringFlag{
							Name:    "color",
							Aliases: []string{"c"},
							Usage:   "HTML color to be used. If not provided it will be randomly generated",
						},
						&cli.StringFlag{
							Name:    "description, d",
							Aliases: []string{"d"},
							Usage:   "Tag description to be used",
						},
						&cli.StringFlag{
							Name:    "tag-type",
							Aliases: []string{"t", "type"},
							Usage:   "Tag type to be used. It can be 'env', 'uuid', 'platform', 'localname', 'tag' and 'custom'",
						},
						&cli.StringFlag{
							Name:    "tag-custom",
							Aliases: []string{"C", "custom"},
							Usage:   "Tag custom value to be used. It is only used if tag-type is set to 'custom'",
						},
						&cli.BoolFlag{
							Name:  "sensitive",
							Usage: "Mark the tag as sensitive: it is removed from every scope grant and cannot be granted (env admins only)",
						},
					},
					Action: cliWrapper(editTag),
				},
				{
					Name:    "delete",
					Aliases: []string{"d"},
					Usage:   "Delete an existing tag",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Tag name to be deleted",
						},
						&cli.StringFlag{
							Name:    "env-uuid",
							Aliases: []string{"e"},
							Usage:   "Environment UUID to be used",
						},
					},
					Action: cliWrapper(deleteTag),
				},
				{
					Name:    "list",
					Aliases: []string{"l"},
					Usage:   "List all tags by environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "env-uuid",
							Aliases: []string{"e"},
							Usage:   "Environment UUID to be used",
						},
					},
					Action: cliWrapper(listTagsByEnv),
				},
				{
					Name:    "list-all",
					Aliases: []string{"L"},
					Usage:   "List all tags in osctrl",
					Action:  cliWrapper(listAllTags),
				},
				{
					Name:    "show",
					Aliases: []string{"s"},
					Usage:   "Show an existing tag",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "name",
							Aliases: []string{"n"},
							Usage:   "Tag name to be displayed",
						},
						&cli.StringFlag{
							Name:    "env-uuid",
							Aliases: []string{"e"},
							Usage:   "Environment UUID to be used",
						},
					},
					Action: cliWrapper(showTag),
				},
			},
		},
		{
			Name:  "user",
			Usage: "Commands for users",
			Commands: []*cli.Command{
				{
					Name:    "add",
					Aliases: []string{"a"},
					Usage:   "Add a new user",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "Username for the new user",
						},
						&cli.StringFlag{
							Name:    "password",
							Aliases: []string{"p"},
							Usage:   "Password for the new user",
						},
						&cli.BoolFlag{
							Name:    "global-admin",
							Aliases: []string{"a", "admin"},
							Hidden:  false,
							Usage:   "Make this user a global admin",
						},
						&cli.BoolFlag{
							Name:    "service",
							Aliases: []string{"s"},
							Hidden:  false,
							Usage:   "Make this user a service account",
						},
						&cli.StringFlag{
							Name:    "environment",
							Aliases: []string{"e"},
							Value:   "",
							Usage:   "Grant read access to this environment",
						},
						&cli.StringFlag{
							Name:    "email",
							Aliases: []string{"E"},
							Usage:   "Email for the new user",
						},
						&cli.StringFlag{
							Name:    "fullname",
							Aliases: []string{"n"},
							Usage:   "Full name for the new user",
						},
						&cli.BoolFlag{
							Name:  "user-admin",
							Usage: "Grant the user-management role",
						},
						&cli.BoolFlag{
							Name:  "env-manager",
							Usage: "Grant the environment-management role",
						},
						&cli.BoolFlag{
							Name:  "read-only-admin",
							Usage: "Grant the read-only global role",
						},
						&cli.BoolFlag{
							Name:  "alert-admin",
							Usage: "Grant the alert-management role",
						},
					},
					Action: cliWrapper(addUser),
				},
				{
					Name:    "edit",
					Aliases: []string{"e"},
					Usage:   "Edit an existing user",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to be edited",
						},
						&cli.StringFlag{
							Name:    "password",
							Aliases: []string{"p"},
							Usage:   "New password to be used",
						},
						&cli.StringFlag{
							Name:    "email",
							Aliases: []string{"E"},
							Usage:   "Email to be used",
						},
						&cli.StringFlag{
							Name:    "fullname",
							Aliases: []string{"n"},
							Usage:   "Full name to be used",
						},
						&cli.BoolFlag{
							Name:    "global-admin",
							Aliases: []string{"a", "admin"},
							Hidden:  false,
							Usage:   "Make this user an admin",
						},
						&cli.BoolFlag{
							Name:    "non-admin",
							Aliases: []string{"d"},
							Hidden:  false,
							Usage:   "Make this user an non-admin",
						},
						&cli.BoolFlag{
							Name:    "service",
							Aliases: []string{"s"},
							Hidden:  false,
							Usage:   "Make this user a service account",
						},
						&cli.BoolFlag{
							Name:    "non-service",
							Aliases: []string{"S"},
							Hidden:  false,
							Usage:   "Make this user a non-service account",
						},
						&cli.StringFlag{
							Name:    "environment",
							Aliases: []string{"env"},
							Usage:   "Grant read access to this environment",
						},
						&cli.BoolFlag{
							Name:  "user-admin",
							Usage: "Grant the user-management role",
						},
						&cli.BoolFlag{
							Name:  "no-user-admin",
							Usage: "Revoke the user-management role",
						},
						&cli.BoolFlag{
							Name:  "env-manager",
							Usage: "Grant the environment-management role",
						},
						&cli.BoolFlag{
							Name:  "no-env-manager",
							Usage: "Revoke the environment-management role",
						},
						&cli.BoolFlag{
							Name:  "read-only-admin",
							Usage: "Grant the read-only global role",
						},
						&cli.BoolFlag{
							Name:  "no-read-only-admin",
							Usage: "Revoke the read-only global role",
						},
						&cli.BoolFlag{
							Name:  "alert-admin",
							Usage: "Grant the alert-management role",
						},
						&cli.BoolFlag{
							Name:  "no-alert-admin",
							Usage: "Revoke the alert-management role",
						},
					},
					Action: cliWrapper(editUser),
				},
				{
					Name:        "change-permissions",
					Aliases:     []string{"p", "access"},
					Usage:       "Change permission in an environment for an existing user",
					Description: "Additive: grants the given levels and never removes existing ones (admin implies user, query and carve). It reads the current access and writes the merged result, so a concurrent change to the same user and environment can be overwritten. Use reset-permissions to replace levels (reset refuses demoting yourself or the last super-admin; set USER= to act as another user).",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to perform the action",
						},
						&cli.StringFlag{
							Name:    "environment",
							Aliases: []string{"e"},
							Usage:   "Environment for this user",
						},
						&cli.BoolFlag{
							Name:    "admin",
							Aliases: []string{"a"},
							Hidden:  false,
							Usage:   "Grant admin permissions",
						},
						&cli.BoolFlag{
							Name:    "user",
							Aliases: []string{"U"},
							Hidden:  false,
							Usage:   "Grant user permissions",
						},
						&cli.BoolFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Hidden:  false,
							Usage:   "Grant query permissions",
						},
						&cli.BoolFlag{
							Name:    "carve",
							Aliases: []string{"c"},
							Hidden:  false,
							Usage:   "Grant carve permissions",
						},
						&cli.StringFlag{
							Name:  "query-tier",
							Usage: "Query tier: none, tags, standard or full (sets the query permission accordingly)",
						},
						&cli.StringFlag{
							Name:  "carve-tier",
							Usage: "Carve tier: none, tags, standard or full (sets the carve permission accordingly)",
						},
						&cli.StringFlag{
							Name:  "scope-tags",
							Usage: "Comma-separated tag names the tags tier is limited to (replaces existing; empty clears). In API mode, resolving tag names requires environment admin on that environment",
						},
					},
					Action: cliWrapper(changePermissions),
				},
				{
					Name:    "reset-permissions",
					Aliases: []string{"R", "reset"},
					Usage:   "Clear and reset permissions for a user in an environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to perform the action",
						},
						&cli.StringFlag{
							Name:    "environment",
							Aliases: []string{"e"},
							Usage:   "Environment for this user",
						},
						&cli.BoolFlag{
							Name:    "admin",
							Aliases: []string{"a"},
							Hidden:  false,
							Usage:   "Grant admin permissions",
						},
						&cli.BoolFlag{
							Name:    "user",
							Aliases: []string{"U"},
							Hidden:  false,
							Usage:   "Grant user permissions",
						},
						&cli.BoolFlag{
							Name:    "query",
							Aliases: []string{"q"},
							Hidden:  false,
							Usage:   "Grant query permissions",
						},
						&cli.BoolFlag{
							Name:    "carve",
							Aliases: []string{"c"},
							Hidden:  false,
							Usage:   "Grant carve permissions",
						},
						&cli.StringFlag{
							Name:  "query-tier",
							Usage: "Query tier: none, tags, standard or full (sets the query permission accordingly)",
						},
						&cli.StringFlag{
							Name:  "carve-tier",
							Usage: "Carve tier: none, tags, standard or full (sets the carve permission accordingly)",
						},
						&cli.StringFlag{
							Name:  "scope-tags",
							Usage: "Comma-separated tag names the tags tier is limited to (replaces existing; empty clears). In API mode, resolving tag names requires environment admin on that environment",
						},
					},
					Action: cliWrapper(resetPermissions),
				},
				{
					Name:    "show-permissions",
					Aliases: []string{"S", "perms"},
					Usage:   "Show permissions for a user in an environment",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to perform the action",
						},
						&cli.StringFlag{
							Name:    "environment",
							Aliases: []string{"e"},
							Usage:   "Environment for this user",
						},
					},
					Action: cliWrapper(showPermissions),
				},
				{
					Name:    "all-permissions",
					Aliases: []string{"A", "all-perms"},
					Usage:   "Show all permissions for an existing user",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to perform the action",
						},
					},
					Action: cliWrapper(allPermissions),
				},
				{
					Name:    "delete",
					Aliases: []string{"d"},
					Usage:   "Delete an existing user",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to be deleted",
						},
					},
					Action: cliWrapper(deleteUser),
				},
				{
					Name:    "show",
					Aliases: []string{"s"},
					Usage:   "Show an existing user",
					Flags: []cli.Flag{
						&cli.StringFlag{
							Name:    "username",
							Aliases: []string{"u"},
							Usage:   "User to be displayed",
						},
					},
					Action: cliWrapper(showUser),
				},
				{
					Name:    "list",
					Aliases: []string{"l"},
					Usage:   "List all existing users",
					Action:  cliWrapper(listUsers),
				},
			},
		},
	}
	// Initialize formats values
	formats = make(map[string]bool)
	formats[prettyFormat] = true
	formats[jsonFormat] = true
	formats[csvFormat] = true
}

// Action for the DB check
func checkDB(ctx context.Context, cmd *cli.Command) error {
	if verboseFlag {
		showFlags(ctx, cmd)
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	}
	if dbFlag && dbConfigFile != "" {
		// Initialize backend
		db, err = backend.CreateDBManagerFile(dbConfigFile)
		if err != nil {
			return fmt.Errorf("failed to create backend - %w", err)
		}
	} else {
		// Initialize backend
		db, err = backend.CreateDBManager(dbConfig)
		if err != nil {
			return fmt.Errorf("failed to create backend - %w", err)
		}
	}
	quietDBLogger()
	if err := db.Check(); err != nil {
		return err
	}
	if !silentFlag {
		fmt.Println("✅ DB check successful")
	}
	// Should be good
	return nil
}

// Action for the API check
func checkAPI(ctx context.Context, cmd *cli.Command) error {
	if verboseFlag {
		showFlags(ctx, cmd)
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	}
	if apiFlag {
		if apiConfigFile != "" {
			if loaded, fileErr := apiclient.LoadConfiguration(apiConfigFile); fileErr == nil {
				apiConfig = loaded
			} else {
				// No configuration file (or unreadable): fall through and
				// prompt for whatever flags/environment did not provide.
				log.Debug().Msgf("API configuration file not loaded: %v", fileErr)
			}
		}
		// A configuration file that exists still may be incomplete —
		// ask interactively for anything that is missing.
		if missingAPIConfiguration(apiConfig) {
			if err := promptMissingAPIConfiguration(&apiConfig); err != nil {
				return err
			}
		}
		// Initialize API
		osctrlAPI, err = apiclient.CreateAPI(apiConfig, insecureFlag)
		if err != nil {
			return fmt.Errorf("error creating API client - %w", err)
		}
		if err := osctrlAPI.CheckAPI(); err != nil {
			return fmt.Errorf("error checking API - %w", err)
		}
	}
	if !silentFlag {
		fmt.Println("✅ API check successful")
	}
	// Should be good
	return nil
}

// Action for the API login
func loginAPI(ctx context.Context, cmd *cli.Command) error {
	if verboseFlag {
		showFlags(ctx, cmd)
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	}
	// API URL is needed
	if apiConfig.URL == "" {
		urlParam := cmd.String("url")
		if urlParam != "" {
			apiConfig.URL = urlParam
		} else {
			fmt.Println("❌ API URL is required")
			os.Exit(1)
		}
	}
	// We need credentials
	username := cmd.String("username")
	if username == "" {
		fmt.Println("❌ username is required")
		os.Exit(1)
	}
	env := cmd.String("environment")
	if env == "" {
		fmt.Println("❌ environment is required")
		os.Exit(1)
	}
	expHours := cmd.Int("expiration")
	fmt.Printf("\n ->  Please introduce your password: ")
	passwordByte, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		return fmt.Errorf("error reading password %w", err)
	}
	fmt.Println()
	// Initialize API
	osctrlAPI, err = apiclient.CreateAPI(apiConfig, insecureFlag)
	if err != nil {
		return fmt.Errorf("error creating API client - %w", err)
	}
	apiResponse, err := osctrlAPI.PostLogin(env, username, string(passwordByte), expHours)
	if err != nil {
		return fmt.Errorf("error in login %w", err)
	}
	apiConfig.Token = apiResponse.Token
	if !silentFlag {
		fmt.Printf("\n✅ API Login successful: %s\n", apiResponse.Token)
	}
	if writeApiFileFlag {
		if err := apiclient.WriteConfiguration(apiConfigFile, apiConfig); err != nil {
			return fmt.Errorf("error writing to file %s, %w", apiConfigFile, err)
		}
		if !silentFlag {
			fmt.Printf("\n✅ API config file written: %s\n", apiConfigFile)
		}
	}
	// Should be good
	return nil
}

func showFlags(ctx context.Context, cmd *cli.Command) {
	fmt.Println("=== Flag Values ===")
	// Get all defined flags
	for _, flag := range cmd.Flags {
		// For each flag type, extract and print its value
		switch f := flag.(type) {
		case *cli.StringFlag:
			fmt.Printf("  %s: %q\n", f.Names()[0], cmd.String(f.Names()[0]))
		case *cli.BoolFlag:
			fmt.Printf("  %s: %t\n", f.Names()[0], cmd.Bool(f.Names()[0]))
		case *cli.IntFlag:
			fmt.Printf("  %s: %d\n", f.Names()[0], cmd.Int(f.Names()[0]))
		case *cli.Int64Flag:
			fmt.Printf("  %s: %d\n", f.Names()[0], cmd.Int64(f.Names()[0]))
		case *cli.Float64Flag:
			fmt.Printf("  %s: %f\n", f.Names()[0], cmd.Float64(f.Names()[0]))
		}
	}
	// Show command-specific flags if we're in a command
	if cmd != nil && len(cmd.Flags) > 0 {
		fmt.Printf("=== Command '%s' Flag Values ===\n", cmd.Name)
		for _, flag := range cmd.Flags {
			switch f := flag.(type) {
			case *cli.StringFlag:
				fmt.Printf("  %s: %q\n", f.Names()[0], cmd.String(f.Names()[0]))
			case *cli.BoolFlag:
				fmt.Printf("  %s: %t\n", f.Names()[0], cmd.Bool(f.Names()[0]))
			case *cli.IntFlag:
				fmt.Printf("  %s: %d\n", f.Names()[0], cmd.Int(f.Names()[0]))
			case *cli.Int64Flag:
				fmt.Printf("  %s: %d\n", f.Names()[0], cmd.Int64(f.Names()[0]))
			case *cli.Float64Flag:
				fmt.Printf("  %s: %f\n", f.Names()[0], cmd.Float64(f.Names()[0]))
			}
		}
	}
	fmt.Println("==================")
}

// cliMode is the connection mode(s) an action supports.
type cliMode int

const (
	modeAny cliMode = iota // works with --db and through the API
	modeDB                 // local database only
	modeAPI                // API only
)

// checkMode rejects an action in a mode it cannot run in. It is checked before
// anything is initialised, so the action never sees nil managers or client.
func checkMode(mode cliMode, dbFlag, apiFlag bool) error {
	switch {
	case mode == modeDB && !dbFlag:
		return errors.New("this command works with the local database only: run it with --db (and -D <db config file>)")
	case mode == modeAPI && dbFlag:
		return errors.New("this command works through the API only: run it without --db")
	case mode == modeAPI && !apiFlag:
		return errors.New("this command works through the API only: enable --api")
	case !dbFlag && !apiFlag:
		return errors.New("no connection mode selected: use --db (with -D <db config file>) or --api")
	}
	return nil
}

// cliWrapper wraps an action that supports both --db and the API.
func cliWrapper(action cli.ActionFunc) cli.ActionFunc { return cliWrapperMode(modeAny, action) }

// cliWrapperDB wraps an action that only works with --db.
func cliWrapperDB(action cli.ActionFunc) cli.ActionFunc { return cliWrapperMode(modeDB, action) }

// cliWrapperDBConn wraps an action that only works with --db and needs nothing
// but the connection: creating the managers would create their tables.
func cliWrapperDBConn(action cli.ActionFunc) cli.ActionFunc {
	return func(ctx context.Context, cmd *cli.Command) error {
		if err := checkMode(modeDB, dbFlag, apiFlag); err != nil {
			return err
		}
		if verboseFlag {
			zerolog.SetGlobalLevel(zerolog.DebugLevel)
		}
		if err := openDB(); err != nil {
			return err
		}
		return action(ctx, cmd)
	}
}

// openDB connects to the database of the configuration file, or of the flags.
func openDB() error {
	if dbConfigFile != "" {
		log.Debug().Msg("Initializing DB from file")
		db, err = backend.CreateDBManagerFile(dbConfigFile)
		if err != nil {
			return fmt.Errorf("in CreateDBManagerFile - %w", err)
		}
	} else {
		log.Debug().Msg("Creating DB manager from config")
		db, err = backend.CreateDBManager(dbConfig)
		if err != nil {
			return fmt.Errorf("in CreateDBManager - %w", err)
		}
	}
	quietDBLogger()
	return nil
}

// createManagers builds the managers that every action with --db can use. They
// create their tables when a core migration is missing. Otherwise that check is
// skipped, as the services do: it takes dozens of queries.
func createManagers() error {
	if allmigrations.CoreApplied(db.Conn) {
		schema.MarkMigrated(db.Conn)
		// Only for these managers: migrate and the features, whose tables may
		// be missing, still create theirs.
		defer schema.Forget(db.Conn)
	}
	// Initialize users. The CLI manages user/permission rows directly
	// and never mints JWTs, so we skip WithJWT — CreateToken fails
	// fast if anything in this binary ever tries to call it.
	log.Debug().Msg("Creating user manager")
	adminUsers = users.CreateUserManager(db.Conn)
	// Initialize environment
	log.Debug().Msg("Creating environment manager")
	envs = environments.CreateEnvironment(db.Conn)
	// Initialize settings
	log.Debug().Msg("Creating settings manager")
	settingsmgr = settings.NewSettings(db.Conn)
	// Initialize nodes
	log.Debug().Msg("Creating nodes manager")
	nodesmgr = nodes.CreateNodes(db.Conn)
	// Initialize queries
	log.Debug().Msg("Creating queries manager")
	queriesmgr = queries.CreateQueries(db.Conn)
	queriesmgr.Cache = queryDispatchCache(dbConfigFile)
	// Initialize carves
	log.Debug().Msg("Creating file carves manager")
	filecarves = carves.CreateFileCarves(db.Conn, config.CarverDB, nil)
	// Initialize tags
	log.Debug().Msg("Creating tags manager")
	tagsmgr = tags.CreateTagManager(db.Conn)
	// Initialize audit logs
	log.Debug().Msg("Creating audit logs manager")
	auditlogsmgr, err = auditlog.CreateAuditLogManager(db.Conn, appName, true)
	if err != nil {
		return fmt.Errorf("error creating audit log manager - %w", err)
	}
	// Initialize MFA (user deletion removes second factors)
	mfamgr = mfa.NewManager(db.Conn)
	return nil
}

// cliWrapperAPI wraps an action that only works through the API. No command
// uses it now that every command has an API path; kept for the guard and tests.
func cliWrapperAPI(action cli.ActionFunc) cli.ActionFunc { return cliWrapperMode(modeAPI, action) }

// Function to wrap actions. Errors are returned (main prints them to stderr and
// exits 1), including the wrong-mode ones.
func cliWrapperMode(mode cliMode, action cli.ActionFunc) cli.ActionFunc {
	return func(ctx context.Context, cmd *cli.Command) error {
		if err := checkMode(mode, dbFlag, apiFlag); err != nil {
			return err
		}
		if verboseFlag {
			showFlags(ctx, cmd)
			zerolog.SetGlobalLevel(zerolog.DebugLevel)
		}
		// Verify if format is correct
		if !formats[formatFlag] {
			return fmt.Errorf("invalid format %s", formatFlag)
		}
		// DB connection will be used
		if dbFlag {
			if err := openDB(); err != nil {
				return err
			}
			if err := createManagers(); err != nil {
				return err
			}
			// apiFlag defaults to true, but the API client is not initialised
			// here: --db wins, so no action can take an API branch.
			apiFlag = false
			// Execute action
			return action(ctx, cmd)
		}
		if apiFlag {
			if apiConfigFile != "" {
				log.Debug().Msg("Loading API configuration from file")
				if loaded, fileErr := apiclient.LoadConfiguration(apiConfigFile); fileErr == nil {
					apiConfig = loaded
				} else {
					// No configuration file (or unreadable): fall through and
					// prompt for whatever flags/environment did not provide.
					log.Debug().Msgf("API configuration file not loaded: %v", fileErr)
				}
			}
			// A configuration file that exists still may be incomplete —
			// ask interactively for anything that is missing.
			if missingAPIConfiguration(apiConfig) {
				if err := promptMissingAPIConfiguration(&apiConfig); err != nil {
					return err
				}
			}
			// Initialize API
			log.Debug().Msg("Creating API client")
			osctrlAPI, err = apiclient.CreateAPI(apiConfig, insecureFlag)
			if err != nil {
				return fmt.Errorf("error creating API client - %w", err)
			}
			// Execute action
			return action(ctx, cmd)
		}
		// Unreachable: checkMode rejects having neither enabled
		return errors.New("no connection mode selected")
	}
}

// Action to run when no flags are provided
func cliAction(ctx context.Context, cmd *cli.Command) error {
	if cmd.NumFlags() == 0 {
		cli.ShowAppHelpAndExit(cmd, 2)
	}
	return nil
}

// Go go!
func main() {
	// Let's go!
	app = &cli.Command{
		Name:        appName,
		Usage:       appUsage,
		Version:     buildVersion,
		Description: appDescription,
		Flags: append(flags, &cli.BoolFlag{
			Name:    "version",
			Aliases: []string{"v"},
			Usage:   "Print version information",
			Action: func(ctx context.Context, cmd *cli.Command, b bool) error {
				if b {
					fmt.Printf("%s version=%s commit=%s date=%s\n", appName, buildVersion, buildCommit, buildDate)
					os.Exit(0)
				}
				return nil
			},
		}),
		HideVersion: true,
		Commands:    commands,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if err := cliAction(ctx, cmd); err != nil {
				return err
			}
			return nil
		},
	}
	// Run the app
	if err := app.Run(context.Background(), os.Args); err != nil {
		// Errors go to stderr: stdout can carry output meant to be run or piped
		// (for example the quick-add one-liner).
		fmt.Fprintf(os.Stderr, "❌ %v\n", err)
		os.Exit(1)
	}
}
