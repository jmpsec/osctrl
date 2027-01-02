package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jmpsec/osctrl/cmd/api/handlers"
	"github.com/jmpsec/osctrl/pkg/activity"
	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/authproviders"
	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/changes"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/console"
	"github.com/jmpsec/osctrl/pkg/dbutil"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/extensions"
	"github.com/jmpsec/osctrl/pkg/fileexplorer"
	"github.com/jmpsec/osctrl/pkg/geoip"
	"github.com/jmpsec/osctrl/pkg/health"
	"github.com/jmpsec/osctrl/pkg/httpmetrics"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/logsinks"
	"github.com/jmpsec/osctrl/pkg/mfa"
	"github.com/jmpsec/osctrl/pkg/migrations"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/osquery"
	"github.com/jmpsec/osctrl/pkg/osqueryversions"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/ratelimit"
	"github.com/jmpsec/osctrl/pkg/santa"
	"github.com/jmpsec/osctrl/pkg/schema"
	"github.com/jmpsec/osctrl/pkg/scim"
	"github.com/jmpsec/osctrl/pkg/servicecommands"
	"github.com/jmpsec/osctrl/pkg/serviceconfig"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/tracing"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/urfave/cli/v3"

	"github.com/spf13/viper"
)

const (
	// Project name
	projectName = "osctrl"
	// Service name
	serviceName = projectName + "-" + config.ServiceAPI
	// Service description
	serviceDescription = "API service for osctrl"
	// Application description
	appDescription = serviceDescription + ", a fast and efficient osquery management"
	// Default refreshing interval in seconds
	defaultRefresh int = 300
	// restartDrainTimeout bounds how long a restart waits for in-flight
	// requests — including the apply response that triggered it — before
	// the process exits.
	restartDrainTimeout = 5 * time.Second
)

// Build-time metadata (overridden via -ldflags "-X main.buildVersion=... -X main.buildCommit=... -X main.buildDate=...")
var (
	buildVersion = version.OsctrlVersion
	buildCommit  = "unknown"
	buildDate    = "unknown"
)

// basePath is the normalized public URL prefix, set once at startup.
var basePath string

// Paths
const (
	// HTTP health path
	healthPath = "/health"
	// Unauthenticated orchestrator probes.
	livenessPath  = "/livez"
	readinessPath = "/readyz"
	// HTTP errors path
	errorPath     = "/error"
	forbiddenPath = "/forbidden"
	// API checks path
	checksNoAuthPath = "/checks-no-auth"
	checksAuthPath   = "/checks-auth"
	// API prefix path
	apiPrefixPath = "/api"
	// API version path
	apiVersionPath = "/v1"
	// API login path
	apiLoginPath = "/login"
	apiMFAPath   = "/mfa"
	// API nodes path
	apiNodesPath = "/nodes"
	// API queries path
	apiQueriesPath = "/queries"
	// API saved queries path
	apiSavedQueriesPath = "/saved-queries"
	// API users path
	apiUsersPath = "/users"
	// API all queries path
	apiAllQueriesPath = "/all-queries"
	// API carves path
	apiCarvesPath = "/carves"
	// API platforms path
	apiPlatformsPath = "/platforms"
	// API environments path
	apiEnvironmentsPath = "/environments"
	// API tags path
	apiTagsPath = "/tags"
	// API settings path
	apiSettingsPath = "/settings"
	// API service config path
	apiServiceConfigPath = "/service-config"
	// API log sinks path
	apiLogSinksPath = "/log-sinks"
	apiAlertsPath   = "/alerts"
	// API Santa sync server management path
	apiSantaPath = "/santa"
	// SCIM path: token management, and the SCIM 2.0 base URL under /v2
	apiSCIMPath = "/scim"
	// API changes path
	apiChangesPath = "/changes"
	// API osquery extensions library path
	apiExtensionsPath = "/extensions"
	// API health / system status path
	apiHealthPath        = "/health"
	apiAuthProvidersPath = "/auth-providers"
	// API features path
	apiFeaturesPath = "/features"
	// API file explorer path
	apiFileExplorerPath = "/file-explorer"
	// API audit logs path
	apiAuditLogsPath = "/audit-logs"
	apiMCPPath       = "/mcp"
	// API logs path
	apiLogsPath = "/logs"
	// API stats path
	apiStatsPath = "/stats"
	// API osquery path
	apiOsqueryPath = "/osquery"
	// API auth methods / federated login path. Global (no
	// {env}) because OIDC on osctrl-api is a single, deployment-
	// wide identity surface; env scoping happens at the user-
	// permissions layer, not the auth layer.
	apiAuthPath = "/auth"
)

// Global variables
var (
	err                  error
	db                   *backend.DBManager
	redis                *cache.RedisManager
	apiUsers             *users.UserManager
	tagsmgr              *tags.TagManager
	settingsmgr          *settings.Settings
	envs                 *environments.EnvManager
	nodesmgr             *nodes.NodeManager
	queriesmgr           *queries.Queries
	consolemgr           *console.Manager
	fileexplorermgr      *fileexplorer.Manager
	filecarves           *carves.Carves
	handlersApi          *handlers.HandlersApi
	app                  *cli.Command
	flags                []cli.Flag
	serviceConfiguration config.APIConfiguration
	// FIXME this struct is temporary until we refactor to write settings to the DB
	flagParams    *config.ServiceParameters
	auditLog      *auditlog.AuditLogManager
	osqueryTables []types.OsqueryTable
	// tracingShutdown flushes the tracer provider on graceful shutdown.
	tracingShutdown func(context.Context) error
)

// Valid values for auth and logging in configuration
var validAuth = map[string]bool{
	config.AuthNone: true,
	config.AuthJWT:  true,
}

// Function to load the configuration from a single YAML file
func loadYAMLConfiguration(file string) (config.APIConfiguration, error) {
	var cfg config.APIConfiguration
	v := viper.New()
	// saml.forceAuthn defaults to true — same as the --saml-force-authn
	// flag. Without this the YAML path would silently land on false for
	// any config file that omits the key, which most operators read as
	// "logout didn't work" (the IdP silently re-auths from its own SSO
	// cookie). A zero-value bool can't distinguish "absent" from
	// "explicitly false", so the default has to live here.
	v.SetDefault("saml.forceAuthn", true)
	// Keep the tracing sample ratio useful when the section is enabled but the
	// optional ratio key is omitted. An explicit 0 still disables sampling.
	v.SetDefault("service.tracingSampleRatio", 0.1)
	// versionCheck defaults to true like --version-check; an omitted key must
	// not read as an explicit false.
	v.SetDefault("service.versionCheck", true)
	// Load file and read config
	v.SetConfigFile(file)
	v.SetConfigType(config.YAMLConfigType)
	if err := v.ReadInConfig(); err != nil {
		return cfg, err
	}
	// Unmarshal into struct
	if err := v.Unmarshal(&cfg); err != nil {
		return cfg, err
	}
	// Warn when the file predates (or postdates) the schema this binary
	// understands — usually new fields were added since the file was
	// written and are silently missing from it.
	if msg := config.ConfigVersionWarning(cfg.Version); msg != "" {
		log.Warn().Msg(msg)
	}
	// Check if values are valid
	if !validAuth[cfg.Service.Auth] {
		return cfg, fmt.Errorf("invalid auth method: '%s'", cfg.Service.Auth)
	}
	if _, err := config.ResolveVersionCheckURL(cfg.Service.VersionCheckURL); err != nil {
		return cfg, err
	}
	if cfg.RateLimits != nil {
		if err := config.ValidateRateLimits(*cfg.RateLimits, "login", "preAuth", "serviceConfigApply"); err != nil {
			return cfg, err
		}
	}
	// No errors!
	return cfg, nil
}

// Initialization code
func init() {
	// Initialize default flagParams
	flagParams = &config.ServiceParameters{
		Service: &config.YAMLConfigurationService{},
		DB:      &config.YAMLConfigurationDB{},
		Redis:   &config.YAMLConfigurationRedis{},
		JWT:     &config.YAMLConfigurationJWT{},
		OIDC:    &config.YAMLConfigurationOIDC{},
		SAML:    &config.YAMLConfigurationSAML{},
		MCP:     &config.YAMLConfigurationMCP{},
		TLS:     &config.YAMLConfigurationTLS{},
		Osquery: &config.YAMLConfigurationOsquery{},
		Metrics: &config.YAMLConfigurationMetrics{},
		Logger: &config.YAMLConfigurationLogger{
			DB:       &config.YAMLConfigurationDB{},
			S3:       &config.S3Logger{},
			Graylog:  &config.GraylogLogger{},
			Elastic:  &config.ElasticLogger{},
			Splunk:   &config.SplunkLogger{},
			Logstash: &config.LogstashLogger{},
			Kinesis:  &config.KinesisLogger{},
			Kafka:    &config.KafkaLogger{},
			Local:    &config.LocalLogger{},
		},
		Carver: &config.YAMLConfigurationCarver{
			S3:    &config.S3Carver{},
			Local: &config.LocalCarver{},
		},
		Debug:      &config.YAMLConfigurationDebug{},
		RateLimits: config.DefaultRateLimitsPtr(),
	}
	// Initialize CLI flags using the config package
	flags = config.InitAPIFlags(flagParams)
}

// Retrieve latest release information and compare, unless --version-check is off
func checkLatestRelease(enabled bool, url string) {
	if !enabled {
		log.Info().Msg("Version check disabled (--version-check=false)")
		return
	}
	log.Info().Msg("Checking for the latest release...")
	latest, err := version.RetrieveVersionData(url)
	if err != nil {
		log.Err(err).Msg("Error retrieving latest release information")
		return
	}
	if version.CheckSuggestedRelease(latest.SuggestedRelease) {
		log.Info().Msgf("%s (%s) is up to date with the suggested release (%s), latest %s", serviceName, buildVersion, latest.SuggestedRelease, latest.LatestRelease)
	} else {
		log.Info().Msgf("Please upgrade %s to at least %s. Latest version available: %s (current: %s)", serviceName, latest.SuggestedRelease, latest.LatestRelease, buildVersion)
		log.Info().Msgf("Release notes: %s", latest.MoreInformation)
	}
}

// guardAuthMode refuses to start the API with --auth=none unless the operator
// explicitly opts in via OSCTRL_INSECURE_NO_AUTH=1. When the opt-in is set,
// every 60s a loud warning is logged so the deployment cannot drift into
// "auth-off forever" without anyone noticing.
//
// The warning goroutine watches the supplied context so a future graceful
// shutdown path can cancel it cleanly. Today the API has no shutdown signal
// handling so the context never fires — that's acceptable; we get the
// no-leak property for free when shutdown is added.
func guardAuthMode(ctx context.Context, auth string) {
	if auth != config.AuthNone {
		return
	}
	if os.Getenv("OSCTRL_INSECURE_NO_AUTH") != "1" {
		log.Fatal().Msg("auth=none is disabled by default. Set OSCTRL_INSECURE_NO_AUTH=1 to opt in for local development only — every request will be served as super-admin")
	}
	go func() {
		log.Warn().Msg("INSECURE: osctrl-api running with auth=none — every request is served as super-admin. DO NOT use in production")
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				log.Warn().Msg("INSECURE: osctrl-api running with auth=none — every request is served as super-admin. DO NOT use in production")
			}
		}
	}()
}

// Go go!
func osctrlAPIService() {
	// Refuse to run unauthenticated unless the operator explicitly opts in.
	guardAuthMode(context.Background(), flagParams.Service.Auth)
	// Configure forwarding-header trust. Empty (default) means utils.GetIP
	// ignores X-Forwarded-For / X-Real-IP and always uses RemoteAddr, so
	// an internet attacker can't spoof IPs to defeat rate-limits or
	// poison the audit log.
	if tp := strings.TrimSpace(flagParams.Service.TrustedProxies); tp != "" {
		utils.SetTrustedProxies(strings.Split(tp, ","))
		log.Info().Msgf("Trusting forwarding headers from: %s", tp)
	}
	// Public URL prefix. The reverse proxy strips it, so routes stay unprefixed.
	bp, err := config.NormalizeBasePath(flagParams.Service.BasePath)
	if err != nil {
		log.Fatal().Err(err).Msg("Invalid --base-path")
	}
	basePath = bp
	// ////////////////////////////// Tracing
	if flagParams.Service.TracingEnabled {
		shutdown, terr := tracing.Setup(context.Background(), tracing.Config{
			Enabled:        true,
			Endpoint:       flagParams.Service.TracingEndpoint,
			Insecure:       flagParams.Service.TracingInsecure,
			SampleRatio:    flagParams.Service.TracingSampleRatio,
			ServiceName:    serviceName,
			ServiceVersion: buildVersion,
			Environment:    flagParams.Service.Host,
		})
		if terr != nil {
			log.Fatal().Err(terr).Msg("Failed to initialize tracing")
		}
		tracingShutdown = shutdown
		log.Info().Msg("OpenTelemetry tracing enabled")
	}
	// ////////////////////////////// Backend
	log.Info().Msg("Initializing backend...")
	for {
		db, err = backend.CreateDBManager(flagParams.DB)
		if db != nil {
			log.Info().Msg("Connection to backend successful!")
			break
		}
		if err != nil {
			log.Err(err).Msg("Failed to connect to backend")
			if flagParams.DB.ConnRetry == 0 {
				log.Fatal().Msg("Connection to backend failed and no retry was set")
			}
		}
		log.Info().Msgf("Backend NOT ready! Retrying in %d seconds...\n", flagParams.DB.ConnRetry)
		time.Sleep(time.Duration(flagParams.DB.ConnRetry) * time.Second)
	}
	allmigrations.Register(flagParams)
	if err := migrations.Run(db.Conn); err != nil {
		log.Fatal().Err(err).Msg("Failed to run database migrations")
	}
	schema.MarkMigrated(db.Conn)
	if db.Read != nil && db.Read != db.Conn {
		schema.MarkMigrated(db.Read)
	}
	tracing.InstrumentDB(db.Conn)
	if db.Read != nil && db.Read != db.Conn {
		tracing.InstrumentDB(db.Read)
	}
	// ////////////////////////////// Cache
	log.Info().Msg("Initializing cache...")
	for {
		redis, err = cache.CreateRedisManager(*flagParams.Redis)
		if redis != nil {
			log.Info().Msg("Connection to cache successful!")
			break
		}
		if err != nil {
			if errors.Is(err, cache.ErrInvalidConfig) {
				log.Fatal().Err(err).Msg("Cannot connect to cache")
			}
			log.Err(err).Msg("Failed to connect to cache")
			if flagParams.Redis.ConnRetry == 0 {
				log.Fatal().Msg("Connection to cache failed and no retry was set")
			}
		}
		log.Info().Msgf("Cache NOT ready! Retrying in %d seconds...\n", flagParams.Redis.ConnRetry)
		time.Sleep(time.Duration(flagParams.Redis.ConnRetry) * time.Second)
	}
	tracing.InstrumentRedis(redis.Client)
	log.Info().Msg("Initialize users")
	apiUsers = users.CreateUserManager(db.Conn).WithJWT(flagParams.JWT)
	log.Info().Msg("Initialize tags")
	tagsmgr = tags.CreateTagManager(db.Conn)
	geoIPResolver, err := geoip.New(flagParams.Service.GeoIPDBPath)
	if err != nil {
		log.Warn().Err(err).Msg("GeoIP resolver not loaded, country codes will be empty")
		geoIPResolver = nil
	}

	log.Info().Msg("Initialize environment")
	envs = environments.CreateEnvironment(db.Conn)
	envCache := environments.NewRedisEnvCache(*envs, redis.Client)
	log.Info().Msg("Environment cache wired to Redis")
	// DB health monitor: when enabled, pings the DB on a fixed
	// interval and switches EnvCache into stale-serve mode after N
	// consecutive failures, so the API keeps responding to read-only
	// env lookups (used by handlers that hit EnvCache) during a DB
	// outage. Writes still require the DB and will fail. See
	// pkg/backend/health.go.
	var dbHealth *backend.DBHealth
	if flagParams.Service.DBHealthCheck {
		interval := time.Duration(flagParams.Service.DBHealthInterval) * time.Second
		threshold := uint32(flagParams.Service.DBHealthThreshold)
		dbHealth = backend.NewDBHealth(db, interval, threshold)
		dbHealth.Start()
		envCache.SetDBHealth(dbHealth)
		log.Info().
			Dur("interval", interval).
			Uint32("threshold", threshold).
			Msg("DB health monitor enabled — EnvCache will stale-serve on DB outage")
	}
	// Security & compliance posture system (disabled by default)
	var posturemgr *posture.PostureManager
	if flagParams.Service.PostureEnabled {
		posturemgr = posture.NewPostureManager(db.Conn)
		log.Info().Msg("Posture system enabled")
	} else {
		log.Info().Msg("Posture system disabled (enable with --posture-enabled)")
	}
	// Alerting subsystem (disabled by default). When disabled the
	// alert tables are not created and the alert API routes are not
	// registered.
	var alertsMgr *alerts.Manager
	if flagParams.Service.AlertsEnabled {
		alertsMgr = alerts.NewManager(db.Conn)
		log.Info().Msg("Alerting system enabled")
	} else {
		log.Info().Msg("Alerting system disabled (enable with --alerts-enabled)")
	}
	// Health / system status subsystem (disabled by default). When
	// disabled the service_status table is not created and the health
	// API routes are not registered.
	var healthMgr *health.Manager
	var healthVersions *health.VersionCache
	if flagParams.Service.HealthEnabled {
		healthMgr = health.NewManager(db.Conn)
		healthVersions = health.NewVersionCache(buildVersion)
		log.Info().Msg("Health system enabled")
	} else {
		log.Info().Msg("Health system disabled (enable with --health-enabled)")
	}
	// Initialize settings
	// Multi-factor authentication for password logins. The manager owns its
	// tables and is always available; WebAuthn additionally needs a relying
	// party id and origin, and stays nil (TOTP-only) when neither the
	// config nor the service host provides one.
	mfamgr := mfa.NewManager(db.Conn)
	var webAuthn *mfa.WebAuthn
	rpID := flagParams.Service.MFARPID
	if rpID == "" {
		rpID = flagParams.Service.Host
	}
	origins := splitAndTrim(flagParams.Service.MFAOrigins)
	if len(origins) == 0 && rpID != "" {
		origins = []string{"https://" + rpID}
	}
	if rpID != "" && len(origins) > 0 {
		webAuthn, err = mfa.NewWebAuthn(mfamgr, rpID, mfaIssuerName(flagParams), origins)
		if err != nil {
			log.Err(err).Msg("WebAuthn disabled — passkeys and security keys will not be offered")
			webAuthn = nil
		} else {
			log.Info().Str("rpid", rpID).Strs("origins", origins).Msg("WebAuthn enabled")
		}
	} else {
		log.Warn().Msg("WebAuthn disabled — set --host or --mfa-rpid to enable passkeys and security keys")
	}
	if flagParams.Service.MFARequired {
		log.Info().Msg("Multi-factor authentication is required for password logins")
	}
	log.Info().Msg("Initialize settings")
	settingsmgr = settings.NewSettings(db.Conn)
	log.Info().Msg("Initialize nodes")
	nodesmgr = nodes.CreateNodes(db.Conn)
	// Shared node_key cache: deletes and re-enrollments revoke a key in
	// every osctrl-api and osctrl-tls process at once.
	nodesmgr.UseRedisCache(redis.Client)
	nodeConfigMgr, err := nodeconfig.NewManager(db.Conn, redis.Client)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize node configuration overrides")
	}
	nodeFlagsMgr, err := nodeconfig.NewFlagsManager(db.Conn, redis.Client)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize node flags overrides")
	}
	extensionsMgr, err := extensions.NewManager(db.Conn)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize osquery extensions")
	}
	osqueryVersionsMgr, err := osqueryversions.NewManager(db.Conn)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize osquery versions")
	}
	log.Info().Msg("Initialize queries")
	queriesmgr = queries.CreateQueries(db.Conn)
	queriesmgr.Cache = queries.NewQueryDispatchCache(redis.Client, 0)
	log.Info().Msg("Initialize console")
	consolemgr = console.NewManager(db.Conn, queriesmgr)
	sessionHints := cache.NewSessionHints(redis.Client)
	consolemgr.SessionHints = sessionHints
	log.Info().Msg("Initialize file explorer")
	fileexplorermgr = fileexplorer.NewManager(db.Conn, queriesmgr)
	fileexplorermgr.SessionHints = sessionHints
	// Construct the log reader. When the TLS logger ships logs to S3 the
	// osquery_*_data tables are empty, so the API/console/file-explorer
	// read logs back from S3 instead. For every other logger the data
	// lives in the DB and the legacy GORM-backed reader is used.
	var logReader logging.LogReader
	if flagParams.Logger != nil && flagParams.Logger.Type == config.LoggingS3 && flagParams.Logger.S3 != nil {
		log.Info().Msg("Logger is S3 — initializing S3-backed log reader")
		s3Logger, err := logging.CreateLoggerS3(flagParams.Logger.S3)
		if err != nil {
			log.Fatal().Err(err).Msg("Error initializing S3 log reader")
		}
		logReader = logging.NewS3LogReader(s3Logger.Client, s3Logger.S3Config.Bucket)
	} else {
		logReader = logging.NewDBLogReader(db.Conn)
	}
	consolemgr.SetLogReader(logReader)
	fileexplorermgr.SetLogReader(logReader)
	log.Info().Msg("Loading service settings")
	if err := loadingSettings(settingsmgr, flagParams); err != nil {
		log.Fatal().Msgf("Error loading settings - %v", err)
	}
	log.Info().Msg("Seeding service config from YAML")
	serviceConfigMgr := serviceconfig.NewServiceConfigManager(db.Conn)
	serviceCommandMgr := servicecommands.NewManager(db.Conn)
	// Log sinks manager shares the service-config feature gate: when
	// serviceConfigEnabled is false the routes are not registered and
	// the SPA hides the section. The manager is still constructed so
	// the table is migrated; rows can be edited directly in the DB or
	// YAML and picked up on the next osctrl-tls boot/reload.
	logSinksMgr := logsinks.NewLogSinksManager(db.Conn)
	// Auth providers manager — shares the service-config feature gate.
	authProvidersMgr := authproviders.NewAuthProviderManager(db.Conn)
	if err := authProvidersMgr.Seed(flagParams); err != nil {
		log.Fatal().Err(err).Msg("Error seeding auth providers")
	}
	// Build live providers from the DB. Fail-fast if an enabled
	// provider's IdP is unreachable — same posture as the old
	// InitOIDC/InitSAML calls.
	var authProviderRegistry *handlers.AuthProviderRegistry
	providerEntries, err := authProvidersMgr.BuildProviders(context.Background())
	if err != nil {
		log.Fatal().Err(err).Msg("Error building auth providers from DB")
	}
	authProviderRegistry = handlers.NewAuthProviderRegistry(providerEntries)
	if err := serviceConfigMgr.Seed(config.ServiceAPI, flagParams, settings.NoEnvironmentID); err != nil {
		log.Fatal().Msgf("Error seeding service config - %v", err)
	}
	log.Info().Msg("Resolving service config from DB")
	if err := serviceConfigMgr.Resolve(config.ServiceAPI, flagParams, settings.NoEnvironmentID); err != nil {
		log.Fatal().Msgf("Error resolving service config - %v", err)
	}
	// The version checks start here so database overrides apply to them. The
	// URL is resolved again because an override may be empty.
	flagParams.Service.VersionCheckURL, err = config.ResolveVersionCheckURL(flagParams.Service.VersionCheckURL)
	if err != nil {
		log.Fatal().Err(err).Msg("Error in the stored service config")
	}
	go checkLatestRelease(flagParams.Service.VersionCheck, flagParams.Service.VersionCheckURL)
	// Fill the health page's version cache now, then daily. This is an external
	// HTTP call, so reading the status must never trigger it. With
	// --version-check=false the page reports the check as not run.
	var versionCheckURL string // empty when the check is off
	if healthVersions != nil && flagParams.Service.VersionCheck {
		versionCheckURL = flagParams.Service.VersionCheckURL
		go func() {
			if err := healthVersions.Refresh(versionCheckURL); err != nil {
				log.Err(err).Msg("error retrieving version data for health")
			}
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				if err := healthVersions.Refresh(versionCheckURL); err != nil {
					log.Err(err).Msg("error refreshing version data for health")
				}
			}
		}()
	}
	// Carves are built from the resolved config so DB overrides apply.
	log.Info().Msg("Initialize carves")
	filecarves, err = carves.CreateFileCarvesFromConfig(db.Conn, flagParams.Carver)
	if err != nil {
		log.Fatal().Msgf("Error initializing carver - %v", err)
	}
	// Report whether this process can write its own config file. Only this
	// process can know — osctrl-tls runs elsewhere and reports its own.
	if err := serviceConfigMgr.ReportFile(config.ServiceAPI, flagParams.ConfigFilePath()); err != nil {
		log.Err(err).Msg("Error reporting service config file status")
	}
	// Resolve the per-feature enabled flags. They default to true
	// when nil (backwards compat: service-config-enabled controls
	// the master gate, and each sub-feature can be independently
	// disabled by setting its flag to false).
	logSinksEnabled := true
	if flagParams.Service.LogSinksEnabled != nil {
		logSinksEnabled = *flagParams.Service.LogSinksEnabled
	}
	authProvidersEnabled := true
	if flagParams.Service.AuthProvidersEnabled != nil {
		authProvidersEnabled = *flagParams.Service.AuthProvidersEnabled
	}
	if !flagParams.Service.ServiceConfigEnabled {
		log.Info().Msg("Service config API is disabled (enable with --service-config-enabled) — sections are still seeded and resolved, change the service_config rows or the YAML file directly")
	}
	if !logSinksEnabled {
		log.Info().Msg("Log sinks API is disabled (enable with --log-sinks-enabled) — rows can still be changed directly in the database")
	}
	if !authProvidersEnabled {
		log.Info().Msg("Auth providers API is disabled (enable with --auth-providers-enabled) — rows can still be changed directly in the database")
	}
	if flagParams.RateLimits == nil {
		flagParams.RateLimits = config.DefaultRateLimitsPtr()
	}
	if err := config.ValidateRateLimits(*flagParams.RateLimits, "login", "preAuth", "serviceConfigApply"); err != nil {
		log.Fatal().Msgf("Invalid rate limit configuration - %v", err)
	}
	// Initialize audit log manager
	if flagParams.Service.AuditLog {
		log.Info().Msg("Initialize audit log")
	}
	auditLog, err = auditlog.CreateAuditLogManager(db.Conn, serviceName, flagParams.Service.AuditLog)
	if err != nil {
		log.Fatal().Msgf("Error initializing audit log manager - %v", err)
	}
	// Read replica: only the reads that explicitly call Replica() use it.
	if db.Read != db.Conn {
		nodesmgr.ReadDB = db.Read
		queriesmgr.ReadDB = db.Read
		auditLog.ReadDB = db.Read
		filecarves.ReadDB = db.Read
		if posturemgr != nil {
			posturemgr.ReadDB = db.Read
		}
		log.Info().Msg("Read replica enabled for dashboard, node, audit, posture and vulnerability reads")
	}
	// Background workers are stopped explicitly in every exit branch of the
	// final select, not deferred: a deferred stop would be skipped by any
	// log.Fatal in between anyway.
	auditRetentionCtx, stopAuditRetention := context.WithCancel(context.Background())
	go auditLog.RunRetention(auditRetentionCtx, settingsmgr.AuditLogRetentionDays)
	// Baseline drift detection (disabled by default). When off no tables
	// exist and its routes are not registered.
	var baselinesMgr *baselines.Manager
	if flagParams.Service.BaselineEnabled {
		baselinesMgr = baselines.NewManager(db.Conn)
		log.Info().Msg("Baseline drift detection enabled")
	}
	// Vulnerability monitoring (disabled by default). When off no worker
	// runs, nothing is downloaded and no tables are created.
	var vulnReader *vulns.Reader
	var vulnWorker *vulns.Worker
	if flagParams.Service.VulnEnabled {
		syncInterval := time.Duration(flagParams.Service.VulnSyncHours) * time.Hour
		worker, err := vulns.NewWorker(db.Conn, vulns.Config{
			OSVURL:       flagParams.Service.VulnOSVURL,
			KEVURL:       flagParams.Service.VulnKEVURL,
			Ecosystems:   vulns.ParseEcosystems(flagParams.Service.VulnEcosystems),
			SyncInterval: syncInterval,
			Retention:    time.Duration(flagParams.Service.VulnRetentionDays) * 24 * time.Hour,
			MaxDownload:  int64(flagParams.Service.VulnMaxDownloadMB) << 20,
			NVDEnabled:   flagParams.Service.VulnNVDEnabled,
			NVDURL:       flagParams.Service.VulnNVDURL,
			NVDAPIKey:    flagParams.Service.VulnNVDAPIKey,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize vulnerability monitoring")
		}
		vulnWorker = worker
		vulnReader = vulns.NewReader(db.Conn, syncInterval)
		if db.Read != db.Conn {
			vulnReader.ReadDB = db.Read
		}
		log.Info().Msg("Vulnerability monitoring enabled")
	} else {
		log.Info().Msg("Vulnerability monitoring disabled (enable with --vuln-enabled)")
	}
	// Changes held for a second admin's approval (Santa is the first user).
	changesMgr, err := changes.NewManager(db.Conn)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize change approval")
	}
	// Santa sync server management (disabled by default); no tables otherwise.
	var santaMgr *santa.Manager
	if flagParams.Service.SantaEnabled {
		santaMgr, err = santa.NewManager(db.Conn)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize Santa")
		}
		// The report index, built in the background like the other secondary indexes.
		dbutil.BuildIndexes(db.Conn, santa.Indexes()...)
		santaMgr.Risk = santaRiskEngine(flagParams.Service)
		log.Info().Msg("Santa enabled")
	}
	// SCIM provisioning of SSO accounts (off until a superuser makes a token).
	scimMgr, err := scim.NewManager(db.Conn)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize SCIM")
	}
	// Vulnerability findings count toward the posture risk score when both
	// features are on (posture.EvidenceSource).
	if posturemgr != nil && vulnReader != nil {
		posturemgr.Evidence = vulnReader
		posturemgr.ReadEvidence = vulnReader.Replica()
	}
	vulnCtx, stopVulns := context.WithCancel(context.Background())
	if vulnWorker != nil {
		go vulnWorker.Run(vulnCtx)
	}
	// Daily retention for completed carves, Santa events, completed query
	// metadata, and inactive console/file-explorer sessions. The worker is
	// always started; each manager is optional, so disabled features simply
	// contribute nothing.
	dataRetentionCtx, stopDataRetention := context.WithCancel(context.Background())
	go watchDataRetention(dataRetentionCtx.Done(), settingsmgr, santaMgr, changesMgr, queriesmgr, filecarves, consolemgr, fileexplorermgr)
	// Secondary indexes for the hot read paths, beyond the struct tags. Built
	// in the background, so a large table does not hold up startup; osctrl-api
	// and osctrl-tls both run this and are safe to race.
	dbutil.BuildIndexes(db.Conn, slices.Concat(
		nodes.Indexes(), queries.Indexes(), auditlog.Indexes(), carves.Indexes(), tags.Indexes())...)
	// Load osquery tables schema (best-effort; an empty slice is fine if the file doesn't exist)
	if flagParams.Osquery.TablesFile != "" {
		log.Info().Msgf("Loading osquery tables from %s", flagParams.Osquery.TablesFile)
		osqueryTables, err = osquery.LoadTables(flagParams.Osquery.TablesFile)
		if err != nil {
			log.Warn().Msgf("Failed to load osquery tables: %v", err)
			osqueryTables = []types.OsqueryTable{}
		}
	}
	// Initialize Admin handlers before router
	log.Info().Msg("Initializing handlers")
	// Initialize the global OIDC provider BEFORE constructing the
	// handlers struct. We need to fail fast if --oidc-enabled is set
	// but discovery fails — running an SPA login page that links to a
	// broken IdP route is worse than refusing to start.
	if flagParams.OIDC != nil && flagParams.OIDC.Enabled {
		log.Info().Msg("OIDC enabled — discovering provider")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := handlers.InitOIDC(ctx, *flagParams.OIDC); err != nil {
			cancel()
			log.Fatal().Err(err).Msg("Can not initialize OIDC")
		}
		cancel()
	}
	// Same fail-fast posture for SAML — refuse to start if metadata
	// fetch fails so we never serve an SPA login button that links
	// to a broken /auth/saml/login route.
	if flagParams.SAML != nil && flagParams.SAML.Enabled {
		log.Info().Msg("SAML enabled — fetching IdP metadata")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := handlers.InitSAML(ctx, *flagParams.SAML, flagParams.SAML.EntityID, flagParams.SAML.ACSURL); err != nil {
			cancel()
			log.Fatal().Err(err).Msg("Can not initialize SAML")
		}
		cancel()
	}

	// Restart channel for the service-config apply endpoint. When the
	// operator clicks "Apply & Restart", the handler signals this channel
	// and the main goroutine shuts down gracefully so the process manager
	// restarts the service with the DB-edited config.
	restartCh := make(chan struct{}, 1)

	// Persisting this service's config file happens in this process — the
	// YAML loader lives here, and no other service can reach the file.
	persistConfig := func() error {
		path := flagParams.ConfigFilePath()
		loaded, err := loadYAMLConfiguration(path)
		if err != nil {
			return fmt.Errorf("reload %s: %w", path, err)
		}
		return serviceConfigMgr.PersistToFile(config.ServiceAPI, path, loadedYAMLToServiceParams(loaded, path), settings.NoEnvironmentID)
	}

	var eventBus *events.Bus
	if flagParams.Service.EventsEnabled {
		eventBus, err = events.New(redis.Client, flagParams.Service.EventsNamespace, true)
		if err != nil {
			log.Fatal().Err(err).Msg("invalid events configuration")
		}
		queriesmgr.Events = eventBus
		filecarves.Events = eventBus
		if alertsMgr != nil {
			alertsMgr.Events = eventBus
		}
		serviceCommandMgr.Events = eventBus
	}

	handlersApi = handlers.CreateHandlersApi(
		handlers.WithDB(db.Conn),
		handlers.WithLogReader(logReader),
		handlers.WithEnvs(envs),
		handlers.WithEnvCache(envCache),
		handlers.WithUsers(apiUsers),
		handlers.WithTags(tagsmgr),
		handlers.WithNodes(nodesmgr),
		handlers.WithNodeConfig(nodeConfigMgr),
		handlers.WithFlagsOverrides(nodeFlagsMgr),
		handlers.WithExtensions(extensionsMgr),
		handlers.WithOsqueryVersions(osqueryVersionsMgr),
		handlers.WithQueries(queriesmgr),
		handlers.WithConsole(consolemgr),
		handlers.WithFileExplorer(fileexplorermgr),
		handlers.WithCarves(filecarves),
		handlers.WithSettings(settingsmgr),
		handlers.WithServiceConfig(serviceConfigMgr),
		handlers.WithLogSinks(logSinksMgr),
		handlers.WithAlerts(alertsMgr),
		handlers.WithHealth(healthMgr),
		handlers.WithHealthVersions(healthVersions),
		handlers.WithVersionCheck(versionCheckURL),
		handlers.WithStartedAt(time.Now()),
		handlers.WithRedis(redis),
		handlers.WithAuthProviders(authProviderRegistry, authProvidersMgr),
		handlers.WithServiceConfigEnabled(flagParams.Service.ServiceConfigEnabled),
		handlers.WithLogSinksEnabled(logSinksEnabled),
		handlers.WithAuthProvidersEnabled(authProvidersEnabled),
		handlers.WithServiceCommands(serviceCommandMgr),
		handlers.WithConfigPersist(persistConfig),
		handlers.WithActivityReader(activity.NewRedisStore(redis.Client, activity.DefaultPrefix, activity.DefaultRetentionDays, 8*24*time.Hour)),
		handlers.WithGeoIP(geoIPResolver),
		handlers.WithPosture(posturemgr),
		handlers.WithPostureEnabled(flagParams.Service.PostureEnabled),
		handlers.WithVulns(vulnReader),
		handlers.WithBaselines(baselinesMgr),
		handlers.WithSanta(santaMgr),
		handlers.WithChanges(changesMgr),
		handlers.WithSCIM(scimMgr),
		handlers.WithSantaNotifier(alertsMgr),
		handlers.WithMFA(mfamgr, webAuthn, flagParams.Service.MFARequired, mfaIssuerName(flagParams)),
		handlers.WithVersion(buildVersion),
		handlers.WithName(serviceName),
		handlers.WithAuditLog(auditLog),
		handlers.WithDebugHTTP(flagParams.Debug),
		handlers.WithOsqueryTables(osqueryTables),
		handlers.WithOsqueryValues(*flagParams.Osquery),
		handlers.WithJWTSecret([]byte(flagParams.JWT.JWTSecret)),
		handlers.WithBasePath(basePath),
		handlers.WithOIDC(flagParams.OIDC != nil && flagParams.OIDC.Enabled),
		handlers.WithSAML(flagParams.SAML != nil && flagParams.SAML.Enabled),
		handlers.WithDBHealth(dbHealth), // nil when DB health monitor disabled
		handlers.WithRestartCh(restartCh),
	)

	if eventBus != nil {
		handlersApi.Events = eventBus
	}
	handlersApi.EventsAuthenticate = func(r *http.Request) bool {
		return eventSessionValid(r, flagParams.Service.Auth, flagParams.JWT.JWTSecret)
	}
	if santaMgr != nil {
		// Temporary MONITOR overrides stop applying at expiry on their own; this
		// removes them, writes the expiry to the audit log and tells the requester
		// within a minute.
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				gone, err := santaMgr.ExpireModeOverrides(time.Now())
				if err != nil {
					log.Err(err).Msg("error expiring santa mode overrides")
				}
				for _, o := range gone {
					auditLog.EnvAction(o.CreatedBy, "santa: temporary MONITOR expired machine="+o.ScopeValue, "", o.EnvironmentID)
					handlersApi.SantaMonitorEnded(o)
				}
				select {
				case <-vulnCtx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}

	// Archive nodes that stopped checking in, where an environment asks for it.
	go func() {
		for {
			handlersApi.AutoArchiveNodes(dataRetentionCtx)
			select {
			case <-dataRetentionCtx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()

	// ///////////////////////// API
	log.Info().Msg("Initializing router")
	// Create router for API endpoint
	muxAPI := http.NewServeMux()
	registerRoutes(muxAPI, handlersApi, flagParams, eventBus, alertsMgr, logSinksEnabled, authProvidersEnabled, auditLog)
	var apiHandler http.Handler = muxAPI
	if flagParams.Metrics != nil && flagParams.Metrics.Enabled {
		startAPIMetrics(flagParams, db)
		apiHandler = httpmetrics.Middleware(apiHandler)
	}
	if tracing.Enabled() {
		apiHandler = tracing.HTTPMiddleware(apiHandler)
	}
	// Launch listeners for API server. The server runs in a goroutine so
	// the main goroutine can wait on the restart channel and trigger a
	// graceful shutdown when the operator applies config changes.
	serviceListener := flagParams.Service.Listener + ":" + strconv.Itoa(flagParams.Service.Port)
	tlsTermination := flagParams.TLS != nil && flagParams.TLS.Termination
	srv := &http.Server{
		Addr:    serviceListener,
		Handler: apiHandler,
	}
	if tlsTermination {
		srv.TLSConfig = &tls.Config{
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
		}
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler), 0)
	}
	serverErr := make(chan error, 1)
	go func() {
		log.Info().Msgf("%s v%s - HTTP%s listening %s", serviceName, buildVersion,
			map[bool]string{true: "S", false: ""}[tlsTermination], serviceListener)
		log.Info().Msgf("%s - commit=%s - build date=%s", serviceName, buildCommit, buildDate)
		if tlsTermination {
			serverErr <- srv.ListenAndServeTLS(flagParams.TLS.CertificateFile, flagParams.TLS.KeyFile)
		} else {
			serverErr <- srv.ListenAndServe()
		}
	}()
	// Stop live streams before draining on process shutdown or restart.
	shutdownSignals := make(chan os.Signal, 1)
	signal.Notify(shutdownSignals, syscall.SIGINT, syscall.SIGTERM)
	// Wait for either a server error or a restart signal.
	select {
	case err := <-serverErr:
		stopAuditRetention()
		stopVulns()
		stopDataRetention()
		stopTracing()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			if eventBus != nil {
				eventBus.Close()
			}
			log.Fatal().Msgf("ListenAndServe: %v", err)
		}
	case <-shutdownSignals:
		stopAuditRetention()
		stopVulns()
		stopDataRetention()
		stopTracing()
		if eventBus != nil {
			eventBus.Close()
		}
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), restartDrainTimeout)
		if err := srv.Shutdown(drainCtx); err != nil {
			log.Err(err).Msg("error draining HTTP server")
		}
		cancelDrain()
	case <-restartCh:
		stopAuditRetention()
		stopVulns()
		stopDataRetention()
		stopTracing()
		if eventBus != nil {
			eventBus.Close()
		}
		log.Info().Msg("Service config apply triggered — draining requests before restart")
		// Drain first. Exiting straight off the signal raced the apply
		// handler's own 202: the handler had written the response but the
		// server had not flushed it, so the operator's client could see an
		// aborted request while the process was already gone.
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), restartDrainTimeout)
		if err := srv.Shutdown(drainCtx); err != nil {
			log.Err(err).Msg("error draining HTTP server before restart")
		}
		cancelDrain()
		log.Info().Msg("Drained — exiting for restart")
		// Exit with code 1 so process managers (systemd, docker, k8s) and
		// dev tools like air restart the process. A clean exit (0) is not
		// restarted by air (the dev hot-reload tool), which treats exit 0
		// as "done, no restart needed." Using exit 1 ensures restart in
		// both dev (air) and production (systemd/k8s) environments.
		os.Exit(1)
	}
}

// stopTracing flushes pending spans on shutdown. The tracer provider is
// idempotent, so calling this from more than one shutdown path is safe.
func stopTracing() {
	if tracingShutdown != nil {
		_ = tracingShutdown(context.Background())
	}
}

// newRateLimiter uses the shared Redis limiter when the cache is initialized.
// Route tests build the mux without Redis, so the fallback must be explicit.
func newRateLimiter(cfg config.YAMLConfigurationRateLimit) *ratelimit.Limiter {
	if redis != nil {
		return ratelimit.NewFromConfigWithRedis(cfg, redis.Client)
	}
	return ratelimit.NewFromConfig(cfg)
}

// registerRoutes registers every osctrl-api route on muxAPI. It is split out of
// osctrlAPIService so tests can build the complete production route set: Go's
// ServeMux panics at registration when two patterns conflict, which would
// otherwise only surface when the service starts.
func registerRoutes(muxAPI *http.ServeMux, handlersApi *handlers.HandlersApi, flagParams *config.ServiceParameters, eventBus *events.Bus, alertsMgr *alerts.Manager, logSinksEnabled, authProvidersEnabled bool, auditLog mcpAuditLog) {
	if eventBus != nil {
		muxAPI.Handle("GET /api/v1/events", handlerAuthCheck(http.HandlerFunc(handlersApi.EventsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	// API: root
	muxAPI.HandleFunc("GET /", handlersApi.RootHandler)
	// API: testing
	muxAPI.HandleFunc("GET "+healthPath, handlersApi.HealthHandler)
	// Orchestrator probes are intentionally unauthenticated and always
	// registered, independent of the optional health dashboard feature.
	muxAPI.HandleFunc("GET "+livenessPath, handlersApi.LivezHandler)
	muxAPI.HandleFunc("GET "+readinessPath, handlersApi.ReadyzHandler)
	// API: error
	muxAPI.HandleFunc("GET "+errorPath, handlersApi.ErrorHandler)
	// API: forbidden
	muxAPI.HandleFunc("GET "+forbiddenPath, handlersApi.ForbiddenHandler)
	// API: check status
	muxAPI.HandleFunc("GET "+_apiPath(checksNoAuthPath), handlersApi.CheckHandlerNoAuth)

	// ///////////////////////// UNAUTHENTICATED
	// Login is the only password-acceptance surface on the API. By default
	// it is capped to 10 attempts per client per minute and 429s the rest.
	// A client is an IPv4 address or an IPv6 /64: one IPv6 host can use any
	// address in its /64, so a per-address cap would not stop guessing.
	// Rejections are audit-logged inside the LoginHandler / RateLimit
	// middleware so SoC tooling sees the spray.
	//
	loginLimiter := newRateLimiter(flagParams.RateLimits.Login)
	loginRateLimit := loginLimiter.HTTPMiddleware(ratelimit.KeyByNetwork, func(r *http.Request, key string) {
		handlersApi.AuditLog.FailedLogin("", utils.GetIP(r), "rate limit exceeded")
	})
	muxAPI.Handle("POST "+_apiPath(apiLoginPath)+"/{env}", loginRateLimit(http.HandlerFunc(handlersApi.LoginHandler)))
	muxAPI.Handle("POST "+_apiPath(apiLoginPath), loginRateLimit(http.HandlerFunc(handlersApi.LoginHandler)))
	// Second factor. Same rate limiter as the password step: an attacker
	// who has the password must not get unlimited guesses at a 6-digit code.
	muxAPI.Handle("POST "+_apiPath(apiLoginPath)+"/mfa", loginRateLimit(http.HandlerFunc(handlersApi.LoginMFAHandler)))
	muxAPI.Handle("POST "+_apiPath(apiLoginPath)+"/mfa/webauthn/begin", loginRateLimit(http.HandlerFunc(handlersApi.LoginMFAWebAuthnBeginHandler)))
	muxAPI.Handle("POST "+_apiPath(apiLoginPath)+"/mfa/webauthn/finish", loginRateLimit(http.HandlerFunc(handlersApi.LoginMFAWebAuthnFinishHandler)))
	muxAPI.Handle("POST "+_apiPath(apiLoginPath)+"/mfa/enroll/begin", loginRateLimit(http.HandlerFunc(handlersApi.LoginMFAEnrollBeginHandler)))
	muxAPI.Handle("POST "+_apiPath(apiLoginPath)+"/mfa/enroll/finish", loginRateLimit(http.HandlerFunc(handlersApi.LoginMFAEnrollFinishHandler)))
	// Read-only pre-auth endpoints (env list for the login picker).
	// The env list is the one piece of data the login page legitimately
	// needs before the user has a session, so it stays pre-auth —
	// rate-limited at 60/min/IP by default to block low-effort scanning probes.
	// React strict-mode / browser reloads easily exceed 10/min during
	// normal use, so the preAuth budget is more permissive than the
	// credential-spray budget on /login.
	preAuthLimiter := newRateLimiter(flagParams.RateLimits.PreAuth)
	preAuthRateLimit := preAuthLimiter.HTTPMiddleware(ratelimit.KeyByIP, nil)
	muxAPI.Handle("GET "+_apiPath(apiLoginPath)+"/environments", preAuthRateLimit(http.HandlerFunc(handlersApi.LoginEnvironmentsHandler)))
	// Auth-methods discovery: the SPA polls this to decide whether to
	// render an "OIDC" button alongside the password form. Read-only,
	// no secrets in the response, pre-auth rate limit.
	muxAPI.Handle("GET "+_apiPath(apiAuthPath)+"/methods", preAuthRateLimit(http.HandlerFunc(handlersApi.AuthMethodsHandler)))
	// Logout: unauthenticated by design — an expired-token user
	// must be able to log out without first re-authenticating.
	// Server-side cookie expiry + APIToken revocation happen here.
	// Worst case if forged: invalidates the legitimate user's
	// token, which is exactly what logout should do.
	muxAPI.Handle("POST "+_apiPath("/logout"), preAuthRateLimit(http.HandlerFunc(handlersApi.LogoutHandler)))
	// OIDC login + callback. Registered ONLY when --oidc-enabled is
	// set, so a misconfigured deploy doesn't expose 500-returning
	// stubs. The handlers themselves also guard with `oidcProvider
	// == nil` for defense in depth, but route-level gating keeps the
	// public route table accurate.
	//
	// The login endpoint shares the strict login rate limit (10/min/IP)
	// with the password endpoint — both are credential surfaces from
	// the attacker's POV. Callback uses the looser pre-auth limit
	// because it carries IdP-signed material and is harder to spam
	// usefully.
	if flagParams.OIDC != nil && flagParams.OIDC.Enabled {
		muxAPI.Handle("GET "+_apiPath(apiAuthPath)+"/oidc/login", loginRateLimit(http.HandlerFunc(handlersApi.OIDCLoginHandler)))
		muxAPI.Handle("GET "+_apiPath(apiAuthPath)+"/oidc/callback", preAuthRateLimit(http.HandlerFunc(handlersApi.OIDCCallbackHandler)))
	}
	// SAML routes follow the OIDC posture: gated by --saml-enabled, login
	// on the strict limiter, ACS on the looser limiter (the SAMLResponse
	// is IdP-signed so spamming the endpoint without a real assertion
	// gets rejected at the crypto layer anyway), metadata pre-auth and
	// public by design (SP metadata is meant to be machine-readable for
	// IdP-side registration).
	if flagParams.SAML != nil && flagParams.SAML.Enabled {
		muxAPI.Handle("GET "+_apiPath(apiAuthPath)+"/saml/login", loginRateLimit(http.HandlerFunc(handlersApi.SAMLLoginHandler)))
		muxAPI.Handle("POST "+_apiPath(apiAuthPath)+"/saml/acs", preAuthRateLimit(http.HandlerFunc(handlersApi.SAMLACSHandler)))
		muxAPI.Handle("GET "+_apiPath(apiAuthPath)+"/saml/metadata", preAuthRateLimit(http.HandlerFunc(handlersApi.SAMLMetadataHandler)))
	}
	// ///////////////////////// AUTHENTICATED
	// API: check auth
	muxAPI.Handle(
		"GET "+_apiPath(checksAuthPath), handlerAuthCheck(http.HandlerFunc(handlersApi.CheckHandlerAuth), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: deployment feature switches
	muxAPI.Handle(
		"GET "+_apiPath(apiFeaturesPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.FeaturesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: nodes by environment
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/all",
		handlerAuthCheck(http.HandlerFunc(handlersApi.AllNodesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/active",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ActiveNodesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/inactive",
		handlerAuthCheck(http.HandlerFunc(handlersApi.InactiveNodesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/node/{node}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: per-node osquery configuration override
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/config",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeConfigGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/config",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeConfigPutHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/config",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeConfigDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: per-node osquery flags override
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/flags",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeFlagsGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/flags",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeFlagsPutHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/flags",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeFlagsDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: osquery extensions library (super admin)
	muxAPI.Handle(
		"GET "+_apiPath(apiExtensionsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.ExtensionsListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiExtensionsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.ExtensionsCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiExtensionsPath)+"/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ExtensionsUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiExtensionsPath)+"/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ExtensionsDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiExtensionsPath)+"/{id}/files/{platform}/{arch}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ExtensionFilePutHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiExtensionsPath)+"/{id}/files/{platform}/{arch}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ExtensionFileDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: osquery version library (super admin), environment target and node pin (environment admin)
	for _, rt := range []struct {
		pattern string
		h       http.HandlerFunc
	}{
		{"GET " + _apiPath("/osquery/versions"), handlersApi.OsqueryVersionsListHandler},
		{"PUT " + _apiPath("/osquery/versions") + "/{version}", handlersApi.OsqueryVersionPutHandler},
		{"DELETE " + _apiPath("/osquery/versions") + "/{version}", handlersApi.OsqueryVersionDeleteHandler},
		{"GET " + _apiPath(apiEnvironmentsPath) + "/osquery/{env}", handlersApi.EnvOsqueryGetHandler},
		{"PUT " + _apiPath(apiEnvironmentsPath) + "/osquery/{env}", handlersApi.EnvOsqueryPutHandler},
		{"DELETE " + _apiPath(apiEnvironmentsPath) + "/osquery/{env}", handlersApi.EnvOsqueryDeleteHandler},
		{"POST " + _apiPath(apiEnvironmentsPath) + "/osquery/{env}/rollout/resume", handlersApi.EnvOsqueryRolloutResumeHandler},
		{"POST " + _apiPath(apiEnvironmentsPath) + "/osquery/{env}/rollout/abort", handlersApi.EnvOsqueryRolloutAbortHandler},
		{"GET " + _apiPath(apiNodesPath) + "/{env}/node/{uuid}/osquery", handlersApi.NodeOsqueryGetHandler},
		{"PUT " + _apiPath(apiNodesPath) + "/{env}/node/{uuid}/osquery", handlersApi.NodeOsqueryPutHandler},
		{"DELETE " + _apiPath(apiNodesPath) + "/{env}/node/{uuid}/osquery", handlersApi.NodeOsqueryDeleteHandler},
	} {
		muxAPI.Handle(rt.pattern, handlerAuthCheck(rt.h, flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	// API: node extensions (view: environment admin; assign/remove: super admin)
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/extensions",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeExtensionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/extensions/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeExtensionAssignHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/extensions/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeExtensionRemoveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiNodesPath)+"/{env}/delete",
		handlerAuthCheck(http.HandlerFunc(handlersApi.DeleteNodeHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}/views",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeViewsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiNodesPath)+"/{env}/views",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeViewSaveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiNodesPath)+"/{env}/views/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeViewDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiNodesPath)+"/{env}/archive",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodesArchiveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiNodesPath)+"/{env}/tag",
		handlerAuthCheck(http.HandlerFunc(handlersApi.TagNodeHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiNodesPath)+"/lookup",
		handlerAuthCheck(http.HandlerFunc(handlersApi.LookupNodeHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: paginated nodes — canonical SPA endpoint
	muxAPI.Handle(
		"GET "+_apiPath(apiNodesPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodesPagedHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	if flagParams.Service.PostureEnabled {
		// API: node posture (security & compliance data)
		muxAPI.Handle(
			"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/posture",
			handlerAuthCheck(http.HandlerFunc(handlersApi.NodePostureHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/posture/score",
			handlerAuthCheck(http.HandlerFunc(handlersApi.NodePostureScoreHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		// API: posture profiles (predefined check templates)
		muxAPI.Handle(
			"GET "+_apiPath("/posture")+"/profiles",
			handlerAuthCheck(http.HandlerFunc(handlersApi.PostureProfilesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/posture")+"/profiles/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.PostureProfileHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	if flagParams.Service.VulnEnabled {
		// API: vulnerability monitoring
		muxAPI.Handle(
			"GET "+_apiPath("/vulnerabilities")+"/profiles",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnProfilesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/vulnerabilities")+"/feeds",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnFeedsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath("/vulnerabilities")+"/feeds/sync",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnSyncRequestHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/vulnerabilities")+"/{env}/findings",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnFindingsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/vulnerabilities")+"/{env}/summary",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnSummaryHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/vulnerabilities")+"/{env}/advisories/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnAdvisoryHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/vulnerabilities",
			handlerAuthCheck(http.HandlerFunc(handlersApi.VulnNodeHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	if flagParams.Service.BaselineEnabled {
		// API: baseline drift detection
		muxAPI.Handle(
			"GET "+_apiPath("/baselines")+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.BaselinesListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath("/baselines")+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.BaselinesCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/baselines")+"/{env}/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.BaselineGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PATCH "+_apiPath("/baselines")+"/{env}/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.BaselineUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath("/baselines")+"/{env}/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.BaselineDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath("/baselines")+"/{env}/{id}/nodes",
			handlerAuthCheck(http.HandlerFunc(handlersApi.BaselineNodesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/drift",
			handlerAuthCheck(http.HandlerFunc(handlersApi.NodeDriftHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiNodesPath)+"/{env}/node/{uuid}/baseline-evidence/{category}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.NodeBaselineEvidenceHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	if flagParams.Service.SantaEnabled {
		// API: Santa management
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/config",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaConfigGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiSantaPath)+"/{env}/config",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaConfigPutHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/token",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaTokenHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/rules",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRulesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/rules",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRuleCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/rules/import",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRulesImportHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiSantaPath)+"/{env}/rules/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRuleUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiSantaPath)+"/{env}/rules/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRuleDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/modes",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaModeOverridesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiSantaPath)+"/{env}/modes",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaModeOverrideSetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiSantaPath)+"/{env}/modes/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaModeOverrideDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/modes/{id}/extend",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaMonitorExtendHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/machines",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaMachinesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/machines/{machineid}/rules",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaEffectiveRulesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/events",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaEventsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/file-access-events",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaFileAccessEventsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/events/{id}/carve",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaEventCarveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/binaries/{sha256}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaBinaryHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/binaries/{sha256}/risk",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaBinaryRiskHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiSantaPath)+"/{env}/binaries/{sha256}/risk-override",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRiskOverrideHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiSantaPath)+"/{env}/binaries/{sha256}/risk-override",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRiskOverrideDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/reports",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaReportHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/requests",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRequestsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/requests/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRequestGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/requests/link",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRequestLinkHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/requests/{id}/decision",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRequestDecideHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		// Approval requests: any signed-in account, no environment permission.
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/access",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaAccessHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/requests",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaRequestCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/requests/mine",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaMyRequestsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSantaPath)+"/{env}/votes",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaVoteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/votes",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaVoteStatusHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiSantaPath)+"/{env}/votes",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaVoteWithdrawHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiSantaPath)+"/{env}/votes/{sha256}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SantaVotesListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		// Slack button callbacks: authenticated by the Slack signing secret, not a session.
		muxAPI.Handle("POST "+_apiPath("/slack/interact/{channel}"), preAuthRateLimit(http.HandlerFunc(handlersApi.SlackInteractHandler)))
	}
	// SCIM 2.0 for the identity provider: its own bearer token, not a user
	// session, and off until a superuser makes one.
	scimV2 := _apiPath(apiSCIMPath) + "/v2"
	muxAPI.Handle("GET "+scimV2+"/ServiceProviderConfig", handlersApi.SCIMAuth(http.HandlerFunc(handlersApi.SCIMServiceProviderConfigHandler)))
	for _, m := range []string{"GET", "POST"} {
		muxAPI.Handle(m+" "+scimV2+"/Users", handlersApi.SCIMAuth(http.HandlerFunc(handlersApi.SCIMUsersHandler)))
		muxAPI.Handle(m+" "+scimV2+"/Groups", handlersApi.SCIMAuth(http.HandlerFunc(handlersApi.SCIMGroupsHandler)))
	}
	for _, m := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		muxAPI.Handle(m+" "+scimV2+"/Users/{id}", handlersApi.SCIMAuth(http.HandlerFunc(handlersApi.SCIMUserHandler)))
		muxAPI.Handle(m+" "+scimV2+"/Groups/{id}", handlersApi.SCIMAuth(http.HandlerFunc(handlersApi.SCIMGroupHandler)))
	}
	// API: SCIM token management
	muxAPI.Handle(
		"GET "+_apiPath(apiSCIMPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.SCIMStatusHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiSCIMPath)+"/token",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SCIMTokenHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiSCIMPath)+"/token",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SCIMTokenHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: changes held for a second admin
	muxAPI.Handle(
		"GET "+_apiPath(apiChangesPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ChangesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiChangesPath)+"/{env}/{id}/decision",
		handlerAuthCheck(http.HandlerFunc(handlersApi.ChangeDecideHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: node logs
	muxAPI.Handle(
		"GET "+_apiPath(apiLogsPath)+"/{type}/{env}/{uuid}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeLogsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: cross-env dashboard stats
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.StatsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: osquery version breakdown across accessible environments for dashboard's hygiene panel.
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/osquery-versions",
		handlerAuthCheck(http.HandlerFunc(handlersApi.OsqueryVersionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: per-env activity heatmap (15-min audit-log buckets across N hours).
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvActivityHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: per-node activity heatmap (status/result/query/carve buckets).
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/node/{env}/{uuid}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeActivityHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// Batch variant — accepts ?uuids=a,b,c (up to 100). Returns a map keyed by
	// uuid. Lets the Nodes table render a per-row sparkline without firing N
	// parallel HTTP requests.
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/node-batch/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeActivityBatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: Redis-backed per-node activity series (config + read/write split).
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/node-tiles/{env}/{uuid}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeActivityTilesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: Redis-backed per-node activity tiles batch (Nodes table heatmap).
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/node-tiles-batch/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.NodeActivityTilesBatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: Redis-backed per-env activity series.
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/env-tiles/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvActivityTilesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: nodes reporting the most osquery ERROR status logs (dashboard
	// reported-errors drill-down).
	muxAPI.Handle(
		"GET "+_apiPath(apiStatsPath)+"/activity/error-nodes/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvErrorNodesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: queries by environment
	if flagParams.Osquery.Query {
		// Sample-templates library (post-auth). Pre-auth exposure
		// of the SQL-template starter pack uniquely fingerprints
		// the deployment as osctrl and reveals operator-internal
		// data to anonymous callers; both are useless to the
		// SPA's only legitimate consumer (the post-login
		// queries/new form) at pre-auth time.
		muxAPI.Handle(
			"GET "+_apiPath(apiQueriesPath)+"/samples",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QuerySamplesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiQueriesPath)+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AllQueriesShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiQueriesPath)+"/{env}/list/{target}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QueryListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiQueriesPath)+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QueriesRunHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiQueriesPath)+"/{env}/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QueryShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiQueriesPath)+"/{env}/results/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QueryResultsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		// CSV export for query results
		muxAPI.Handle(
			"GET "+_apiPath(apiQueriesPath)+"/{env}/results/csv/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QueryResultsCSVHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAllQueriesPath+"/{env}"),
			handlerAuthCheck(http.HandlerFunc(handlersApi.AllQueriesShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiQueriesPath)+"/{env}/{action}/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.QueriesActionHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		if flagParams.Osquery.Console {
			// API: per-node console
			muxAPI.Handle(
				"POST "+_apiPath("/console")+"/{env}/nodes/{uuid}/sessions",
				handlerAuthCheck(http.HandlerFunc(handlersApi.ConsoleSessionCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath("/console")+"/{env}/sessions/{session_id}",
				handlerAuthCheck(http.HandlerFunc(handlersApi.ConsoleSessionShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"DELETE "+_apiPath("/console")+"/{env}/sessions/{session_id}",
				handlerAuthCheck(http.HandlerFunc(handlersApi.ConsoleSessionDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"POST "+_apiPath("/console")+"/{env}/sessions/{session_id}/commands",
				handlerAuthCheck(http.HandlerFunc(handlersApi.ConsoleCommandCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath("/console")+"/{env}/sessions/{session_id}/commands/{command_id}",
				handlerAuthCheck(http.HandlerFunc(handlersApi.ConsoleCommandShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath("/console")+"/{env}/sessions/{session_id}/commands/{command_id}/results",
				handlerAuthCheck(http.HandlerFunc(handlersApi.ConsoleCommandResultsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		}
		if flagParams.Osquery.FileExplorer {
			// API: per-node file explorer
			muxAPI.Handle(
				"POST "+_apiPath(apiFileExplorerPath)+"/{env}/nodes/{uuid}/sessions",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerSessionCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerSessionShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"DELETE "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerSessionDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"POST "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}/list",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"POST "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}/stat",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerStatHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}/requests/{request_id}",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerRequestShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}/requests/{request_id}/results",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerRequestResultsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
			muxAPI.Handle(
				"GET "+_apiPath(apiFileExplorerPath)+"/{env}/sessions/{session_id}/requests/{request_id}/metadata",
				handlerAuthCheck(http.HandlerFunc(handlersApi.FileExplorerPrimingResultsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		}
		// API: saved queries (Track 4)
		muxAPI.Handle(
			"GET "+_apiPath(apiSavedQueriesPath)+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SavedQueriesListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiSavedQueriesPath)+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SavedQueryCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PATCH "+_apiPath(apiSavedQueriesPath)+"/{env}/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SavedQueryUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiSavedQueriesPath)+"/{env}/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.SavedQueryDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	// API: osquery schema tables (globally available to authenticated users)
	muxAPI.Handle(
		"GET "+_apiPath(apiOsqueryPath)+"/tables",
		handlerAuthCheck(http.HandlerFunc(handlersApi.OsqueryTablesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: carves by environment
	if flagParams.Osquery.Carve {
		// Sample carve-targets library (post-auth). The carve-path
		// list is a shopping list of high-value exfiltration
		// locations (/etc/passwd, \Windows\System32\config\SAM,
		// browser keychains, etc.) that anonymous callers have no
		// legitimate reason to see.
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/samples",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveSamplesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/{env}/queries/{target}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveQueriesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/{env}/list",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiCarvesPath)+"/{env}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarvesRunHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/{env}/orphans",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveOrphansHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/{env}/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveShowHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiCarvesPath)+"/{env}/archive/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarveArchiveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiCarvesPath)+"/{env}/{action}/{name}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.CarvesActionHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	// API: users
	muxAPI.Handle(
		"GET "+_apiPath(apiUsersPath)+"/me",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MeHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiUsersPath)+"/me",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MePatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiUsersPath)+"/me/password",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MePasswordHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiUsersPath)+"/{username}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.UserHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiUsersPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.UsersHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiUsersPath)+"/{username}/groups",
		handlerAuthCheck(http.HandlerFunc(handlersApi.UserGroupsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiUsersPath)+"/{username}/permissions",
		handlerAuthCheck(http.HandlerFunc(handlersApi.GetUserPermissionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiUsersPath)+"/{username}/permissions",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SetUserPermissionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiUsersPath)+"/{username}/permissions/all",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SetUserPermissionsAllHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiUsersPath)+"/{username}/token/refresh",
		handlerAuthCheck(http.HandlerFunc(handlersApi.RefreshUserTokenHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiUsersPath)+"/{username}/token",
		handlerAuthCheck(http.HandlerFunc(handlersApi.DeleteUserTokenHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiUsersPath)+"/{username}/{action}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.UserActionHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: IdP group mappings
	muxAPI.Handle(
		"GET "+_apiPath("/group-mappings"),
		handlerAuthCheck(http.HandlerFunc(handlersApi.GroupMappingsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath("/group-mappings"),
		handlerAuthCheck(http.HandlerFunc(handlersApi.GroupMappingsPutHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: platforms
	muxAPI.Handle(
		"GET "+_apiPath(apiPlatformsPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.PlatformsEnvHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: environments
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/actions",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvActionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))

	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/map/{target}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentMapHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/{env}/enroll/{target}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvEnrollHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/{env}/configuration/assembled",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvConfigurationHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/{env}/enroll/cert",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvCertUploadHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/{env}/enroll/{action}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvEnrollActionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/{env}/remove/{target}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvRemoveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/{env}/remove/{action}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvRemoveActionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: environments CRUD + config (Track 8)
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiEnvironmentsPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiEnvironmentsPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/sensitive-paths/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SensitivePathsListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/sensitive-paths/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SensitivePathsAddHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiEnvironmentsPath)+"/sensitive-paths/{env}/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SensitivePathsDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// Env config routes use a `/config/{env}` shape (literal in segment 1) so
	// they cannot register-conflict with `/map/{target}` registered above. A
	// `/{env}/config` shape would put a wildcard in segment 1 — Go's ServeMux
	// refuses to accept it alongside `/map/{target}` since neither pattern
	// strictly dominates the other.
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/config/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentConfigHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiEnvironmentsPath)+"/config/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentConfigPatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// Configuration history. /config/{env}/versions would conflict with
	// /{env}/enroll/{target}, hence a literal segment of its own.
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/config-versions/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvConfigVersionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/config-versions/{env}/version/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvConfigVersionHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/config-versions/{env}/version/{id}/restore",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvConfigVersionRestoreHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/schedule-status/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvScheduleStatusHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/schedule-results/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvScheduleResultsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiEnvironmentsPath)+"/intervals/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentIntervalsPatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiEnvironmentsPath)+"/expiration/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentExpirationPatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: environment packages (multi-architecture)
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/inactive-hours/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentInactiveHoursHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiEnvironmentsPath)+"/inactive-hours/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentInactiveHoursSetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiEnvironmentsPath)+"/inactive-hours/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentInactiveHoursResetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/auto-archive/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentAutoArchiveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiEnvironmentsPath)+"/auto-archive/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvironmentAutoArchiveSetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// Uses /packages/{env} shape (literal in segment 1) to avoid conflicts
	// with /map/{target} — same pattern as /config/{env} and /intervals/{env}.
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/packages/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvPackagesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiEnvironmentsPath)+"/packages/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvPackageAddHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiEnvironmentsPath)+"/packages/{env}/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvPackageRemoveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PATCH "+_apiPath(apiEnvironmentsPath)+"/packages/{env}/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvPackageUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: environment extensions (environment admin). Same shape as packages:
	// /{env}/extensions would overlap /map/{target} and friends in ServeMux.
	muxAPI.Handle(
		"GET "+_apiPath(apiEnvironmentsPath)+"/extensions/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvExtensionsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"PUT "+_apiPath(apiEnvironmentsPath)+"/extensions/{env}/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvExtensionAssignHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiEnvironmentsPath)+"/extensions/{env}/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.EnvExtensionRemoveHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: tags by environment
	muxAPI.Handle(
		"GET "+_apiPath(apiTagsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.AllTagsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiTagsPath)+"/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.TagsEnvHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiTagsPath)+"/{env}/{name}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.TagEnvHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiTagsPath)+"/{env}/{action}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.TagsActionHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: settings by environment
	muxAPI.Handle(
		"GET "+_apiPath(apiSettingsPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.SettingsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiSettingsPath)+"/{service}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SettingsServiceHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"GET "+_apiPath(apiSettingsPath)+"/{service}/{env}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SettingsServiceEnvHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: settings PATCH (Track 9)
	muxAPI.Handle(
		"PATCH "+_apiPath(apiSettingsPath)+"/{service}/{name}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.SettingPatchHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// Rate-limit the restart/apply endpoints to 3 per 10 minutes per IP
	// by default — strict enough to prevent brute-forcing restarts,
	// generous enough for an operator to retry after a failed restart.
	// Rejections are audit-logged so SoC tooling sees attempted abuse.
	restartLimiter := newRateLimiter(flagParams.RateLimits.ServiceConfigApply)
	restartRateLimit := restartLimiter.HTTPMiddleware(ratelimit.KeyByIP, func(r *http.Request, key string) {
		handlersApi.AuditLog.SettingsAction("", fmt.Sprintf("service-config apply rate limit exceeded from %s", key), utils.GetIP(r))
	})

	// API: service config. Opt-in via --service-config-enabled. Seeding
	// YAML into the service_config rows and resolving them at startup
	// happen either way, so the rows stay the values the services run on
	// and can be changed directly in the database.
	if flagParams.Service.ServiceConfigEnabled {
		muxAPI.Handle(
			"GET "+_apiPath(apiServiceConfigPath),
			handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiServiceConfigPath)+"/commands/{command_id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceCommandHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiServiceConfigPath)+"/{service}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigServiceHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiServiceConfigPath)+"/status/{service}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigStatusHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiServiceConfigPath)+"/{service}/{section}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigSectionHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiServiceConfigPath)+"/{service}/{section}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiServiceConfigPath)+"/apply",
			restartRateLimit(handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigApplyHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret)))
		muxAPI.Handle(
			"POST "+_apiPath(apiServiceConfigPath)+"/persist",
			restartRateLimit(handlerAuthCheck(http.HandlerFunc(handlersApi.ServiceConfigPersistHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret)))
	}

	// API: log sinks. Independently gated by --log-sinks-enabled. Does
	// NOT require --service-config-enabled. The apply endpoint reuses
	// the same restart limiter since a log sink reload is the same class
	// of privileged operation.
	if logSinksEnabled {
		muxAPI.Handle(
			"GET "+_apiPath(apiLogSinksPath),
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiLogSinksPath)+"/types",
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksTypesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiLogSinksPath)+"/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiLogSinksPath),
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiLogSinksPath)+"/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiLogSinksPath)+"/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiLogSinksPath)+"/{id}/revert",
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksRevertHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiLogSinksPath)+"/clone",
			handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksCloneHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiLogSinksPath)+"/apply",
			restartRateLimit(handlerAuthCheck(http.HandlerFunc(handlersApi.LogSinksApplyHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret)))
	}

	// API: alerting. Gated by --alerts-enabled; when the flag is off the
	// routes are absent and the tables were never created. The apply
	// endpoint reuses the restart rate limiter — an alerts reload is the
	// same class of privileged service-command operation.
	if alertsMgr != nil {
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/rules",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertRulesListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/rules/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertRuleGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAlertsPath)+"/rules",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertRulesCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiAlertsPath)+"/rules/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertRulesUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiAlertsPath)+"/rules/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertRulesDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/channels",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/channels/types",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsTypesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/channels/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAlertsPath)+"/channels",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAlertsPath)+"/channels/test",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsTestHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiAlertsPath)+"/channels/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiAlertsPath)+"/channels/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertChannelsDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/history",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertHistoryHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/silences",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertSilencesListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAlertsPath)+"/silences",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertSilencesCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/silences/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertSilenceGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiAlertsPath)+"/silences/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertSilencesDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/acknowledgements",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertAcknowledgementsListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAlertsPath)+"/acknowledgements",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertAcknowledgementsCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAlertsPath)+"/acknowledgements/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertAcknowledgementGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiAlertsPath)+"/acknowledgements/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AlertAcknowledgementsDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAlertsPath)+"/apply",
			restartRateLimit(handlerAuthCheck(http.HandlerFunc(handlersApi.AlertsApplyHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret)))
	}

	// API: health / system status. Gated by --health-enabled; when the flag
	// is off the route is absent and the table was never created.
	if flagParams.Service.HealthEnabled {
		muxAPI.Handle(
			"GET "+_apiPath(apiHealthPath)+"/status",
			handlerAuthCheck(http.HandlerFunc(handlersApi.HealthStatusHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	// The on-demand version check also needs --version-check. Unregistered, a
	// POST would hit "GET /" and answer 405, so the off state is explicit.
	versionCheckHandler := http.NotFoundHandler()
	if flagParams.Service.HealthEnabled && flagParams.Service.VersionCheck {
		versionCheckHandler = handlerAuthCheck(http.HandlerFunc(handlersApi.HealthVersionCheckHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret)
	}
	muxAPI.Handle("POST "+_apiPath(apiHealthPath)+"/version-check", versionCheckHandler)

	// API: auth providers. Independently gated by
	// --auth-providers-enabled. Does NOT require
	// --service-config-enabled.
	if authProvidersEnabled {
		muxAPI.Handle(
			"GET "+_apiPath(apiAuthProvidersPath),
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersListHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAuthProvidersPath)+"/types",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersTypesHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"GET "+_apiPath(apiAuthProvidersPath)+"/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersGetHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAuthProvidersPath),
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersCreateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"PUT "+_apiPath(apiAuthProvidersPath)+"/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersUpdateHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"DELETE "+_apiPath(apiAuthProvidersPath)+"/{id}",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAuthProvidersPath)+"/{id}/revert",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersRevertHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAuthProvidersPath)+"/test",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersTestHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAuthProvidersPath)+"/fetch-metadata",
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersFetchMetadataHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
		muxAPI.Handle(
			"POST "+_apiPath(apiAuthProvidersPath)+"/apply",
			restartRateLimit(handlerAuthCheck(http.HandlerFunc(handlersApi.AuthProvidersApplyHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret)))
	}
	// API: multi-factor enrollment for the calling user
	muxAPI.Handle(
		"GET "+_apiPath(apiMFAPath),
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFAStatusHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiMFAPath)+"/totp",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFATOTPBeginHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiMFAPath)+"/totp/verify",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFATOTPVerifyHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiMFAPath)+"/totp",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFATOTPDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiMFAPath)+"/recovery",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFARecoveryHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiMFAPath)+"/webauthn",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFAWebAuthnBeginHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"POST "+_apiPath(apiMFAPath)+"/webauthn/verify",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFAWebAuthnFinishHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	muxAPI.Handle(
		"DELETE "+_apiPath(apiMFAPath)+"/webauthn/{id}",
		handlerAuthCheck(http.HandlerFunc(handlersApi.MFAWebAuthnDeleteHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	// API: audit log
	if flagParams.Service.AuditLog {
		muxAPI.Handle(
			"GET "+_apiPath(apiAuditLogsPath),
			handlerAuthCheck(http.HandlerFunc(handlersApi.AuditLogsHandler), flagParams.Service.Auth, flagParams.JWT.JWTSecret))
	}
	// MCP endpoint. Registered only when enabled, matching the OIDC/SAML
	// posture: an operator opts in, and a deployment never inherits the
	// surface on upgrade.
	//
	// handlerAuthCheck rejects unauthenticated callers at the MCP boundary,
	// so a bad token fails once here rather than once per tool call. Tool
	// calls are then dispatched back into muxAPI by loopbackTransport, which
	// re-runs the full chain — including the per-endpoint permission checks
	// — as the calling user.
	//
	// The patterns must stay method-qualified: a methodless /api/v1/mcp
	// conflicts with "GET /" and ServeMux panics at startup (#1099). These
	// are exactly the methods the SDK's streamable handler serves (POST
	// messages, GET server-to-client stream, DELETE session). Other methods
	// get the mux's 405, except HEAD: Go routes it to the GET pattern, so it
	// goes through handlerAuthCheck (401 without a token) and then gets the
	// SDK's 405.
	if flagParams.MCP != nil && flagParams.MCP.Enabled {
		log.Info().Bool("writes", flagParams.MCP.AllowWrites).Msgf("MCP enabled — serving %s", _apiPath(apiMCPPath))
		mcp := handlerAuthCheck(mcpHandler(muxAPI, buildVersion, flagParams.MCP.AllowWrites, flagParams.Service.SantaEnabled, alertsMgr != nil, flagParams.Service.BaselineEnabled, auditLog), flagParams.Service.Auth, flagParams.JWT.JWTSecret)
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
			muxAPI.Handle(method+" "+_apiPath(apiMCPPath), mcp)
		}
	}
}

// Action to run when no flags are provided to run checks and prepare data
func cliAction(ctx context.Context, cmd *cli.Command) error {
	// Load configuration if external YAML config file is used
	if flagParams.ConfigFlag {
		serviceConfiguration, err = loadYAMLConfiguration(flagParams.ServiceConfigFile)
		if err != nil {
			return fmt.Errorf("error loading %s - %w", flagParams.ServiceConfigFile, err)
		}
		flagParams = loadedYAMLToServiceParams(serviceConfiguration, flagParams.ServiceConfigFile)
	}
	flagParams.Service.VersionCheckURL, err = config.ResolveVersionCheckURL(flagParams.Service.VersionCheckURL)
	return err
}

func initializeLoggers(cfg config.YAMLConfigurationService) {
	// Set the log level
	switch strings.ToLower(cfg.LogLevel) {
	case config.LogLevelDebug:
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	case config.LogLevelInfo:
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	case config.LogLevelWarn:
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
	case config.LogLevelError:
		zerolog.SetGlobalLevel(zerolog.ErrorLevel)
	default:
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}
	// Set the log format
	switch strings.ToLower(cfg.LogFormat) {
	case config.LogFormatJSON:
		log.Logger = log.With().Caller().Logger()
	case config.LogFormatConsole:
		zerolog.CallerMarshalFunc = func(pc uintptr, file string, line int) string {
			return filepath.Base(file) + ":" + strconv.Itoa(line)
		}
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: logging.LoggerTimeFormat}).With().Caller().Logger()
	default:
		log.Logger = log.With().Caller().Logger()
	}
}

// @title osctrl API
// @version 0.7.3
// @description API service for osctrl, a fast and efficient osquery management solution.
// @termsOfService https://github.com/jmpsec/osctrl
// @contact.name osctrl
// @contact.url https://github.com/jmpsec/osctrl
// @license.name MIT
// @license.url https://github.com/jmpsec/osctrl/blob/master/LICENSE
// @BasePath /
// @schemes http https
// @securityDefinitions.apikey ApiKeyAuth
// @in header
// @name Authorization
func main() {
	// Initiate CLI and parse arguments
	app = &cli.Command{
		Name:        serviceName,
		Usage:       appDescription,
		Version:     buildVersion,
		Description: appDescription,
		Flags: append(flags, &cli.BoolFlag{
			Name:    "version",
			Aliases: []string{"v"},
			Usage:   "Print version information",
			Action: func(ctx context.Context, cmd *cli.Command, b bool) error {
				if b {
					fmt.Printf("%s version=%s commit=%s date=%s\n", serviceName, buildVersion, buildCommit, buildDate)
					os.Exit(0)
				}
				return nil
			},
		}),
		HideVersion: true,
		Commands: []*cli.Command{
			{
				Name: "help",
				Action: func(ctx context.Context, cmd *cli.Command) error {
					cli.ShowAppHelpAndExit(cmd, 2)
					return nil
				},
			},
			{
				Name:    "config-validate",
				Aliases: []string{"config-verify"},
				Usage:   "Validate YAML configuration file",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "file",
						Aliases: []string{"f"},
						Usage:   "Path to the YAML configuration file to validate",
						Value:   "config/" + config.ServiceAPI + ".yml",
					},
				},
				Action: func(ctx context.Context, cmd *cli.Command) error {
					file := cmd.String("file")
					if file == "" {
						return fmt.Errorf("no configuration file provided")
					}
					_, err := loadYAMLConfiguration(file)
					if err != nil {
						return fmt.Errorf("❌ YAML configuration %s is invalid: %w", file, err)
					}
					fmt.Printf("✅ YAML configuration %s is valid.\n", file)
					return nil
				},
			},
			{
				Name:  "config-generate",
				Usage: "Generate an example configuration file using the current flag values",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "file",
						Aliases: []string{"f"},
						Value:   "config/" + config.ServiceAPI + ".yml",
						Usage:   "File path to write the generated configuration",
					},
					&cli.BoolFlag{
						Name:    "force",
						Aliases: []string{"F"},
						Usage:   "Overwrite the output file if it already exists",
						Value:   false,
					},
				},
				Action: func(ctx context.Context, cmd *cli.Command) error {
					file := cmd.String("file")
					if err := config.GenerateAPIConfigFile(file, flagParams, cmd.Bool("force")); err != nil {
						return err
					}
					fmt.Printf("Example configuration written to %s.\n", file)
					return nil
				},
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if err := cliAction(ctx, cmd); err != nil {
				return err
			}
			// Initialize service logger
			initializeLoggers(*flagParams.Service)
			// Run the service
			osctrlAPIService()
			return nil
		},
	}
	if err := app.Run(context.Background(), os.Args); err != nil {
		fmt.Printf("app.Run error: %s", err.Error())
		os.Exit(1)
	}
}
