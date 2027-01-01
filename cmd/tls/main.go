package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/cmd/tls/handlers"
	"github.com/jmpsec/osctrl/pkg/activity"
	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/dbutil"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/extensions"
	"github.com/jmpsec/osctrl/pkg/health"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/logsinks"
	"github.com/jmpsec/osctrl/pkg/migrations"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/osqueryversions"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/ratelimit"
	"github.com/jmpsec/osctrl/pkg/santa"
	"github.com/jmpsec/osctrl/pkg/schema"
	"github.com/jmpsec/osctrl/pkg/servicecommands"
	"github.com/jmpsec/osctrl/pkg/serviceconfig"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/tracing"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"github.com/urfave/cli/v3"
)

const (
	// Project name
	projectName string = "osctrl"
	// Service name
	serviceName string = projectName + "-" + config.ServiceTLS
	// Service description
	serviceDescription string = "TLS service for osctrl"
	// Application description
	appDescription string = serviceDescription + ", a fast and efficient osquery management"
	// Default endpoint to handle HTTP health
	healthPath string = "/health"
	// Default endpoint to handle HTTP errors
	errorPath string = "/error"
	// Default refreshing interval in seconds
	defaultRefresh int = 300
	// Default accelerate interval in seconds
	defaultAccelerate int = 5
	// Default expiration of oneliners for enroll/expire
	defaultOnelinerExpiration  bool = true
	serviceCommandPollInterval      = 5 * time.Second
)

// Build-time metadata (overridden via -ldflags "-X main.buildVersion=... -X main.buildCommit=... -X main.buildDate=...")
var (
	buildVersion = version.OsctrlVersion
	buildCommit  = "unknown"
	buildDate    = "unknown"
)

// Global variables
var (
	err                  error
	db                   *backend.DBManager
	redis                *cache.RedisManager
	settingsmgr          *settings.Settings
	envs                 *environments.EnvManager
	nodesmgr             *nodes.NodeManager
	queriesmgr           *queries.Queries
	filecarves           *carves.Carves
	loggerTLS            *logging.LoggerTLS
	logSinksMgr          *logsinks.LogSinksManager
	handlersTLS          *handlers.HandlersTLS
	tagsmgr              *tags.TagManager
	app                  *cli.Command
	flags                []cli.Flag
	serviceConfiguration config.TLSConfiguration
	// FIXME this struct is temporary until we refactor to write settings to the DB
	flagParams *config.ServiceParameters
	// tracingShutdown flushes the tracer provider on graceful shutdown.
	tracingShutdown func(context.Context) error
)

// Function to load the configuration from a single YAML file
func loadYAMLConfiguration(file string) (config.TLSConfiguration, error) {
	// Rate limits start from the defaults so entries missing from the file
	// (e.g. limits added after it was written) keep their default values.
	cfg := config.TLSConfiguration{RateLimits: config.DefaultRateLimitsPtr()}
	v := viper.New()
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
	if err := config.ValidateTLSConfigValues(cfg); err != nil {
		return cfg, err
	}
	// No errors!
	return cfg, nil
}

// Initialization code
func init() {
	// Initialize default flagParams
	flagParams = &config.ServiceParameters{
		Service:         &config.YAMLConfigurationService{},
		DB:              &config.YAMLConfigurationDB{},
		BatchWriter:     &config.YAMLConfigurationWriter{},
		Redis:           &config.YAMLConfigurationRedis{},
		Osquery:         &config.YAMLConfigurationOsquery{},
		Osctrld:         &config.YAMLConfigurationOsctrld{},
		ConfigEndpoints: &config.YAMLConfigurationEndpoints{},
		Metrics:         &config.YAMLConfigurationMetrics{},
		TLS:             &config.YAMLConfigurationTLS{},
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
	flags = config.InitTLSFlags(flagParams)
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

// Go go!
func osctrlService() {
	// Configure forwarding-header trust before any handler can call
	// utils.GetIP. Empty (default) means GetIP ignores X-Forwarded-For /
	// X-Real-IP and always uses RemoteAddr, so an internet attacker
	// can't spoof IPs to defeat the enroll rate-limit or poison the
	// audit log.
	if tp := strings.TrimSpace(flagParams.Service.TrustedProxies); tp != "" {
		utils.SetTrustedProxies(strings.Split(tp, ","))
		log.Info().Msgf("Trusting forwarding headers from: %s", tp)
	}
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
	// Attempt to connect to backend waiting until is ready
	for {
		log.Debug().Msgf("Creating DB manager with %v", flagParams.DB)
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
	// Attempt to connect to cache waiting until is ready
	for {
		log.Debug().Msgf("Creating Redis manager with %v", flagParams.Redis)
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
		log.Debug().Msgf("Cache NOT ready! Retrying in %d seconds...\n", flagParams.Redis.ConnRetry)
		time.Sleep(time.Duration(flagParams.Redis.ConnRetry) * time.Second)
	}
	tracing.InstrumentRedis(redis.Client)
	log.Info().Msg("Initialize environment")
	envs = environments.CreateEnvironment(db.Conn)

	// Shared Redis-backed EnvCache. osctrl-api writes the new row into it
	// after env mutations, so osctrl-tls picks up changes on the next
	// request instead of serving stale data for the full TTL.
	envCache := environments.NewRedisEnvCache(*envs, redis.Client)
	log.Info().Msg("Environment cache wired to Redis")
	// DB health monitor: when enabled, pings the DB on a fixed
	// interval and switches EnvCache + SettingsCache into stale-serve
	// mode after N consecutive failures, so osquery nodes keep getting
	// config/logs during a DB outage. See pkg/backend/health.go.
	var dbHealth *backend.DBHealth
	if flagParams.Service.DBHealthCheck {
		interval := time.Duration(flagParams.Service.DBHealthInterval) * time.Second
		threshold := uint32(flagParams.Service.DBHealthThreshold)
		dbHealth = backend.NewDBHealth(db, interval, threshold)
		dbHealth.SetOnChange(handlers.SetDBDegraded)
		dbHealth.Start()
		envCache.SetDBHealth(dbHealth)
		log.Info().
			Dur("interval", interval).
			Uint32("threshold", threshold).
			Msg("DB health monitor enabled — caches will stale-serve on DB outage")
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
	var extensionsMgr *extensions.Manager
	if flagParams.Osctrld.Enabled {
		if extensionsMgr, err = extensions.NewManager(db.Conn); err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize osquery extensions")
		}
	}
	var osqueryVersionsMgr *osqueryversions.Manager
	if flagParams.Osctrld.Enabled {
		if osqueryVersionsMgr, err = osqueryversions.NewManager(db.Conn); err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize osquery versions")
		}
	}
	// Read replica: only the reads that explicitly call Replica() use it — the
	// alert rule node scans and the osctrld Prometheus gauges. The osquery and
	// osctrld request paths stay on the primary.
	if db.Read != db.Conn {
		nodesmgr.ReadDB = db.Read
		nodeFlagsMgr.ReadDB = db.Read
		if osqueryVersionsMgr != nil {
			osqueryVersionsMgr.ReadDB = db.Read
		}
		log.Info().Msg("Read replica enabled for alert node scans and osctrld metrics")
	}
	var posturemgr *posture.PostureManager
	if flagParams.Service.PostureEnabled {
		posture.SetPrefix(flagParams.Service.PostureQueryPrefix)
		posturemgr = posture.NewPostureManager(db.Conn)
		log.Info().Msg("Posture system enabled")
	} else {
		posture.SetPrefix("")
		log.Info().Msg("Posture system disabled (enable with --posture-enabled)")
	}
	var vulnInventory *vulns.Inventory
	if flagParams.Service.VulnEnabled {
		inv, err := vulns.NewInventory(db.Conn)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize vulnerability inventory")
		}
		vulnInventory = inv
		log.Info().Msg("Vulnerability inventory enabled")
	} else {
		log.Info().Msg("Vulnerability monitoring disabled (enable with --vuln-enabled)")
	}
	var baselineStore *baselines.Store
	if flagParams.Service.BaselineEnabled {
		baselineStore = baselines.NewStore(db.Conn)
		log.Info().Msg("Baseline drift detection enabled")
	} else {
		log.Info().Msg("Baseline drift detection disabled (enable with --baseline-enabled)")
	}
	var santaMgr *santa.Manager
	if flagParams.Service.SantaEnabled {
		sm, err := santa.NewManager(db.Conn)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize Santa sync server")
		}
		santaMgr = sm
		log.Info().Msg("Santa sync server enabled")
	} else {
		log.Info().Msg("Santa sync server disabled (enable with --santa-enabled)")
	}
	// Alerting subsystem (disabled by default). The nil matcher means
	// the ingest path never evaluates rules — zero cost when the
	// feature is off. When enabled: manager + rule snapshot + Redis
	// cooldown gate + channel dispatcher + async dispatch worker +
	// the node-inactive watcher.
	var alertsMgr *alerts.Manager
	var alertsStore *alerts.Store
	var alertsState *alerts.State
	var alertsWorker *alerts.Worker
	var alertsDispatcher *alerts.Dispatcher
	var alertsInactiveWatcher *alerts.InactiveWatcher
	if flagParams.Service.AlertsEnabled {
		alertsMgr = alerts.NewManager(db.Conn)
		alertsStore = alerts.NewStore()
		if err := alertsMgr.LoadSnapshot(alertsStore); err != nil {
			log.Fatal().Msgf("Error loading alert rules - %v", err)
		}
		alertsState = alerts.NewState(redis.Client)
		alertsDispatcher = alerts.NewDispatcher(alertsMgr)
		alertsWorker = alerts.NewWorker(alertsStore, alertsState, alertsMgr, alertsDispatcher, 0, 0)
		log.Info().Msg("Alerting system enabled")
	} else {
		log.Info().Msg("Alerting system disabled (enable with --alerts-enabled)")
	}
	// Health/system-status heartbeat (disabled by default). When off, no
	// manager is constructed, so no table is created and nothing is written.
	var healthMgr *health.Manager
	serviceStartedAt := time.Now()
	if flagParams.Service.HealthEnabled {
		healthMgr = health.NewManager(db.Conn)
		log.Info().Msg("Health reporting enabled")
	} else {
		log.Info().Msg("Health reporting disabled (enable with --health-enabled)")
	}
	// Write the first heartbeat now so the page is populated without
	// waiting a minute for the poll loop's first tick.
	reportHealth(healthMgr, alertsWorker, nil, serviceStartedAt, buildVersion)
	log.Info().Msg("Initialize tags")
	tagsmgr = tags.CreateTagManager(db.Conn)
	log.Info().Msg("Initialize queries")
	queriesmgr = queries.CreateQueries(db.Conn)
	log.Info().Msg("Loading service settings")
	if err := loadingSettings(settingsmgr, flagParams); err != nil {
		log.Fatal().Msgf("Error loading settings - %v", err)
	}
	log.Info().Msg("Seeding service config from YAML")
	serviceConfigMgr := serviceconfig.NewServiceConfigManager(db.Conn)
	serviceCommandMgr := servicecommands.NewManager(db.Conn)
	if err := serviceConfigMgr.Seed(config.ServiceTLS, flagParams, settings.NoEnvironmentID); err != nil {
		log.Fatal().Msgf("Error seeding service config - %v", err)
	}
	log.Info().Msg("Resolving service config from DB")
	if err := serviceConfigMgr.Resolve(config.ServiceTLS, flagParams, settings.NoEnvironmentID); err != nil {
		log.Fatal().Msgf("Error resolving service config - %v", err)
	}
	// The version checks start here so database overrides apply to them. The
	// URL is resolved again because an override may be empty.
	flagParams.Service.VersionCheckURL, err = config.ResolveVersionCheckURL(flagParams.Service.VersionCheckURL)
	if err != nil {
		log.Fatal().Err(err).Msg("Error in the stored service config")
	}
	go checkLatestRelease(flagParams.Service.VersionCheck, flagParams.Service.VersionCheckURL)
	// Carves are built from the resolved config so DB overrides apply.
	log.Info().Msg("Initialize carves")
	filecarves, err = carves.CreateFileCarvesFromConfig(db.Conn, flagParams.Carver)
	if err != nil {
		log.Fatal().Msgf("Error initializing carver - %v", err)
	}
	var queryDispatchTTL time.Duration
	if flagParams.Osquery != nil {
		queryDispatchTTL = flagParams.Osquery.QueryDispatchTTL
	}
	queriesmgr.Cache = queries.NewQueryDispatchCache(redis.Client, queryDispatchTTL)
	log.Info().Msg("Query dispatch cache wired to Redis")
	// Report whether this process can write its own config file. Only this
	// process can know — osctrl-api runs elsewhere and cannot stat it.
	if err := serviceConfigMgr.ReportFile(config.ServiceTLS, flagParams.ConfigFilePath()); err != nil {
		log.Err(err).Msg("Error reporting service config file status")
	}
	if flagParams.RateLimits == nil {
		flagParams.RateLimits = config.DefaultRateLimitsPtr()
	}
	if err := config.ValidateRateLimits(*flagParams.RateLimits, config.TLSRateLimits...); err != nil {
		log.Fatal().Msgf("Invalid rate limit configuration - %v", err)
	}
	settingsCacheTTL := time.Duration(settingsmgr.RefreshSettings(config.ServiceTLS)) * time.Second
	if settingsCacheTTL <= 0 {
		settingsCacheTTL = time.Duration(defaultRefresh) * time.Second
	}
	settingsCache := settings.NewRedisSettingsCache(settingsmgr, redis.Client, config.ServiceTLS, settings.NoEnvironmentID, settingsCacheTTL)
	if dbHealth != nil {
		settingsCache.SetDBHealth(dbHealth)
	}
	log.Info().Msg("TLS settings cache wired to Redis")
	// Initialize batch writer
	log.Info().Msg("Initializing batch writer")
	tlsWriter := handlers.NewBatchWriter(
		flagParams.BatchWriter.WriterBatchSize,
		flagParams.BatchWriter.WriterTimeout,
		flagParams.BatchWriter.WriterBufferSize,
		*nodesmgr,
	)
	log.Info().Msg("Initializing activity writer")
	activityStore := activity.NewRedisStore(redis.Client, activity.DefaultPrefix, activity.DefaultRetentionDays, 8*24*time.Hour)
	activityWriter := handlers.NewActivityWriter(
		activityStore,
		512,
		250*time.Millisecond,
		8192,
	)
	// Initialize service metrics
	log.Info().Msg("Loading service metrics")
	// Initialize log sinks manager and seed from the resolved service
	// configuration (flags, env vars, or YAML — whichever the operator
	// used). The seed is create-if-missing: once an operator edits a
	// sink through the API (Source="db") the service-config value is
	// ignored for that sink until the DB row is deleted.
	log.Info().Msg("Loading log sinks manager")
	logSinksMgr = logsinks.NewLogSinksManager(db.Conn)
	if err := logSinksMgr.Seed(flagParams, settings.NoEnvironmentID); err != nil {
		log.Fatal().Err(err).Msg("Error seeding log sinks from service configuration")
	}
	// Build env-aware exporters from the DB. Falls back to YAML-only
	// construction if no rows exist (e.g. a deployment that disabled
	// seeding), preserving the legacy single-set behavior.
	sinksExporters, err := logSinksMgr.BuildExportersForEnvironments(settingsmgr)
	if err != nil {
		log.Fatal().Err(err).Msg("Error building log sink exporters from DB")
	}
	if len(sinksExporters) == 0 {
		log.Info().Msg("No log_sinks rows — falling back to service-config-only logger construction")
		loggerTLS, err = logging.CreateLoggerTLS(*flagParams, settingsmgr, nodesmgr, queriesmgr)
		if err != nil {
			log.Fatal().Msgf("Error loading logger - %s: %v", flagParams.Logger.Type, err)
		}
	} else {
		loggerTLS = logging.CreateLoggerTLSWith(sinksExporters, nodesmgr, queriesmgr)
	}
	// Attach the alert matcher to the ingest path. When alerts are
	// disabled the matcher stays nil and every hook site is a no-op.
	var alertsMatcher *alerts.IngestMatcher
	if alertsWorker != nil {
		alertsMatcher = alerts.NewIngestMatcher(alertsStore, alertsWorker)
		loggerTLS.Alerts = alertsMatcher
		log.Info().Msg("Alert matcher attached to log ingest")
	}
	// Periodic alert-rule snapshot refresh so rule edits (Stage 4 API
	// or direct DB changes) propagate without a restart. Channel
	// sender caches reset alongside so channel edits are picked up.
	var alertsRefreshStop chan struct{}
	var alertsInactiveStop chan struct{}
	var alertsVulnStop chan struct{}
	var alertsRetentionStop chan struct{}
	var logRetentionStop chan struct{}
	if alertsStore != nil {
		alertsRefreshStop = make(chan struct{})
		go watchAlertRules(alertsRefreshStop, alertsMgr, alertsStore, alertsDispatcher)
	}
	// Daily alert-history retention prune (bounded by the
	// alert_history_retention_days setting, 30d default). Keeps the
	// table from becoming the next bloat problem.
	if alertsMgr != nil {
		alertsRetentionStop = make(chan struct{})
		go watchAlertRetention(alertsRetentionStop, alertsMgr, settingsmgr)
	}
	// Daily database-log retention prune. It only acts on the DB exporters
	// that are actually configured, so disabling DB logging leaves nothing to
	// prune, and a separate logging database is pruned in place.
	if loggerTLS != nil {
		logRetentionStop = make(chan struct{})
		go watchLogRetention(logRetentionStop, loggerTLS, settingsmgr, envs)
	}
	// Node-inactive watcher: sweeps node liveness on a ticker and fires
	// node_inactive / node_recovered rules on state transitions. State
	// is tracked in Redis so restarts do not re-alert the fleet.
	if alertsWorker != nil {
		alertsInactiveStop = make(chan struct{})
		alertsInactiveWatcher = alerts.NewInactiveWatcher(
			newTLSNodeSource(nodesmgr, settingsmgr, envs),
			alertsStore, alertsWorker, redis.Client)
		go alertsInactiveWatcher.Run(alertsInactiveStop, alertsInactiveInterval)
		log.Info().Msg("Alert node-inactive watcher started")
	}
	// Vulnerability-finding watcher: turns new confirmed findings, written
	// by the osctrl-api worker, into alert hits. Needs both --alerts-enabled
	// and --vuln-enabled here. A Redis cursor keeps restarts from
	// re-alerting.
	if alertsWorker != nil && vulnInventory != nil {
		alertsVulnStop = make(chan struct{})
		vulnWatcher := alerts.NewVulnWatcher(newTLSFindingSource(vulnInventory, envs), alertsStore, alertsWorker, redis.Client)
		go vulnWatcher.Run(alertsVulnStop, alertsVulnInterval)
		log.Info().Msg("Alert vulnerability watcher started")
	}
	// Baseline drift sweep: re-evaluates nodes against declared baselines
	// every minute. A Redis lock lets one replica sweep at a time. Drift
	// alerts need --alerts-enabled too; without it OnDrift stays nil.
	var baselineSweepStop chan struct{}
	if baselineStore != nil {
		baselineSweepStop = make(chan struct{})
		sweeper := &baselines.Sweeper{DB: db.Conn, Lock: baselines.NewRedisLocker(redis.Client),
			OnDrift: baselineDriftHook(alertsMatcher)}
		go sweeper.Run(baselineSweepStop, baselineSweepInterval)
		log.Info().Msg("Baseline drift sweep started")
	}
	// Start the background sink-stats writer. It snapshots per-sink
	// atomic counters (bytes sent, export count) from the live exporter
	// map every 30s and writes them to log_sinks. The hot path never
	// touches the DB — only atomic Int64 adds.
	sinkStatsWriter := logsinks.NewSinkStatsWriter(logSinksMgr, loggerTLS, 30*time.Second)
	sinkStatsWriter.Start()
	if flagParams.Metrics.Enabled {
		log.Info().Msg("Metrics are enabled")
		// Register Prometheus metrics
		handlers.RegisterMetrics(prometheus.DefaultRegisterer)
		prometheus.DefaultRegisterer.MustRegister(handlers.NewOsctrldDownCollector(nodeFlagsMgr.Replica(), envs))
		if osqueryVersionsMgr != nil {
			prometheus.DefaultRegisterer.MustRegister(handlers.NewOsctrldBehindCollector(osqueryVersionsMgr.Replica(), envs))
			prometheus.DefaultRegisterer.MustRegister(handlers.NewOsctrldRolloutPausedCollector(osqueryVersionsMgr.Replica(), envs))
		}
		cache.RegisterMetrics(prometheus.DefaultRegisterer)
		backend.RegisterDBPoolMetrics(prometheus.DefaultRegisterer, db)
		if alertsWorker != nil {
			alerts.RegisterWorkerMetrics(prometheus.DefaultRegisterer, alertsWorker)
		}
		// Vulnerability feeds, findings and the matching queue, read from
		// the database the osctrl-api worker writes (--vuln-enabled here).
		if vulnInventory != nil {
			vulns.RegisterMetrics(prometheus.DefaultRegisterer, vulnInventory.DB)
		}
		// Creating a new prometheus service
		prometheusServer := http.NewServeMux()
		prometheusServer.Handle("/metrics", promhttp.Handler())
		go func() {
			log.Info().Msgf("Starting prometheus server at %s:%d", flagParams.Metrics.Listener, flagParams.Metrics.Port)
			err := http.ListenAndServe(flagParams.Metrics.Listener+":"+strconv.Itoa(flagParams.Metrics.Port), prometheusServer)
			if err != nil {
				log.Fatal().Msgf("Error starting prometheus server: %v", err)
			}
		}()
	}
	// Initialize audit log so failed enroll attempts are recorded.
	//
	auditLog, err := auditlog.CreateAuditLogManager(db.Conn, serviceName, flagParams.Service.AuditLog)
	if err != nil {
		log.Fatal().Msgf("error initializing audit log manager: %v", err)
	}
	// Secondary indexes for the hot read paths, beyond the struct tags. Built
	// in the background, so a large table does not hold up startup; osctrl-api
	// and osctrl-tls both run this and are safe to race.
	dbutil.BuildIndexes(db.Conn, slices.Concat(
		nodes.Indexes(), queries.Indexes(), auditlog.Indexes(), carves.Indexes(), tags.Indexes())...)
	restartCh := make(chan struct{}, 1)
	// Per-IP rate limit on /enroll. Defaults to bursts of 20 per minute,
	// idle eviction after 10 minutes.
	enrollLimiter := ratelimit.NewFromConfigWithRedis(flagParams.RateLimits.Enroll, redis.Client)

	// Initialize TLS handlers before router
	log.Info().Msg("Initializing handlers")
	var eventBus *events.Bus
	if flagParams.Service.EventsEnabled {
		eventBus, err = events.New(redis.Client, flagParams.Service.EventsNamespace, false)
		if err != nil {
			log.Fatal().Err(err).Msg("invalid events configuration")
		}
		queriesmgr.Events = eventBus
		filecarves.Events = eventBus
		if alertsMgr != nil {
			alertsMgr.Events = eventBus
		}
		activityStore.Events = eventBus
		serviceCommandMgr.Events = eventBus
	}
	if n, err := serviceCommandMgr.MarkRecovered(config.ServiceTLS, serviceName, time.Now()); err != nil {
		log.Err(err).Msg("error marking TLS service commands recovered")
	} else if n > 0 {
		auditLog.SettingsAction("", fmt.Sprintf("tls service recovered after %d restart command(s)", n), "local")
		log.Info().Int64("commands", n).Msg("Marked TLS service command(s) recovered")
	}

	handlersTLS = handlers.CreateHandlersTLS(
		handlers.WithEnvs(envs),
		handlers.WithEnvCache(envCache),
		handlers.WithNodes(nodesmgr),
		handlers.WithNodeConfig(nodeConfigMgr),
		handlers.WithFlagsOverrides(nodeFlagsMgr),
		handlers.WithExtensions(extensionsMgr),
		handlers.WithOsqueryVersions(osqueryVersionsMgr),
		handlers.WithTags(tagsmgr),
		handlers.WithQueries(queriesmgr),
		handlers.WithCarves(filecarves),
		handlers.WithSettings(settingsmgr),
		handlers.WithSettingsCache(settingsCache),
		handlers.WithSessionHints(cache.NewSessionHints(redis.Client)),
		handlers.WithLogs(loggerTLS),
		handlers.WithWriteHandler(tlsWriter),
		handlers.WithActivityWriter(activityWriter),
		handlers.WithPosture(posturemgr),      // nil when posture disabled
		handlers.WithVulns(vulnInventory),     // nil when vulnerability monitoring disabled
		handlers.WithBaselines(baselineStore), // nil when baseline drift detection disabled
		handlers.WithSanta(santaMgr),          // nil when Santa sync server disabled
		handlers.WithOsqueryValues(flagParams.Osquery),
		handlers.WithConfigEndpoints(flagParams.ConfigEndpoints),
		handlers.WithDebugHTTP(flagParams.Debug),
		handlers.WithAuditLog(auditLog),
		handlers.WithOsctrldLimits(handlers.NewOsctrldLimitsWithRedis(*flagParams.RateLimits, redis.Client)),
		handlers.WithDBHealth(dbHealth), // nil when DB health monitor disabled
	)
	// ///////////////////////// ALL CONTENT IS UNAUTHENTICATED FOR TLS
	log.Info().Msg("Initializing router")
	// TLS: Specific routes for osquery nodes
	// FIXME this forces all paths to be the same
	// Rate-limit + Prometheus around the enroll handler. The limiter sees
	// the request first so spray traffic doesn't churn the rest of the
	// chain. Audit-log on rejection so SoC tooling can alert. The audit
	// helper takes the env name from the path lazily — we don't know the
	// env at this layer.
	//
	// The {env} path segment matches any non-slash string, so a sprayer
	// could stuff arbitrary text into audit_logs.line by hitting
	// /<junk>/enroll. Validate it as a UUID here (EnrollHandler itself
	// validates the same way before any other audit write); rejected
	// segments are logged as "<invalid>" so SoC tooling still sees the
	// activity without the table getting polluted.
	enrollRateLimit := enrollLimiter.HTTPMiddleware(ratelimit.KeyByIP, func(r *http.Request, key string) {
		envName := r.PathValue("env")
		if !utils.CheckUUID(envName) {
			envName = "<invalid>"
		}
		auditLog.FailedEnroll(key, envName, "rate limit exceeded", 0)
	})
	muxTLS := http.NewServeMux()
	registerRoutes(muxTLS, handlersTLS, flagParams, enrollRateLimit(handlersTLS.PrometheusMiddleware(http.HandlerFunc(handlersTLS.EnrollHandler))))

	// ////////////////////////////// Everything is ready at this point!
	serviceListener := flagParams.Service.Listener + ":" + strconv.Itoa(flagParams.Service.Port)
	var tlsHandler http.Handler = muxTLS
	if tracing.Enabled() {
		tlsHandler = tracing.HTTPMiddleware(tlsHandler)
	}
	srv := &http.Server{
		Addr:    serviceListener,
		Handler: tlsHandler,
	}
	if flagParams.TLS.Termination {
		log.Info().Msg("TLS Termination is enabled")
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
	watchCtx, stopCommandWatcher := context.WithCancel(context.Background())
	go watchServiceCommands(watchCtx, serviceCommandMgr, serviceConfigMgr, logSinksMgr, loggerTLS, settingsmgr, auditLog, alertsReloadFn(alertsMgr, alertsStore, alertsDispatcher), restartCh, healthMgr, alertsWorker, eventBus, serviceStartedAt)
	serverErr := make(chan error, 1)
	go func() {
		log.Info().Msgf("%s v%s - HTTP%s listening %s", serviceName, buildVersion, map[bool]string{true: "S", false: ""}[flagParams.TLS.Termination], serviceListener)
		log.Info().Msgf("%s - commit=%s - build date=%s", serviceName, buildCommit, buildDate)
		if flagParams.TLS.Termination {
			serverErr <- srv.ListenAndServeTLS(flagParams.TLS.CertificateFile, flagParams.TLS.KeyFile)
		} else {
			serverErr <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-serverErr:
		stopCommandWatcher()
		sinkStatsWriter.Stop()
		if logRetentionStop != nil {
			close(logRetentionStop)
		}
		if baselineSweepStop != nil {
			close(baselineSweepStop)
		}
		stopAlerts(alertsRefreshStop, alertsInactiveStop, alertsVulnStop, alertsRetentionStop, alertsWorker)
		stopTracing()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			if eventBus != nil {
				eventBus.Close()
			}
			log.Fatal().Msgf("ListenAndServe: %v", err)
		}
	case <-restartCh:
		stopCommandWatcher()
		sinkStatsWriter.Stop()
		if logRetentionStop != nil {
			close(logRetentionStop)
		}
		if baselineSweepStop != nil {
			close(baselineSweepStop)
		}
		stopAlerts(alertsRefreshStop, alertsInactiveStop, alertsVulnStop, alertsRetentionStop, alertsWorker)
		stopTracing()
		if eventBus != nil {
			eventBus.Close()
		}
		log.Info().Msg("TLS service command consumed — exiting for restart")
		os.Exit(1)
	}
}

// stopTracing flushes pending spans on shutdown.
func stopTracing() {
	if tracingShutdown != nil {
		_ = tracingShutdown(context.Background())
	}
}

// alertsInactiveInterval is the node-inactive sweep cadence. Inactivity
// is only observable on a clock, so this trades detection latency
// against query load; 5 minutes matches the rule-refresh fallback.
const alertsInactiveInterval = 5 * time.Minute

// alertsVulnInterval is the vulnerability-finding sweep cadence. Findings
// land in batches when the API worker matches, so a minute is prompt
// without polling hot.
const alertsVulnInterval = time.Minute

// baselineSweepInterval is how often osctrl-tls re-evaluates baselines.
const baselineSweepInterval = time.Minute

// stopAlerts tears the alerting subsystem down on shutdown: stop the
// background loops first (no new rules mid-drain), then drain the
// dispatch queue. All nil-safe for the feature-off path.
func stopAlerts(refreshStop, inactiveStop, vulnStop, retentionStop chan struct{}, worker *alerts.Worker) {
	if refreshStop != nil {
		close(refreshStop)
	}
	if inactiveStop != nil {
		close(inactiveStop)
	}
	if vulnStop != nil {
		close(vulnStop)
	}
	if retentionStop != nil {
		close(retentionStop)
	}
	if worker != nil {
		worker.Close()
	}
}

// watchAlertRules periodically reloads the rule snapshot so edits made
// through the Stage 4 API (or directly in the DB) take effect without a
// restart, and resets the channel sender cache so channel config edits
// rebuild senders. The interval is a fallback; Stage 4's service-command
// refresh will trigger it immediately.
func watchAlertRules(stop <-chan struct{}, mgr *alerts.Manager, store *alerts.Store, dispatcher *alerts.Dispatcher) {
	const interval = 5 * time.Minute
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if err := mgr.LoadSnapshot(store); err != nil {
				log.Err(err).Msg("error refreshing alert rule snapshot")
			}
			if dispatcher != nil {
				dispatcher.Reset()
			}
		}
	}
}

// watchAlertRetention periodically prunes alert_history rows older than
// the configured retention (alert_history_retention_days setting, 30d
// default). Runs once a day — the table grows by dispatched-alert count,
// which is post-cooldown and low-rate, so a daily sweep is ample. Never
// runs on the ingest path.
func watchAlertRetention(stop <-chan struct{}, mgr *alerts.Manager, settingsMgr *settings.Settings) {
	const interval = 24 * time.Hour
	// Prune once shortly after boot so a long-stopped service catches up
	// immediately instead of waiting a full day.
	pruneOnce := func() {
		retention := settingsMgr.AlertHistoryRetentionDays()
		deleted, err := mgr.PruneHistoryWithRetention(retention, time.Now())
		if err != nil {
			log.Err(err).Msg("error pruning alert history")
			return
		}
		if deleted > 0 {
			log.Info().Int64("deleted", deleted).Int64("retention_days", retention).Msg("Pruned alert history")
		}
	}
	pruneOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			pruneOnce()
		}
	}
}

// alertsReloadFn returns a no-arg reload closure for the alerting
// subsystem, or nil when alerts are disabled (the service-command
// watcher then ignores reload-alerts commands).
func alertsReloadFn(mgr *alerts.Manager, store *alerts.Store, dispatcher *alerts.Dispatcher) func() {
	if mgr == nil || store == nil {
		return nil
	}
	return func() {
		if err := mgr.LoadSnapshot(store); err != nil {
			log.Err(err).Msg("error reloading alert rule snapshot")
		}
		if dispatcher != nil {
			dispatcher.Reset()
		}
	}
}

func watchServiceCommands(ctx context.Context, mgr *servicecommands.Manager, cfgMgr *serviceconfig.ServiceConfigManager, sinksMgr *logsinks.LogSinksManager, logTLS *logging.LoggerTLS, settingsMgr *settings.Settings, auditLog *auditlog.AuditLogManager, reloadAlerts func(), restartCh chan<- struct{}, healthMgr *health.Manager, alertsWorker *alerts.Worker, eventBus eventStatsProvider, startedAt time.Time) {
	ticker := time.NewTicker(serviceCommandPollInterval)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Heartbeat rides this loop: no extra goroutine, no extra ticker.
			ticks++
			if shouldHeartbeat(ticks) {
				reportHealth(healthMgr, alertsWorker, eventBus, startedAt, buildVersion)
			}
			cmd, ok, err := mgr.ConsumeNext(config.ServiceTLS, serviceName, time.Now())
			if err != nil {
				log.Err(err).Msg("error checking TLS service commands")
				continue
			}
			if !ok {
				continue
			}
			switch cmd.Action {
			case servicecommands.ActionRestart:
				auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls restart command %s consumed", cmd.CommandID), "local")
				log.Info().Str("command", cmd.CommandID).Msg("Consumed TLS restart command")
				restartCh <- struct{}{}
				return
			case servicecommands.ActionPersistConfig:
				// Writing the file does not affect the running process,
				// so keep polling instead of exiting.
				if err := persistConfigToFile(cfgMgr); err != nil {
					log.Err(err).Str("command", cmd.CommandID).Msg("error persisting TLS config to file")
					auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls persist-config command %s failed: %v", cmd.CommandID, err), "local")
					continue
				}
				auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls persist-config command %s consumed", cmd.CommandID), "local")
				log.Info().Str("command", cmd.CommandID).Msg("Persisted TLS config to file")
			case servicecommands.ActionReloadLogSinks:
				// Hot-reload log sinks without restarting. Re-seed from the
				// service configuration first so reverted rows (Source flipped
				// back to "service" by the API) get their config synced from
				// the current flags/env/YAML, then rebuild the per-environment
				// exporter map and atomically swap it in. The old exporters
				// are closed by ReplaceExporters; in-flight logs to them may
				// be dropped during the swap.
				if err := sinksMgr.Seed(flagParams, settings.NoEnvironmentID); err != nil {
					log.Err(err).Str("command", cmd.CommandID).Msg("error re-seeding log sinks during reload")
					auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls reload-log-sinks command %s failed: %v", cmd.CommandID, err), "local")
					continue
				}
				newExporters, err := sinksMgr.BuildExportersForEnvironments(settingsMgr)
				if err != nil {
					log.Err(err).Str("command", cmd.CommandID).Msg("error rebuilding log sink exporters")
					auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls reload-log-sinks command %s failed: %v", cmd.CommandID, err), "local")
					continue
				}
				logTLS.ReplaceExporters(newExporters)
				auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls reload-log-sinks command %s consumed", cmd.CommandID), "local")
				log.Info().Str("command", cmd.CommandID).Msg("Hot-reloaded log sinks")
			case servicecommands.ActionReloadAlerts:
				// Hot-reload alert rules + channel sender cache. The
				// snapshot swap is atomic; in-flight matches finish
				// against the old ruleset.
				if reloadAlerts == nil {
					log.Warn().Str("command", cmd.CommandID).Msg("reload-alerts ignored — alerting is disabled")
					continue
				}
				reloadAlerts()
				auditLog.SettingsAction(cmd.RequestedBy, fmt.Sprintf("tls reload-alerts command %s consumed", cmd.CommandID), "local")
				log.Info().Str("command", cmd.CommandID).Msg("Hot-reloaded alert rules")
			default:
				log.Warn().Str("command", cmd.CommandID).Msgf("Ignoring unknown TLS service command action %q", cmd.Action)
			}
		}
	}
}

// persistConfigToFile reloads the YAML file from disk, overlays the DB-edited
// sections and writes the result back. Reloading rather than reusing the live
// flagParams keeps the running service's configuration untouched — the
// operator's edits still only take effect on restart.
func persistConfigToFile(cfgMgr *serviceconfig.ServiceConfigManager) error {
	path := flagParams.ConfigFilePath()
	loaded, err := loadYAMLConfiguration(path)
	if err != nil {
		return fmt.Errorf("reload %s: %w", path, err)
	}
	return cfgMgr.PersistToFile(config.ServiceTLS, path, loadedYAMLToServiceParams(loaded, path), settings.NoEnvironmentID)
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
						Value:   "config/" + config.ServiceTLS + ".yml",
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
						Value:   "config/" + config.ServiceTLS + ".yml",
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
					if err := config.GenerateTLSConfigFile(file, flagParams, cmd.Bool("force")); err != nil {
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
			// Service starts!
			osctrlService()
			return nil
		},
	}
	if err := app.Run(context.Background(), os.Args); err != nil {
		fmt.Printf("app.Run error: %s", err.Error())
		os.Exit(1)
	}
}

// registerRoutes registers every osctrl-tls route on mux. enroll is the
// rate-limited enroll handler. Patterns must not overlap without one being
// more specific, or ServeMux panics at startup (see routes_test.go).
func registerRoutes(mux *http.ServeMux, h *handlers.HandlersTLS, p *config.ServiceParameters, enroll http.Handler) {
	// TLS: root
	mux.HandleFunc("GET /", h.RootHandler)
	// TLS: testing
	mux.HandleFunc("GET "+healthPath, h.HealthHandler)
	// TLS: error
	mux.HandleFunc("GET "+errorPath, h.ErrorHandler)
	mux.Handle("POST /{env}/"+environments.DefaultEnrollPath, enroll)
	if p.Osquery.Config {
		mux.Handle("POST /{env}/"+environments.DefaultConfigPath, h.PrometheusMiddleware(http.HandlerFunc(h.ConfigHandler)))
	}
	if p.Osquery.Logger {
		mux.Handle("POST /{env}/"+environments.DefaultLogPath, h.PrometheusMiddleware(http.HandlerFunc(h.LogHandler)))
	}
	if p.Osquery.Query {
		mux.Handle("POST /{env}/"+environments.DefaultQueryReadPath, h.PrometheusMiddleware(http.HandlerFunc(h.QueryReadHandler)))
		mux.Handle("POST /{env}/"+environments.DefaultQueryWritePath, h.PrometheusMiddleware(http.HandlerFunc(h.QueryWriteHandler)))
	}
	if p.Osquery.Carve {
		mux.Handle("POST /{env}/"+environments.DefaultCarverInitPath, h.PrometheusMiddleware(http.HandlerFunc(h.CarveInitHandler)))
		mux.Handle("POST /{env}/"+environments.DefaultCarverBlockPath, h.PrometheusMiddleware(http.HandlerFunc(h.CarveBlockHandler)))
	}
	if h.Santa != nil {
		mux.Handle("POST /{env}/santa/sync/{stage}/{machineid}", h.PrometheusMiddleware(http.HandlerFunc(h.SantaHandler)))
	}
	// TLS: Quick enroll/remove script
	mux.HandleFunc("GET /{env}/{secretpath}/{script}", h.QuickEnrollHandler)
	// TLS: Download enrolling package
	mux.HandleFunc("GET /{env}/{secretpath}/package/{package}", h.EnrollPackageHandler)
	// TLS: Download enrolling package by architecture
	mux.HandleFunc("GET /{env}/{secretpath}/package/{package}/{arch}", h.EnrollPackageHandler)

	// Enable osctrld endpoints
	if p.Osctrld.Enabled {
		log.Info().Msg("Enabling osctrld endpoints")
		// TLS: osctrld retrieve flags
		// Every osctrld route is rate-limited per client address, and an
		// address with too many wrong secrets is blocked per environment.
		osctrld := func(f http.HandlerFunc) http.Handler { return h.OsctrldMiddleware(false, f) }
		mux.Handle("POST /{env}/"+environments.DefaultFlagsPath, osctrld(h.FlagsHandler))
		// TLS: osctrld retrieve certificate
		mux.Handle("POST /{env}/"+environments.DefaultCertPath, osctrld(h.CertHandler))
		// TLS: osctrld verification
		mux.Handle("POST /{env}/"+environments.DefaultVerifyPath, osctrld(h.VerifyHandler))
		// TLS: osctrld retrieve script to install/remove osquery
		mux.Handle("POST /{env}/{action}/{platform}/"+environments.DefaultScriptPath, osctrld(h.ScriptHandler))
		if h.FlagsOverrides != nil {
			// TLS: osctrld health and rollback report
			mux.Handle("POST /{env}/"+environments.DefaultStatusPath, osctrld(h.StatusHandler))
		}
		if h.OsqueryVersions != nil {
			// TLS: osctrld asks which osquery version to run
			mux.Handle("POST /{env}/"+environments.DefaultOsqueryPath, osctrld(h.OsqueryHandler))
		}
		if h.Extensions != nil {
			// TLS: osctrld list and download osquery extensions; downloads
			// also have their own per-address limit
			mux.Handle("POST /{env}/"+environments.DefaultExtensionsPath, osctrld(h.ExtensionsHandler))
			mux.Handle("POST /{env}/"+environments.DefaultExtensionPath, h.OsctrldMiddleware(true, http.HandlerFunc(h.ExtensionDownloadHandler)))
		}
	}

	// Enable configuration endpoints if passed via YAML configuration
	if p.ConfigEndpoints != nil && len(*p.ConfigEndpoints) > 0 {
		log.Info().Msgf("Enabling %d configuration endpoints", len(*p.ConfigEndpoints))
		mux.HandleFunc("POST /{env}/{secret}/"+environments.DefaultConfigEndpointPath, h.OsqueryConfigEndpointHandler)
	}
}
