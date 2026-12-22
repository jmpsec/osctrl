package handlers

import (
	"net/http"
	"time"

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
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/extensions"
	"github.com/jmpsec/osctrl/pkg/fileexplorer"
	"github.com/jmpsec/osctrl/pkg/geoip"
	"github.com/jmpsec/osctrl/pkg/health"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/logsinks"
	"github.com/jmpsec/osctrl/pkg/mfa"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/osqueryversions"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/ratelimit"
	"github.com/jmpsec/osctrl/pkg/santa"
	"github.com/jmpsec/osctrl/pkg/scim"
	"github.com/jmpsec/osctrl/pkg/servicecommands"
	"github.com/jmpsec/osctrl/pkg/serviceconfig"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

const errorContent = "❌"
const okContent = "✅"

type HandlersApi struct {
	DB                 *gorm.DB
	Events             events.Subscriber
	EventsAuthenticate func(*http.Request) bool
	// LogReader is the read side of the status/result/query log store.
	// When the TLS logger writes to S3, this is the S3-backed reader so
	// the API can still surface logs to the frontend. When the logger
	// writes to the DB, this is the legacy GORM-backed reader. nil falls
	// back to h.DB via NewDBLogReader at call time so existing tests
	// that only wire WithDB keep working.
	LogReader     logging.LogReader
	Users         *users.UserManager
	Tags          *tags.TagManager
	Envs          *environments.EnvManager
	EnvCache      *environments.EnvCache
	Nodes         *nodes.NodeManager
	Queries       *queries.Queries
	Console       *console.Manager
	FileExplorer  *fileexplorer.Manager
	Carves        *carves.Carves
	Settings      *settings.Settings
	ServiceConfig *serviceconfig.ServiceConfigManager
	// LogSinks manages the log_sinks table when service-config is
	// enabled. nil when ServiceConfigEnabled is false — the routes are
	// not registered in that case.
	LogSinks *logsinks.LogSinksManager
	// Alerts manages the alert_rules / alert_channels / alert_history
	// tables when --alerts-enabled is set. nil otherwise — the alert
	// routes are not registered in that case.
	Alerts *alerts.Manager
	// Health, when wired via WithHealth, serves /api/v1/health/status. nil
	// means --health-enabled is off: the routes are not registered and the
	// service_status table was never created.
	Health *health.Manager
	// HealthVersions caches the upstream version check so serving the health
	// status never makes an external HTTP call.
	HealthVersions *health.VersionCache
	// versionCheckURL is fetched by the on-demand version check. Empty means
	// the check is disabled. versionCheckLimiter bounds those fetches.
	versionCheckURL     string
	versionCheckLimiter *ratelimit.Limiter
	// StartedAt is this process's boot time, for uptime reporting.
	StartedAt time.Time
	// Redis, when wired via WithRedis, lets the health endpoint PING the
	// cache. nil is reported as "redis is not configured" rather than down.
	Redis *cache.RedisManager
	// AuthProviders holds the live multi-provider registry (OIDC + SAML).
	AuthProviders        *AuthProviderRegistry
	AuthProviderMgr      *authproviders.AuthProviderManager
	ServiceConfigEnabled bool
	LogSinksEnabled      bool
	AuthProvidersEnabled bool
	ServiceCommands      *servicecommands.Manager
	Activity             activityReader
	GeoIP                *geoip.GeoIPResolver
	Posture              *posture.PostureManager
	PostureEnabled       bool
	Vulns                *vulns.Reader      // nil when --vuln-enabled is off
	Baselines            *baselines.Manager // nil when --baseline-enabled is off
	Santa                *santa.Manager     // nil when --santa-enabled is off
	Changes              *changes.Manager
	// SCIM is the identity provider's provisioned users and groups (nil when
	// Santa is disabled).
	SCIM *scim.Manager
	// SantaNotify sends approval request notifications to alert channels. Nil
	// when alerts are off.
	SantaNotify     santaNotifier
	NodeConfig      *nodeconfig.Manager
	FlagsOverrides  *nodeconfig.FlagsManager
	Extensions      *extensions.Manager
	OsqueryVersions *osqueryversions.Manager
	rolloutCache    rolloutProgressCache
	// MFA owns the second-factor tables. Nil disables every MFA route.
	MFA *mfa.Manager
	// WebAuthn is nil when no RP ID or origin could be resolved, which
	// leaves TOTP and recovery codes working and hides passkey support.
	WebAuthn        *mfa.WebAuthn
	MFARequired     bool
	MFAIssuer       string
	ServiceVersion  string
	ServiceName     string
	AuditLog        *auditlog.AuditLogManager
	ApiConfig       *config.APIConfiguration
	DebugHTTP       *zerolog.Logger
	DebugHTTPConfig *config.YAMLConfigurationDebug
	OsqueryTables   []types.OsqueryTable
	OsqueryValues   config.YAMLConfigurationOsquery
	// JWTSecret is the HMAC key used by pkg/auth state-cookie
	// helpers. Populated via WithJWTSecret at handler init. Same
	// bytes the Users manager signs user JWTs with; the auth
	// state-cookie code uses audience claims to segregate uses.
	JWTSecret []byte
	// BasePath is the normalized public URL prefix ("" or "/osctrl"). The
	// reverse proxy strips it, so routes are unprefixed; it is only added to
	// paths sent to the browser (cookie Path, redirects, login URLs).
	BasePath string
	// OIDCEnabled is the global toggle for federated login on
	// osctrl-api. When true, /api/v1/auth/methods advertises OIDC
	// and the OIDC login/callback routes initiate the federated
	// flow. When false, only password auth is offered. OIDC is
	// global because osctrl-api is a single-tenant API surface;
	// per-env identity provider config (if ever needed) would
	// belong on the operator layer, not here.
	OIDCEnabled bool
	// SAMLEnabled is the SAML analogue of OIDCEnabled. Same
	// semantics: global, single-tenant, advertised through
	// /api/v1/auth/methods. OIDC and SAML can both be on
	// simultaneously — the SPA renders one button per advertised
	// method.
	SAMLEnabled bool
	// DBHealth, when wired via WithDBHealth, lets HealthHandler
	// report backend degradation. nil means "no monitor" and the
	// health endpoint reports healthy as before.
	DBHealth backend.DegradedReader
	// RestartCh, when wired via WithRestartCh, is signalled by the
	// ServiceConfigApplyHandler to trigger a graceful shutdown so the
	// process manager restarts the service and picks up DB-edited
	// config. nil means the apply endpoint returns 503.
	RestartCh chan<- struct{}
	// ConfigPersist, when wired via WithConfigPersist, writes this
	// service's DB-edited config sections back to its own YAML file. It
	// lives in main because the YAML loader does. nil means the persist
	// endpoint returns 503 for osctrl-api.
	ConfigPersist func() error
}

type HandlersOption func(*HandlersApi)

func WithDB(db *gorm.DB) HandlersOption {
	return func(h *HandlersApi) {
		h.DB = db
	}
}

// WithLogReader wires a LogReader (DB- or S3-backed). When unset, the
// handlers fall back to NewDBLogReader(h.DB) so tests that only wire
// WithDB behave as before.
func WithLogReader(r logging.LogReader) HandlersOption {
	return func(h *HandlersApi) {
		h.LogReader = r
	}
}

func WithUsers(users *users.UserManager) HandlersOption {
	return func(h *HandlersApi) {
		h.Users = users
	}
}

func WithTags(tags *tags.TagManager) HandlersOption {
	return func(h *HandlersApi) {
		h.Tags = tags
	}
}

func WithEnvs(envs *environments.EnvManager) HandlersOption {
	return func(h *HandlersApi) {
		h.Envs = envs
	}
}

func WithEnvCache(envCache *environments.EnvCache) HandlersOption {
	return func(h *HandlersApi) {
		h.EnvCache = envCache
	}
}

func WithNodes(nodes *nodes.NodeManager) HandlersOption {
	return func(h *HandlersApi) {
		h.Nodes = nodes
	}
}

func WithQueries(queries *queries.Queries) HandlersOption {
	return func(h *HandlersApi) {
		h.Queries = queries
	}
}

func WithConsole(consoleManager *console.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Console = consoleManager
	}
}

func WithFileExplorer(fileExplorerManager *fileexplorer.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.FileExplorer = fileExplorerManager
	}
}

func WithCarves(carves *carves.Carves) HandlersOption {
	return func(h *HandlersApi) {
		h.Carves = carves
	}
}

func WithSettings(settings *settings.Settings) HandlersOption {
	return func(h *HandlersApi) {
		h.Settings = settings
	}
}

func WithServiceConfig(mgr *serviceconfig.ServiceConfigManager) HandlersOption {
	return func(h *HandlersApi) {
		h.ServiceConfig = mgr
	}
}

// WithLogSinks wires the log_sinks manager. Only meaningful when
// ServiceConfigEnabled is also true; the routes are gated on that
// flag in cmd/api/main.go.
func WithLogSinks(mgr *logsinks.LogSinksManager) HandlersOption {
	return func(h *HandlersApi) {
		h.LogSinks = mgr
	}
}

// WithAlerts wires the alerts manager. Only meaningful when
// AlertsEnabled is also true; the routes are gated on that flag in
// cmd/api/main.go.
func WithAlerts(mgr *alerts.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Alerts = mgr
	}
}

// WithHealth wires the health manager. Only meaningful when
// --health-enabled is also set; the routes are gated on that flag in
// cmd/api/main.go.
func WithHealth(mgr *health.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Health = mgr
	}
}

// WithHealthVersions wires the cached upstream version check.
func WithHealthVersions(c *health.VersionCache) HandlersOption {
	return func(h *HandlersApi) {
		h.HealthVersions = c
	}
}

// WithVersionCheck enables the on-demand version check against url, at most
// once a minute for the whole process.
func WithVersionCheck(url string) HandlersOption {
	return func(h *HandlersApi) {
		h.versionCheckURL = url
		h.versionCheckLimiter = ratelimit.New(1, versionCheckInterval, 2*versionCheckInterval)
	}
}

// WithStartedAt records this process's boot time for uptime reporting.
func WithStartedAt(t time.Time) HandlersOption {
	return func(h *HandlersApi) {
		h.StartedAt = t
	}
}

// WithRedis wires the Redis manager so the health endpoint can PING the
// cache.
func WithRedis(rm *cache.RedisManager) HandlersOption {
	return func(h *HandlersApi) {
		h.Redis = rm
	}
}

// WithAuthProviders wires the auth provider registry and manager.
func WithAuthProviders(reg *AuthProviderRegistry, mgr *authproviders.AuthProviderManager) HandlersOption {
	return func(h *HandlersApi) {
		h.AuthProviders = reg
		h.AuthProviderMgr = mgr
	}
}

func WithServiceCommands(mgr *servicecommands.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.ServiceCommands = mgr
	}
}

func WithActivityReader(ar activityReader) HandlersOption {
	return func(h *HandlersApi) {
		h.Activity = ar
	}
}

func WithGeoIP(g *geoip.GeoIPResolver) HandlersOption {
	return func(h *HandlersApi) {
		h.GeoIP = g
	}
}

func WithPosture(pm *posture.PostureManager) HandlersOption {
	return func(h *HandlersApi) {
		h.Posture = pm
	}
}

// WithNodeConfig wires the per-node osquery configuration override manager.
func WithNodeConfig(m *nodeconfig.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.NodeConfig = m
	}
}

// WithFlagsOverrides wires the per-node osquery flags override manager.
func WithFlagsOverrides(m *nodeconfig.FlagsManager) HandlersOption {
	return func(h *HandlersApi) {
		h.FlagsOverrides = m
	}
}

// WithOsqueryVersions wires the osquery version library, targets and pins.
func WithOsqueryVersions(m *osqueryversions.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.OsqueryVersions = m
	}
}

// WithExtensions wires the osquery extensions library.
func WithExtensions(m *extensions.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Extensions = m
	}
}

// WithChanges wires the store of changes waiting for a second admin.
func WithChanges(m *changes.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Changes = m
	}
}

// WithSCIM wires the SCIM store (nil when Santa is disabled).
func WithSCIM(m *scim.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.SCIM = m
	}
}

// WithSanta wires the Santa manager (nil when disabled).
func WithSanta(m *santa.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Santa = m
	}
}

// WithSantaNotifier sends Santa approval request notifications through the
// alert channels of mgr. A nil mgr (alerts off) leaves notifications off.
func WithSantaNotifier(mgr *alerts.Manager) HandlersOption {
	return func(h *HandlersApi) {
		if mgr != nil {
			h.SantaNotify = alerts.NewDispatcher(mgr)
		}
	}
}

// WithVulns wires the vulnerability read model (nil when disabled).
func WithVulns(r *vulns.Reader) HandlersOption {
	return func(h *HandlersApi) {
		h.Vulns = r
	}
}

// WithBaselines wires the baseline manager (nil when disabled).
func WithBaselines(m *baselines.Manager) HandlersOption {
	return func(h *HandlersApi) {
		h.Baselines = m
	}
}

func WithPostureEnabled(enabled bool) HandlersOption {
	return func(h *HandlersApi) {
		h.PostureEnabled = enabled
	}
}

func WithServiceConfigEnabled(enabled bool) HandlersOption {
	return func(h *HandlersApi) {
		h.ServiceConfigEnabled = enabled
	}
}

func WithLogSinksEnabled(enabled bool) HandlersOption {
	return func(h *HandlersApi) {
		h.LogSinksEnabled = enabled
	}
}

func WithAuthProvidersEnabled(enabled bool) HandlersOption {
	return func(h *HandlersApi) {
		h.AuthProvidersEnabled = enabled
	}
}

// WithMFA wires the second-factor manager, the (optional) WebAuthn relying
// party and the deployment-wide requirement switch.
func WithMFA(manager *mfa.Manager, webAuthn *mfa.WebAuthn, required bool, issuer string) HandlersOption {
	return func(h *HandlersApi) {
		h.MFA = manager
		h.WebAuthn = webAuthn
		h.MFARequired = required
		h.MFAIssuer = issuer
	}
}

func WithVersion(version string) HandlersOption {
	return func(h *HandlersApi) {
		h.ServiceVersion = version
	}
}

func WithName(name string) HandlersOption {
	return func(h *HandlersApi) {
		h.ServiceName = name
	}
}

func WithAuditLog(auditLog *auditlog.AuditLogManager) HandlersOption {
	return func(h *HandlersApi) {
		h.AuditLog = auditLog
	}
}

func WithOsqueryValues(values config.YAMLConfigurationOsquery) HandlersOption {
	return func(h *HandlersApi) {
		h.OsqueryValues = values
	}
}

func WithOsqueryTables(tables []types.OsqueryTable) HandlersOption {
	return func(h *HandlersApi) {
		h.OsqueryTables = tables
	}
}

func WithDebugHTTP(cfg *config.YAMLConfigurationDebug) HandlersOption {
	return func(h *HandlersApi) {
		h.DebugHTTPConfig = cfg
		h.DebugHTTP = nil
		if cfg.EnableHTTP {
			l, err := logging.CreateDebugHTTP(config.LocalLogger{
				FilePath:   cfg.HTTPFile,
				MaxSize:    25,
				MaxBackups: 5,
				MaxAge:     10,
				Compress:   true,
			})
			if err != nil {
				log.Err(err).Msg("error creating debug HTTP logger")
				l = nil
				h.DebugHTTPConfig.EnableHTTP = false
			}
			h.DebugHTTP = l
		}
	}
}

// WithJWTSecret attaches the HMAC key for auth state-cookie signing.
// MUST be the same secret pkg/users uses for user JWTs; the
// audience claim ("osctrl-auth-state" vs "osctrl-api") segregates
// the two purposes so sharing the underlying secret is safe.
func WithJWTSecret(secret []byte) HandlersOption {
	return func(h *HandlersApi) {
		h.JWTSecret = secret
	}
}

// WithBasePath sets the public URL prefix (already normalized with
// config.NormalizeBasePath).
func WithBasePath(p string) HandlersOption {
	return func(h *HandlersApi) {
		h.BasePath = p
	}
}

// pub prefixes an absolute in-app path with the public base path.
func (h *HandlersApi) pub(p string) string {
	return h.BasePath + p
}

// WithOIDC toggles the global OIDC routes and the
// /api/v1/auth/methods response. Pass true at startup when the
// operator has configured an OIDC provider. When false,
// /api/v1/auth/methods returns password-only so the SPA renders
// the password form alone.
func WithOIDC(enabled bool) HandlersOption {
	return func(h *HandlersApi) {
		h.OIDCEnabled = enabled
	}
}

// WithSAML toggles the global SAML routes and the
// /api/v1/auth/methods response. SAML analogue of WithOIDC; the
// two can be enabled simultaneously.
func WithSAML(enabled bool) HandlersOption {
	return func(h *HandlersApi) {
		h.SAMLEnabled = enabled
	}
}

// WithDBHealth wires a DB health monitor so HealthHandler can
// report backend degradation (HTTP 204) instead of always reporting
// 200. Pass nil to keep the legacy "always healthy" behavior.
func WithDBHealth(hl backend.DegradedReader) HandlersOption {
	return func(h *HandlersApi) {
		h.DBHealth = hl
	}
}

func WithRestartCh(ch chan<- struct{}) HandlersOption {
	return func(h *HandlersApi) {
		h.RestartCh = ch
	}
}

func WithConfigPersist(fn func() error) HandlersOption {
	return func(h *HandlersApi) {
		h.ConfigPersist = fn
	}
}

// CreateHandlersApi to initialize the Admin handlers struct
func CreateHandlersApi(opts ...HandlersOption) *HandlersApi {
	h := &HandlersApi{}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// logReader returns the wired LogReader, falling back to a DB-backed
// reader over h.DB so existing tests that only set WithDB keep working.
func (h *HandlersApi) logReader() logging.LogReader {
	if h.LogReader != nil {
		return h.LogReader
	}
	return logging.NewDBLogReader(h.DB)
}
