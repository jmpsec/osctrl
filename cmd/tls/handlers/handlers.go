package handlers

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/console"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/extensions"
	"github.com/jmpsec/osctrl/pkg/fileexplorer"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/osqueryversions"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/ratelimit"
	"github.com/jmpsec/osctrl/pkg/santa"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	// osquery version
	defOsqueryVersion = version.OsqueryVersion
	// path for enroll packages
	enrollPackagesPath = "packages"
)

// Valid values for actions in handlers
var validAction = map[string]bool{
	settings.ScriptEnroll: true,
	settings.ScriptRemove: true,
}

const consoleSessionFreshness = cache.SessionFreshness

// Valid values for enroll packages
var validEnrollPackage = map[string]bool{
	settings.PackageDeb: true,
	settings.PackageRpm: true,
	settings.PackageMsi: true,
	settings.PackagePkg: true,
}

// Valid values for platforms in handlers
var validPlatform = map[string]bool{
	settings.PlatformDarwin:  true,
	settings.PlatformLinux:   true,
	settings.PlatformWindows: true,
}

// HandlersTLS to keep all handlers for TLS
type HandlersTLS struct {
	Envs            *environments.EnvManager
	EnvCache        *environments.EnvCache
	Nodes           *nodes.NodeManager
	Tags            *tags.TagManager
	Queries         *queries.Queries
	Carves          *carves.Carves
	Settings        *settings.Settings
	SettingsCache   *settings.RedisSettingsCache
	SessionHints    *cache.SessionHints
	Logs            *logging.LoggerTLS
	WriteHandler    *batchWriter
	ActivityWriter  *activityWriter
	Posture         *posture.PostureManager
	Vulns           *vulns.Inventory // nil when --vuln-enabled is off: osctrl:vuln: results are discarded
	Baselines       *baselines.Store // nil when --baseline-enabled is off: osctrl:baseline: results are not stored
	Santa           *santa.Manager   // nil when --santa-enabled is off: no Santa route is registered
	santaAuditCap   *ratelimit.Limiter
	OsqueryValues   *config.YAMLConfigurationOsquery
	ConfigEndpoints *config.YAMLConfigurationEndpoints
	DebugHTTP       *zerolog.Logger
	DebugHTTPConfig *config.YAMLConfigurationDebug
	AuditLog        *auditlog.AuditLogManager
	NodeConfig      *nodeconfig.Manager      // nil: per-node config overrides are inert
	FlagsOverrides  *nodeconfig.FlagsManager // nil: per-node flags overrides are inert
	Extensions      *extensions.Manager      // nil: osctrld extension routes are not registered
	OsqueryVersions *osqueryversions.Manager // nil: the osctrld osquery version route is not registered
	OsctrldLimits   *OsctrldLimits           // nil: osctrld routes are not rate-limited
	// DBHealth, when wired via WithDBHealth, lets HealthHandler
	// report backend degradation. nil means "no monitor" and the
	// health endpoint reports healthy as before.
	DBHealth backend.DegradedReader
}

// TLSResponse to be returned to requests
type TLSResponse struct {
	Message string `json:"message"`
}

// Option to pass to creator
type Option func(*HandlersTLS)

// WithEnvs to pass value as option
func WithEnvs(envs *environments.EnvManager) Option {
	return func(h *HandlersTLS) {
		h.Envs = envs
	}
}

// WithEnvCache sets a pre-built EnvCache (e.g., one with a Redis-backed
// invalidation check wired in). When provided, CreateHandlersTLS skips
// the default NewEnvCache call.
func WithEnvCache(ec *environments.EnvCache) Option {
	return func(h *HandlersTLS) {
		h.EnvCache = ec
	}
}

// WithDBHealth wires a DB health monitor so HealthHandler can report
// backend degradation (HTTP 204) instead of always reporting 200.
// Pass nil to keep the legacy "always healthy" behavior.
func WithDBHealth(hl backend.DegradedReader) Option {
	return func(h *HandlersTLS) {
		h.DBHealth = hl
	}
}

// WithSettings to pass value as option
func WithSettings(settings *settings.Settings) Option {
	return func(h *HandlersTLS) {
		h.Settings = settings
	}
}

// WithSettingsCache to pass Redis-backed TLS settings cache
func WithSettingsCache(settingsCache *settings.RedisSettingsCache) Option {
	return func(h *HandlersTLS) {
		h.SettingsCache = settingsCache
	}
}

// WithSessionHints shares interactive session polling hints with the API.
func WithSessionHints(hints *cache.SessionHints) Option {
	return func(h *HandlersTLS) {
		h.SessionHints = hints
	}
}

// WithNodeConfig enables per-node osquery configuration overrides.
func WithNodeConfig(m *nodeconfig.Manager) Option {
	return func(h *HandlersTLS) {
		h.NodeConfig = m
	}
}

// WithFlagsOverrides enables per-node osquery flags overrides for osctrld.
func WithFlagsOverrides(m *nodeconfig.FlagsManager) Option {
	return func(h *HandlersTLS) {
		h.FlagsOverrides = m
	}
}

// WithExtensions enables serving osquery extensions to osctrld.
func WithExtensions(m *extensions.Manager) Option {
	return func(h *HandlersTLS) {
		h.Extensions = m
	}
}

// WithOsqueryVersions enables telling osctrld which osquery version to run.
func WithOsqueryVersions(m *osqueryversions.Manager) Option {
	return func(h *HandlersTLS) {
		h.OsqueryVersions = m
	}
}

// WithNodes to pass value as option
func WithNodes(nodes *nodes.NodeManager) Option {
	return func(h *HandlersTLS) {
		h.Nodes = nodes
	}
}

// WithTags to pass value as option
func WithTags(tags *tags.TagManager) Option {
	return func(h *HandlersTLS) {
		h.Tags = tags
	}
}

// WithQueries to pass value as option
func WithQueries(queries *queries.Queries) Option {
	return func(h *HandlersTLS) {
		h.Queries = queries
	}
}

// WithCarves to pass value as option
func WithCarves(carves *carves.Carves) Option {
	return func(h *HandlersTLS) {
		h.Carves = carves
	}
}

// WithLogs to pass value as option
func WithLogs(logs *logging.LoggerTLS) Option {
	return func(h *HandlersTLS) {
		h.Logs = logs
	}
}

// WithWriteHandler to pass value as option
func WithWriteHandler(writeHandler *batchWriter) Option {
	return func(h *HandlersTLS) {
		h.WriteHandler = writeHandler
	}
}

// WithActivityWriter to pass value as option
func WithActivityWriter(activityWriter *activityWriter) Option {
	return func(h *HandlersTLS) {
		h.ActivityWriter = activityWriter
	}
}

func WithPosture(pm *posture.PostureManager) Option {
	return func(h *HandlersTLS) {
		h.Posture = pm
	}
}

// WithVulns wires the vulnerability inventory store (nil when disabled).
func WithVulns(inv *vulns.Inventory) Option {
	return func(h *HandlersTLS) {
		h.Vulns = inv
	}
}

// WithBaselines wires the baseline evidence store (nil when disabled).
func WithBaselines(s *baselines.Store) Option {
	return func(h *HandlersTLS) {
		h.Baselines = s
	}
}

// WithSanta wires the Santa sync manager (nil when disabled).
func WithSanta(m *santa.Manager) Option {
	return func(h *HandlersTLS) {
		h.Santa = m
		h.santaAuditCap = ratelimit.New(santaAuditPerHour, time.Hour, 2*time.Hour)
	}
}

// osqueryVersion returns the osquery version this deployment wants nodes to
// run: the configured one when set, otherwise the version osctrl was built
// against. The --osquery-version flag ("Version of osquery to be used") had no
// reader at all, so pinning a version in the config changed nothing and nodes
// were told the compile-time value regardless.
func (h *HandlersTLS) osqueryVersion() string {
	if h.OsqueryValues != nil {
		if v := strings.TrimSpace(h.OsqueryValues.Version); v != "" {
			return v
		}
	}
	return defOsqueryVersion
}

// osquerySHA256 returns the configured digest of the osquery package, or an
// empty string when none is set. Empty is deliberate and safe: osctrld then
// falls back to its own --osquery-sha256 and, failing that, refuses to install
// an unverified package.
func (h *HandlersTLS) osquerySHA256() string {
	if h.OsqueryValues == nil {
		return ""
	}
	return strings.TrimSpace(h.OsqueryValues.SHA256)
}

// WithOsqueryValues to pass osquery configuration values
func WithOsqueryValues(values *config.YAMLConfigurationOsquery) Option {
	return func(h *HandlersTLS) {
		h.OsqueryValues = values
	}
}

// WithConfigEndpoints to pass configuration endpoints values
func WithConfigEndpoints(endpoints *config.YAMLConfigurationEndpoints) Option {
	return func(h *HandlersTLS) {
		h.ConfigEndpoints = endpoints
	}
}

// WithDebugHTTP to pass debug HTTP configuration values
func WithDebugHTTP(cfg *config.YAMLConfigurationDebug) Option {
	return func(h *HandlersTLS) {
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

// WithAuditLog passes the audit-log manager so the TLS service can record
// failed enrollment attempts for SoC alerting.
func WithAuditLog(al *auditlog.AuditLogManager) Option {
	return func(h *HandlersTLS) {
		h.AuditLog = al
	}
}

// CreateHandlersTLS to initialize the TLS handlers struct
func CreateHandlersTLS(opts ...Option) *HandlersTLS {
	h := &HandlersTLS{}
	for _, opt := range opts {
		opt(h)
	}
	if h.Envs != nil && h.EnvCache == nil {
		h.EnvCache = environments.NewEnvCache(*h.Envs)
	}
	if h.AuditLog == nil {
		// Defensive — handlers call h.AuditLog.FailedEnroll(...). Disabled
		// manager is a no-op so we don't have to nil-check at every site.
		h.AuditLog = &auditlog.AuditLogManager{Enabled: false}
	}
	return h
}

// shouldDebugHTTP reports whether a request whose originating node UUID is
// `uuid` should be dumped to the debug HTTP log. It encodes the per-host
// filter introduced to make debug HTTP usable on busy servers:
//
//   - EnableHTTP off → never dump.
//   - TargetHostIdentifier empty → this returns false; the legacy "dump
//     everything" path is handled inline at the top of each handler
//     (gated on `TargetHostIdentifier == ""`), so non-empty-filter mode
//     stays byte-for-byte identical to the previous behavior.
//   - TargetHostIdentifier set → dump only when uuid matches, case-
//     insensitively. A zero uuid (failed node lookup / invalid key) never
//     matches, so anonymous or malformed traffic is excluded from the
//     filtered dump — which is the intent.
//
// Node UUIDs are stored uppercase and the osquery host_identifier may
// arrive in any case, so EqualFold is used on both sides.
func (h *HandlersTLS) shouldDebugHTTP(uuid string) bool {
	if h.DebugHTTPConfig == nil || !h.DebugHTTPConfig.EnableHTTP {
		return false
	}
	if h.DebugHTTPConfig.TargetHostIdentifier == "" {
		return false
	}
	return uuid != "" && strings.EqualFold(uuid, h.DebugHTTPConfig.TargetHostIdentifier)
}

// debugHTTPAll reports whether the legacy "dump every request" path
// should run at the top of a handler. It is true only when HTTP debug is
// enabled and no per-host filter is configured; in that mode behavior is
// identical to the previous implementation (full dump before the body is
// parsed, including malformed bodies). When a filter is set this returns
// false and the handler instead dumps only matching requests after the
// node has been identified, via shouldDebugHTTP + DebugHTTPDumpWithBody.
func (h *HandlersTLS) debugHTTPAll() bool {
	return h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP && h.DebugHTTPConfig.TargetHostIdentifier == ""
}

func (h *HandlersTLS) allowsAcceleratedQueries(queryAccelerated bool) bool {
	return queryAccelerated && h.OsqueryValues != nil && h.OsqueryValues.Accelerated
}

func (h *HandlersTLS) shouldAccelerateQueryRead(node nodes.OsqueryNode, queryAccelerated bool) bool {
	if h.OsqueryValues == nil || !h.OsqueryValues.Accelerated {
		return false
	}
	if queryAccelerated {
		return true
	}
	return h.hasActiveConsoleSession(node) || h.hasActiveFileExplorerSession(node)
}

func (h *HandlersTLS) hasActiveConsoleSession(node nodes.OsqueryNode) bool {
	if h.OsqueryValues == nil || !h.OsqueryValues.Console {
		return false
	}
	return h.hasActiveSession(node, "console", &console.Session{})
}

func (h *HandlersTLS) hasActiveFileExplorerSession(node nodes.OsqueryNode) bool {
	if h.OsqueryValues == nil || !h.OsqueryValues.FileExplorer {
		return false
	}
	return h.hasActiveSession(node, "fileexplorer", &fileexplorer.Session{})
}

func (h *HandlersTLS) hasActiveSession(node nodes.OsqueryNode, kind string, model any) bool {
	if node.ID == 0 || node.UUID == "" || node.EnvironmentID == 0 || h.Queries == nil || h.Queries.DB == nil {
		return false
	}
	active, err := h.SessionHints.Active(context.Background(), kind, node.EnvironmentID, node.ID, node.UUID, func() (time.Time, error) {
		var session struct{ UpdatedAt time.Time }
		err := h.Queries.DB.Model(model).Select("updated_at").
			Where("node_id = ? AND node_uuid = ? AND environment_id = ? AND active = ? AND updated_at >= ?", node.ID, node.UUID, node.EnvironmentID, true, time.Now().Add(-consoleSessionFreshness)).
			Order("updated_at DESC").Limit(1).Find(&session).Error
		return session.UpdatedAt, err
	})
	if err != nil {
		log.Debug().Err(err).Str("kind", kind).Msg("error checking active session for accelerated query read")
		return false
	}
	return active
}

func (h *HandlersTLS) acceleratedSeconds(ctx context.Context) int {
	if h.SettingsCache != nil {
		values, err := h.SettingsCache.GetMap(ctx)
		if err == nil {
			if value, ok := values[settings.AcceleratedSeconds]; ok {
				return int(value.Integer)
			}
		}
	}
	if h.Settings != nil {
		value, err := h.Settings.GetInteger(config.ServiceTLS, settings.AcceleratedSeconds, settings.NoEnvironmentID)
		if err == nil {
			return int(value)
		}
	}
	return 0
}

func (h *HandlersTLS) PrometheusMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := NewResponseWriter(w)
		next.ServeHTTP(rw, r)

		duration := time.Since(start).Seconds()
		// r.Pattern is the registered route, not the raw path: {env} is
		// caller-chosen and would add a label set per distinct value.
		requestDuration.WithLabelValues(r.Method, r.Pattern, strconv.Itoa(rw.statusCode)).Observe(duration)
	})
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func NewResponseWriter(w http.ResponseWriter) *responseWriter {
	return &responseWriter{w, http.StatusOK}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}
