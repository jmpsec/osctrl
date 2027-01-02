package config

import (
	"time"
)

const YAMLConfigType = "yaml"
const YAMLDBType = "db"

// Types of services
const (
	ServiceTLS string = "tls"
	ServiceAPI string = "api"
)

const (
	// log levels
	LogLevelDebug string = "debug"
	LogLevelInfo  string = "info"
	LogLevelWarn  string = "warn"
	LogLevelError string = "error"
	// log formats
	LogFormatConsole string = "console"
	LogFormatJSON    string = "json"
)

// Types of authentication
const (
	AuthNone  string = "none"
	AuthJSON  string = "json"
	AuthDB    string = "db"
	AuthSAML  string = "saml"
	AuthJWT   string = "jwt"
	AuthOAuth string = "oauth"
	AuthOIDC  string = "oidc"
)

// Types of logging
const (
	LoggingNone     string = "none"
	LoggingStdout   string = "stdout"
	LoggingFile     string = "file"
	LoggingDB       string = "db"
	LoggingGraylog  string = "graylog"
	LoggingSplunk   string = "splunk"
	LoggingLogstash string = "logstash"
	LoggingKinesis  string = "kinesis"
	LoggingS3       string = "s3"
	LoggingKafka    string = "kafka"
	LoggingElastic  string = "elastic"
	LoggingHTTP     string = "http"
)

// Types of carver
const (
	CarverLocal string = "local"
	CarverDB    string = "db"
	CarverS3    string = "s3"
)

// Types of backend
const (
	DBTypePostgres string = "postgres"
	DBTypeMySQL    string = "mysql"
	DBTypeSQLite   string = "sqlite"
)

// TLSConfiguration to hold osctrl-tls configuration values. Required sections
// (service, db, redis) are value types; optional sections are pointers so a
// minimal YAML file can omit them and the service falls back to DB-stored or
// zero-valued defaults.
type TLSConfiguration struct {
	// Version of the configuration schema this file was written for.
	// Checked against ConfigVersion at load time; see version.go.
	Version int                      `mapstructure:"version"`
	Service YAMLConfigurationService `mapstructure:"service"`
	DB      YAMLConfigurationDB      `mapstructure:"db"`
	Redis   YAMLConfigurationRedis   `mapstructure:"redis"`
	// Optional sections — nil when absent from the YAML file. The service
	// boot code and serviceconfig.Resolve handle nil gracefully.
	BatchWriter     *YAMLConfigurationWriter     `mapstructure:"batchWriter"`
	Osquery         *YAMLConfigurationOsquery    `mapstructure:"osquery"`
	ConfigEndpoints *YAMLConfigurationEndpoints  `mapstructure:"configEndpoints"`
	Osctrld         *YAMLConfigurationOsctrld    `mapstructure:"osctrld"`
	Metrics         *YAMLConfigurationMetrics    `mapstructure:"metrics"`
	TLS             *YAMLConfigurationTLS        `mapstructure:"tls"`
	Logger          *YAMLConfigurationLogger     `mapstructure:"logger"`
	Carver          *YAMLConfigurationCarver     `mapstructure:"carver"`
	Debug           *YAMLConfigurationDebug      `mapstructure:"debug"`
	RateLimits      *YAMLConfigurationRateLimits `mapstructure:"rateLimits"`
}

// APIConfiguration to hold osctrl-api configuration values. Required sections
// (service, db, redis) are value types; optional sections are pointers.
type APIConfiguration struct {
	// Version of the configuration schema this file was written for.
	// Checked against ConfigVersion at load time; see version.go.
	Version int                      `mapstructure:"version"`
	Service YAMLConfigurationService `mapstructure:"service"`
	DB      YAMLConfigurationDB      `mapstructure:"db"`
	Redis   YAMLConfigurationRedis   `mapstructure:"redis"`
	// Optional sections — nil when absent from the YAML file.
	Osquery    *YAMLConfigurationOsquery    `mapstructure:"osquery"`
	SAML       *YAMLConfigurationSAML       `mapstructure:"saml"`
	OIDC       *YAMLConfigurationOIDC       `mapstructure:"oidc"`
	JWT        *YAMLConfigurationJWT        `mapstructure:"jwt"`
	TLS        *YAMLConfigurationTLS        `mapstructure:"tls"`
	Logger     *YAMLConfigurationLogger     `mapstructure:"logger"`
	Carver     *YAMLConfigurationCarver     `mapstructure:"carver"`
	Debug      *YAMLConfigurationDebug      `mapstructure:"debug"`
	MCP        *YAMLConfigurationMCP        `mapstructure:"mcp"`
	Metrics    *YAMLConfigurationMetrics    `mapstructure:"metrics"`
	RateLimits *YAMLConfigurationRateLimits `mapstructure:"rateLimits"`
}

// YAMLConfigurationService to hold the service configuration values
type YAMLConfigurationService struct {
	Listener  string `yaml:"listener"`
	Port      int    `yaml:"port"`
	LogLevel  string `yaml:"logLevel"`
	LogFormat string `yaml:"logFormat"`
	Host      string `yaml:"host"`
	// GeoIPDBPath is the path to a MaxMind GeoLite2-Country .mmdb file.
	// When set, the API resolves node IP addresses to country codes and
	// includes them in the node API response. When empty (default), the
	// feature is disabled and no country codes are returned.
	GeoIPDBPath string `yaml:"geoipDBPath"`
	// PostureEnabled controls whether the security & compliance posture
	// system is active. When false (default), the entire posture
	// subsystem is disabled — no ingestion, no API endpoints.
	PostureEnabled bool `yaml:"postureEnabled"`
	// PostureQueryPrefix is the prefix that identifies scheduled queries
	// whose result logs are ingested as node posture data. Only used
	// when PostureEnabled is true.
	PostureQueryPrefix string `yaml:"postureQueryPrefix"`
	// AlertsEnabled controls whether the alerting subsystem is active.
	// When false (default), osctrl-tls does not evaluate alert rules on
	// the log ingest path, does not load rule snapshots, and the
	// alert tables are not created. The feature is fully inert —
	// enabling requires a service restart (same as PostureEnabled).
	AlertsEnabled bool `yaml:"alertsEnabled"`
	// HealthEnabled controls whether the health/system-status subsystem is
	// active. When false (default) no health manager is constructed, so the
	// service_status table is never created, osctrl-tls writes no
	// heartbeat, and the /api/v1/health routes are not registered.
	HealthEnabled bool `yaml:"healthEnabled"`
	// VersionCheck controls the outbound request to VersionCheckURL
	// that compares this build with the suggested release, at startup and,
	// in osctrl-api with HealthEnabled, for the health page. Defaults to
	// true; set false on hosts without outbound internet access.
	VersionCheck bool `yaml:"versionCheck"`
	// VersionCheckURL is where the version check fetches release data from,
	// for hosts that can only reach an internal mirror. Empty means
	// version.VersionDataURL. Unused when VersionCheck is false.
	VersionCheckURL string `yaml:"versionCheckURL"`
	// VulnEnabled controls the vulnerability monitoring subsystem. When false
	// (default) osctrl-tls discards osctrl:vuln:* query results, osctrl-api
	// registers no /api/v1/vulnerabilities routes and starts no feed sync, and
	// none of the vulnerability tables are created. Requires a restart.
	VulnEnabled bool `yaml:"vulnEnabled"`
	// BaselineEnabled controls baseline drift detection. When false (default)
	// osctrl-tls stores no osctrl:baseline:* results and runs no sweep,
	// osctrl-api registers no baseline routes, and none of the baseline tables
	// are created. Requires a restart.
	BaselineEnabled bool `yaml:"baselineEnabled"`
	// SantaEnabled controls the Santa sync server. When false (default) no
	// Santa routes are registered and no Santa tables are created. Requires a restart.
	SantaEnabled bool `yaml:"santaEnabled"`
	// VulnOSVURL is the base URL of the OSV data bucket, or of an internal
	// mirror with the same layout. Consumed by osctrl-api only.
	VulnOSVURL string `yaml:"vulnOSVURL"`
	// VulnKEVURL is the CISA Known Exploited Vulnerabilities JSON feed, or a
	// mirror of it. Consumed by osctrl-api only.
	VulnKEVURL string `yaml:"vulnKEVURL"`
	// VulnEcosystems is a comma-separated list of OSV ecosystem directories
	// to sync ("Debian,PyPI"). Empty syncs the ecosystems the fleet reports.
	VulnEcosystems string `yaml:"vulnEcosystems"`
	// VulnSyncHours is how often advisory feeds are refreshed.
	VulnSyncHours int `yaml:"vulnSyncHours"`
	// VulnRetentionDays is how long resolved findings are kept.
	VulnRetentionDays int `yaml:"vulnRetentionDays"`
	// VulnMaxDownloadMB caps any single feed download.
	VulnMaxDownloadMB int `yaml:"vulnMaxDownloadMB"`
	// VulnNVDEnabled adds NVD CVE data and CPE matching of Windows programs,
	// macOS apps, Homebrew and Chocolatey packages. Matches are "possible"
	// findings: shown, never alerted on or scored. Consumed by osctrl-api only.
	VulnNVDEnabled bool `yaml:"vulnNVDEnabled"`
	// VulnNVDURL is the NVD CVE API 2.0 endpoint, or a mirror of it.
	VulnNVDURL string `yaml:"vulnNVDURL"`
	// VulnNVDAPIKey raises the NVD request rate tenfold. Optional, and a
	// secret: prefer the VULN_NVD_API_KEY environment variable. json:"-"
	// keeps it out of service_config, which admins can read and edit.
	VulnNVDAPIKey string `yaml:"vulnNVDAPIKey" json:"-"`
	// SantaVirusTotalKey turns on the VirusTotal risk check for Santa
	// approvals and votes. A secret like VulnNVDAPIKey: prefer the
	// SANTA_VIRUSTOTAL_KEY environment variable. Consumed by osctrl-api only.
	SantaVirusTotalKey string `yaml:"santaVirusTotalKey" json:"-"`
	// SantaVirusTotalThreshold is how many engines must flag a file for the
	// VirusTotal check to report it flagged.
	SantaVirusTotalThreshold int `yaml:"santaVirusTotalThreshold"`
	// SantaRiskWebhookURL turns on a custom HTTP risk check. Treated as a
	// secret (it may carry a token), so it stays out of service_config.
	SantaRiskWebhookURL string `yaml:"santaRiskWebhookURL" json:"-"`
	// SantaRiskWebhookSecret signs the webhook request body (HMAC-SHA256).
	SantaRiskWebhookSecret string `yaml:"santaRiskWebhookSecret" json:"-"`
	// SantaRiskTTLHours is how long a risk verdict is cached.
	SantaRiskTTLHours int `yaml:"santaRiskTTLHours"`
	// SantaRiskTimeoutSeconds bounds each risk check request.
	SantaRiskTimeoutSeconds int `yaml:"santaRiskTimeoutSeconds"`
	// EventsEnabled enables best-effort SSE invalidation notifications.
	EventsEnabled bool `yaml:"eventsEnabled"`
	// EventsNamespace must be shared by API/TLS and unique within Redis.
	EventsNamespace string `yaml:"eventsNamespace"`
	// TracingEnabled turns on OpenTelemetry tracing for this service.
	TracingEnabled bool `yaml:"tracingEnabled"`
	// TracingEndpoint is the OTLP HTTP endpoint (host:port or URL). Empty uses
	// the standard OTEL_EXPORTER_OTLP_* environment variables.
	TracingEndpoint string `yaml:"tracingEndpoint"`
	// TracingInsecure disables TLS for the OTLP exporter. http:// endpoints
	// imply this automatically.
	TracingInsecure bool `yaml:"tracingInsecure"`
	// TracingSampleRatio is the parent-based trace-id sampling ratio (0..1).
	TracingSampleRatio float64 `yaml:"tracingSampleRatio"`
	// ServiceConfigEnabled controls whether the service-config API and the
	// matching SPA section exist. It does not change how configuration is
	// loaded: every boot seeds the YAML sections into the database and
	// then resolves the stored values back over them, so the services
	// always read from the database rows. When false (default) none of the
	// /api/v1/service-config routes are registered and the SPA hides the
	// section — the rows can still be changed directly in the database, or
	// in the YAML file, and are picked up on the next restart. Consumed by
	// osctrl-api; osctrl-tls ignores it.
	ServiceConfigEnabled bool `yaml:"serviceConfigEnabled"`
	// LogSinksEnabled controls whether the log-sinks API and SPA section
	// exist. When false, the /api/v1/log-sinks routes are not registered
	// and the SPA hides the section. Independent of ServiceConfigEnabled.
	// Defaults to true (nil).
	LogSinksEnabled *bool `yaml:"logSinksEnabled"`
	// AuthProvidersEnabled controls whether the auth-providers API and
	// SPA section exist. When false, the /api/v1/auth-providers routes
	// are not registered and the SPA hides the section. Independent of
	// ServiceConfigEnabled. Defaults to true (nil).
	AuthProvidersEnabled *bool `yaml:"authProvidersEnabled"`
	// MFARequired makes a second authentication factor mandatory for
	// password logins. Users who have none are sent through enrollment at
	// their next login instead of being locked out. Service accounts are
	// exempt (they authenticate with a token, not interactively), and
	// federated logins are unaffected — the identity provider owns the
	// factor policy there.
	MFARequired bool `yaml:"mfaRequired"`
	// MFAIssuer is the label authenticator apps show next to the account.
	// Defaults to "osctrl" when empty.
	MFAIssuer string `yaml:"mfaIssuer"`
	// MFARPID is the WebAuthn Relying Party ID: the registrable domain
	// credentials are bound to, without scheme or port. Empty defaults to
	// Host. Changing it invalidates every registered credential.
	MFARPID string `yaml:"mfaRPID"`
	// MFAOrigins is the comma-separated list of origins the SPA is served
	// from, including scheme and any non-default port
	// ("https://osctrl.example.com"). Empty defaults to https://<Host>.
	// A browser refuses the ceremony if its origin is not in this list.
	MFAOrigins string `yaml:"mfaOrigins"`
	Auth       string `yaml:"auth"`
	AuditLog   bool   `yaml:"auditLog"`
	// TrustedProxies is a comma-separated list of CIDRs whose
	// X-Real-IP / X-Forwarded-For headers utils.GetIP will honor.
	// Default empty → forwarding headers are ignored and the
	// connection's RemoteAddr is used. Per-client rate limits key on
	// the result, so clients behind an unlisted proxy share one limit.
	TrustedProxies string `yaml:"trustedProxies"`
	// BasePath is the public URL prefix the SPA and API are served under
	// (e.g. "/osctrl"). The reverse proxy strips it before forwarding, so
	// routes are unchanged; the API only uses it for the paths it emits
	// (cookie Path, redirects, auth-method login URLs). Empty = root.
	BasePath string `yaml:"basePath"`
	// DBHealthCheck enables a background DB liveness monitor.
	// When true, the service pings the DB every DBHealthInterval
	// seconds and, after DBHealthThreshold consecutive failures,
	// switches EnvCache and SettingsCache into stale-serve mode
	// (serve cached entries on DB miss, extend TTLs) so osquery
	// nodes keep getting config/logs during a DB outage.
	DBHealthCheck     bool `yaml:"dbHealthCheck"`
	DBHealthInterval  int  `yaml:"dbHealthInterval"`
	DBHealthThreshold int  `yaml:"dbHealthThreshold"`
}

// YAMLConfigurationDB to hold all backend configuration values
type YAMLConfigurationDB struct {
	Type            string `yaml:"type"` // Database type: postgres, mysql, sqlite
	Host            string `yaml:"host"`
	Port            int    `yaml:"port"`
	Name            string `yaml:"name"`
	Username        string `yaml:"username"`
	Password        string `yaml:"password"`
	SSLMode         string `yaml:"sslmode"` // For postgres
	MaxIdleConns    int    `yaml:"maxIdleConns"`
	MaxOpenConns    int    `yaml:"maxOpenConns"`
	ConnMaxLifetime int    `yaml:"connMaxLifetime"`
	ConnRetry       int    `yaml:"connRetry"`
	FilePath        string `yaml:"filePath"` // Used for SQLite
	// Read is an optional read replica. Off by default; only reads that are
	// explicitly routed to it (dashboard stats, node lists) use it.
	Read YAMLConfigurationDBRead `yaml:"read"`
}

// YAMLConfigurationDBRead configures the optional read-replica connection.
// Empty fields inherit the primary's value, so usually only Host differs.
// Type, database name and connection lifetime always follow the primary.
type YAMLConfigurationDBRead struct {
	Enabled      bool   `yaml:"enabled"`
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	SSLMode      string `yaml:"sslmode"`
	MaxIdleConns int    `yaml:"maxIdleConns"`
	MaxOpenConns int    `yaml:"maxOpenConns"`
}

// YAMLConfigurationRedis to hold all redis configuration values
type YAMLConfigurationRedis struct {
	Host             string `yaml:"host" mapstructure:"host"`
	Port             int    `yaml:"port" mapstructure:"port"`
	Password         string `yaml:"password" mapstructure:"password"`
	ConnectionString string `yaml:"connectionString" mapstructure:"connectionString"`
	DB               int    `yaml:"db" mapstructure:"db"`
	ConnRetry        int    `yaml:"connRetry" mapstructure:"connRetry"`
	// Cluster connects to a Redis or Valkey cluster, discovering its nodes
	// from the configured address.
	Cluster bool `yaml:"cluster" mapstructure:"cluster"`
	// KeyPrefix is prepended as is to every key and channel. osctrl-tls,
	// osctrl-api and osctrl-cli --db must use the same one.
	KeyPrefix string `yaml:"keyPrefix" mapstructure:"keyPrefix"`
}

// YAMLConfigurationOsquery to hold the osquery configuration values
type YAMLConfigurationOsquery struct {
	Version string `yaml:"version"`
	// SHA256 is the expected SHA-256 of the osquery package nodes install,
	// handed to osctrld through the verify response so it can check what it
	// downloaded. Only meaningful when every node installs the same package:
	// osquery publishes a different artifact per format and architecture, and
	// the verify request does not say which one the node will fetch. Leave it
	// empty on a mixed fleet and set the digest on the node instead.
	SHA256       string `yaml:"sha256"`
	TablesFile   string `yaml:"tablesFile"`
	Logger       bool   `yaml:"logger"`
	Config       bool   `yaml:"config"`
	Query        bool   `yaml:"query"`
	Carve        bool   `yaml:"carve"`
	Accelerated  bool   `yaml:"accelerated"`
	Console      bool   `yaml:"console"`
	FileExplorer bool   `yaml:"fileExplorer"`
	ReadOnly     bool   `yaml:"readOnly"`

	QueryDispatchTTL time.Duration `yaml:"queryDispatchTTL" mapstructure:"queryDispatchTTL"`
}

// YAMLConfigurationEndpoints to hold the configuration endpoints that will receive osquery configuration updates
type YAMLConfigurationEndpoints []YAMLConfigurationEndpoint

// YAMLConfigurationEndpoint to hold each endpoint that will receive osquery configuration updates
type YAMLConfigurationEndpoint struct {
	Environment    string `yaml:"environment"`
	Secret         string `yaml:"secret"`
	IntegrityCheck bool   `yaml:"integrityCheck"`
}

// YAMLConfigurationMetrics to hold the metrics configuration values
type YAMLConfigurationMetrics struct {
	Enabled  bool   `yaml:"enabled"`
	Listener string `yaml:"listener"`
	Port     int    `yaml:"port"`
}

// YAMLConfigurationOsctrld to hold the osctrld configuration values
type YAMLConfigurationOsctrld struct {
	Enabled bool `yaml:"enabled"`
}

// YAMLConfigurationTLS to hold the TLS/SSL termination configuration values
type YAMLConfigurationTLS struct {
	Termination     bool   `yaml:"termination"`
	CertificateFile string `yaml:"certificateFile"`
	KeyFile         string `yaml:"keyFile"`
}

// YAMLConfigurationLogger to hold the logger configuration values
type YAMLConfigurationLogger struct {
	Type         string               `yaml:"type"`
	Types        []string             `yaml:"types" mapstructure:"types"`
	LoggerDBSame bool                 `yaml:"loggerDBSame"`
	AlwaysLog    bool                 `yaml:"alwaysLog"`
	DB           *YAMLConfigurationDB `mapstructure:"db"`
	S3           *S3Logger            `mapstructure:"s3"`
	Graylog      *GraylogLogger       `mapstructure:"graylog"`
	Elastic      *ElasticLogger       `mapstructure:"elastic"`
	Splunk       *SplunkLogger        `mapstructure:"splunk"`
	Logstash     *LogstashLogger      `mapstructure:"logstash"`
	Kinesis      *KinesisLogger       `mapstructure:"kinesis"`
	Kafka        *KafkaLogger         `mapstructure:"kafka"`
	Local        *LocalLogger         `mapstructure:"local"`
	HTTP         *HTTPLogger          `mapstructure:"http"`
}

// YAMLConfigurationCarver to hold the carver configuration values
type YAMLConfigurationCarver struct {
	Type  string       `yaml:"type"`
	S3    *S3Carver    `mapstructure:"s3"`
	Local *LocalCarver `mapstructure:"local"`
}

// YAMLConfigurationDebug to hold the debug configuration values
type YAMLConfigurationDebug struct {
	EnableHTTP bool   `yaml:"enableHttp"`
	HTTPFile   string `yaml:"httpFile"`
	ShowBody   bool   `yaml:"showBody"`
	// TargetHostIdentifier, when non-empty, restricts the HTTP debug dump
	// to requests coming from the osquery node whose UUID (uppercase) or
	// enroll host_identifier matches this value (case-insensitive). When
	// empty, every request is dumped as long as EnableHTTP is true — the
	// legacy behavior. Endpoints that identify a node (enroll, config,
	// log, queryRead, queryWrite, carveInit) can match; pre-enroll /
	// no-node endpoints are skipped while a filter is set.
	TargetHostIdentifier string `yaml:"hostIdentifier"`
}

// YAMLConfigurationRateLimit holds one token-bucket rate limit.
type YAMLConfigurationRateLimit struct {
	Burst      int           `yaml:"burst" mapstructure:"burst"`
	Period     time.Duration `yaml:"period" mapstructure:"period"`
	EvictAfter time.Duration `yaml:"evictAfter" mapstructure:"evictAfter"`
	RetryAfter int           `yaml:"retryAfter" mapstructure:"retryAfter"`
	MaxBuckets int           `yaml:"maxBuckets" mapstructure:"maxBuckets"`
}

// YAMLConfigurationRateLimits holds service request-throttle settings.
type YAMLConfigurationRateLimits struct {
	Login              YAMLConfigurationRateLimit `yaml:"login" mapstructure:"login"`
	PreAuth            YAMLConfigurationRateLimit `yaml:"preAuth" mapstructure:"preAuth"`
	ServiceConfigApply YAMLConfigurationRateLimit `yaml:"serviceConfigApply" mapstructure:"serviceConfigApply"`
	Enroll             YAMLConfigurationRateLimit `yaml:"enroll" mapstructure:"enroll"`
	// OsctrldAuth is charged only by failed osctrld secrets, per client
	// address and environment; once empty, that address gets 429 on that
	// environment's osctrld routes until it refills.
	OsctrldAuth YAMLConfigurationRateLimit `yaml:"osctrldAuth" mapstructure:"osctrldAuth"`
	// Osctrld is charged by every osctrld request, per client address.
	Osctrld YAMLConfigurationRateLimit `yaml:"osctrld" mapstructure:"osctrld"`
	// OsctrldDownload is charged by every extension download, per client address.
	OsctrldDownload YAMLConfigurationRateLimit `yaml:"osctrldDownload" mapstructure:"osctrldDownload"`
}

// YAMLConfigurationWriter to hold the DB batch writer configuration values
type YAMLConfigurationWriter struct {
	// BatchWriter configuration: it need be refactored to a separate struct
	WriterBatchSize  int           `yaml:"writerBatchSize"`
	WriterTimeout    time.Duration `yaml:"writerTimeout"`
	WriterBufferSize int           `yaml:"writerBufferSize"`
}

// YAMLConfigurationJWT to hold all JWT configuration values
type YAMLConfigurationJWT struct {
	JWTSecret     string `yaml:"jwtSecret"`
	HoursToExpire int    `yaml:"hoursToExpire"`
}

// YAMLConfigurationSAML to keep all SAML details for auth
type YAMLConfigurationSAML struct {
	// Enabled gates the SAML federated-login surface on osctrl-api.
	// Defaults false.
	Enabled bool `yaml:"enabled"        mapstructure:"enabled"`
	// EntityID is the SP entity identifier — what the IdP knows us
	// by. Conventionally the metadata URL.
	EntityID string `yaml:"entityId"       mapstructure:"entityId"`
	// ACSURL is the Assertion Consumer Service URL — where the IdP
	// POSTs the SAMLResponse. Must match the value registered with
	// the IdP. Ends with /api/v1/auth/saml/acs.
	ACSURL       string `yaml:"acsUrl"         mapstructure:"acsUrl"`
	CertPath     string `yaml:"certPath"`
	KeyPath      string `yaml:"keyPath"`
	MetaDataURL  string `yaml:"metadataUrl"`
	RootURL      string `yaml:"rootUrl"`
	LoginURL     string `yaml:"loginUrl"`
	LogoutURL    string `yaml:"logoutUrl"       mapstructure:"logoutUrl"`
	JITProvision bool   `yaml:"jitProvision"   mapstructure:"jitProvision"`
	// LinkLocalAccounts lets a SAML identity claim an existing LOCAL
	// (password) account with the same username. Off by default: with it
	// on, whoever controls the IdP's username namespace can take over any
	// same-named local account, including admins.
	LinkLocalAccounts bool `yaml:"linkLocalAccounts" mapstructure:"linkLocalAccounts"`
	// UsernameAttribute names the SAML attribute (by Name or
	// FriendlyName) whose value becomes the osctrl username.
	// Empty means "use the NameID verbatim" — fine for Keycloak
	// where NameID is the username, but Auth0 typically emits an
	// emailAddress NameID format which fails our strict sanitizer,
	// so operators point this at "nickname" instead.
	UsernameAttribute string `yaml:"usernameAttribute" mapstructure:"usernameAttribute"`
	// SigningCertPath + SigningKeyPath are PEM file paths to the
	// SP's signing certificate + RSA private key. When BOTH are
	// set, the provider signs every outbound AuthnRequest with
	// RSA-SHA256 and advertises AuthnRequestsSigned="true" in SP
	// metadata. The IdP-side SAML client must be configured to
	// require client signatures and to trust this cert.
	SigningCertPath string `yaml:"signingCertPath" mapstructure:"signingCertPath"`
	SigningKeyPath  string `yaml:"signingKeyPath"  mapstructure:"signingKeyPath"`
	// ForceAuthn defaults true on osctrl-api. Setting it false lets
	// "Continue with SAML" silently re-authenticate against an
	// existing IdP SSO cookie, which most operators perceive as
	// "logout didn't work" — see auth_logout.go comment for the v1
	// rationale.
	ForceAuthn  bool `yaml:"forceAuthn"      mapstructure:"forceAuthn"`
	SPInitiated bool `yaml:"spInitiated"`
}

// YAMLConfigurationOIDC to keep all OIDC details for auth
type YAMLConfigurationOIDC struct {
	// Enabled gates the federated-login surface on osctrl-api.
	// Defaults false.
	Enabled        bool     `yaml:"enabled"        mapstructure:"enabled"`
	IssuerURL      string   `yaml:"issuerUrl"      mapstructure:"issuerUrl"`
	ClientID       string   `yaml:"clientId"       mapstructure:"clientId"`
	ClientSecret   string   `yaml:"clientSecret"   mapstructure:"clientSecret"`
	RedirectURL    string   `yaml:"redirectUrl"    mapstructure:"redirectUrl"`
	Scopes         []string `yaml:"scopes"         mapstructure:"scopes"`
	UsernameClaim  string   `yaml:"usernameClaim"  mapstructure:"usernameClaim"`
	GroupsClaim    string   `yaml:"groupsClaim"    mapstructure:"groupsClaim"`
	RequiredGroups []string `yaml:"requiredGroups" mapstructure:"requiredGroups"`
	JITProvision   bool     `yaml:"jitProvision"   mapstructure:"jitProvision"`
	UsePKCE        bool     `yaml:"usePKCE"        mapstructure:"usePKCE"`
	// LinkLocalAccounts lets an OIDC identity claim an existing LOCAL
	// (password) account with the same username. Off by default: with it
	// on, whoever controls the IdP's username namespace can take over any
	// same-named local account, including admins.
	LinkLocalAccounts bool `yaml:"linkLocalAccounts" mapstructure:"linkLocalAccounts"`
}

// YAMLConfigurationMCP gates the hosted Model Context Protocol endpoint on
// osctrl-api (/api/v1/mcp).
//
// Disabled by default: mounting it opens a read surface designed for LLM
// agents, and that should be a deliberate choice rather than something a
// deployment inherits on upgrade. The endpoint sits behind the same auth
// middleware as the rest of the API, so an enabled endpoint still grants a
// caller nothing beyond what their own token already allows.
type YAMLConfigurationMCP struct {
	Enabled bool `yaml:"enabled" mapstructure:"enabled"`
	// AllowWrites additionally registers the mutating tools: scheduling
	// queries, expiring and completing them, and tagging nodes.
	//
	// Separate from Enabled, and off by default, because the read and write
	// risks are not comparable. A read tool spends context; run_query spends
	// work on every targeted endpoint, and an agent acting on text it read
	// from a monitored host is a confused-deputy path that only exists once
	// writes are on. osctrl-api still enforces the caller's permissions
	// either way — this switch decides whether the tools exist at all.
	AllowWrites bool `yaml:"allowWrites" mapstructure:"allowWrites"`
}
