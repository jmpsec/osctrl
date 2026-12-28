package types

import (
	"encoding/json"
	"time"

	"github.com/jmpsec/osctrl/pkg/queries"
)

// OsqueryTableColumn describes a selectable field in an osquery table.
type OsqueryTableColumn struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Type        string `json:"type"`
	Notes       string `json:"notes"`
	Hidden      bool   `json:"hidden"`
	Required    bool   `json:"required"`
	Index       bool   `json:"index"`
}

// OsqueryTable describes a table exposed by the configured osquery schema.
type OsqueryTable struct {
	Name        string               `json:"name"`
	Description string               `json:"description"`
	URL         string               `json:"url"`
	Platforms   []string             `json:"platforms"`
	Filter      string               `json:"filter"`
	Evented     bool                 `json:"evented"`
	Cacheable   bool                 `json:"cacheable"`
	Notes       string               `json:"notes"`
	Examples    []string             `json:"examples"`
	Columns     []OsqueryTableColumn `json:"columns"`
}

// BuildMetadata to show build metadata
type BuildMetadata struct {
	Version string
	Commit  string
	Date    string
}

// FlagsRequest to retrieve flags
type FlagsRequest struct {
	Secret     string `json:"secret"`
	SecrefFile string `json:"secretFile"`
	CertFile   string `json:"certFile"`
	// UUID and Apply are sent by osctrld for its service sync; older osctrld
	// sends neither. Both are untrusted node input.
	UUID  string              `json:"uuid,omitempty"`
	Apply *OsctrldApplyStatus `json:"apply,omitempty"`
}

// OsctrldApplyStatus is what osctrld reports about its last flags apply.
type OsctrldApplyStatus struct {
	Result string    `json:"result"`
	SHA256 string    `json:"sha256"`
	Error  string    `json:"error,omitempty"`
	At     time.Time `json:"at"`
}

// OsctrldRollback is one rollback outcome reported by osctrld: the stage it
// reached and the id of the rollback event (unix nanos:SHA-256 of failed content).
type OsctrldRollback struct {
	Stage   string `json:"stage"`
	EventID string `json:"event_id"`
}

// OsctrldStatusRequest is what osctrld posts to report osqueryd health and
// rollback events. All fields are untrusted node input.
type OsctrldStatusRequest struct {
	Secret         string          `json:"secret"`
	UUID           string          `json:"uuid"`
	OsqueryRunning bool            `json:"osquery_running"`
	DownSince      *time.Time      `json:"down_since,omitempty"`
	Flags          OsctrldRollback `json:"flags"`
	Extensions     OsctrldRollback `json:"extensions"`
	Upgrade        *OsctrldUpgrade `json:"upgrade,omitempty"`
}

// OsctrldUpgrade is the result of osctrld's last osquery upgrade attempt.
// All fields are untrusted node input.
type OsctrldUpgrade struct {
	Result    string `json:"result"`
	Version   string `json:"version,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	EventID   string `json:"event_id,omitempty"`
}

// OsctrldOsqueryRequest is what osctrld posts to ask for the osquery version
// to run. Every field is untrusted node input.
type OsctrldOsqueryRequest struct {
	Secret           string `json:"secret"`
	UUID             string `json:"uuid"`
	Platform         string `json:"platform"`
	Arch             string `json:"arch"`
	Format           string `json:"format"`
	InstalledVersion string `json:"installed_version"`
}

// OsctrldOsqueryRef is a version with the SHA-256 of its package.
type OsctrldOsqueryRef struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// OsctrldOsqueryResponse is the osquery version osctrld should run. An empty
// Reason means upgrade; Target is set only then; Previous too, except for Windows.
type OsctrldOsqueryResponse struct {
	Reason          string             `json:"reason"`
	Source          string             `json:"source,omitempty"`
	RequestID       string             `json:"request_id,omitempty"`
	Target          *OsctrldOsqueryRef `json:"target,omitempty"`
	Previous        *OsctrldOsqueryRef `json:"previous,omitempty"`
	ReportedVersion string             `json:"reported_version"`
}

// OsctrldExtensionsRequest is what osctrld posts to list its osquery
// extensions. UUID, Platform, Arch and Status are untrusted node input.
type OsctrldExtensionsRequest struct {
	Secret   string                   `json:"secret"`
	UUID     string                   `json:"uuid,omitempty"`
	Platform string                   `json:"platform"`
	Arch     string                   `json:"arch"`
	Status   []OsctrldExtensionStatus `json:"status,omitempty"`
}

// OsctrldExtensionStatus is what osctrld reports about one extension.
type OsctrldExtensionStatus struct {
	Name   string    `json:"name"`
	SHA256 string    `json:"sha256"`
	Result string    `json:"result"`
	Error  string    `json:"error,omitempty"`
	At     time.Time `json:"at"`
}

// OsctrldExtensionEntry is one extension osctrld should run.
type OsctrldExtensionEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
}

// OsctrldDownloadRequest is the body osctrld posts to download an extension.
// SHA256 is untrusted node input.
type OsctrldDownloadRequest struct {
	Secret string `json:"secret"`
	SHA256 string `json:"sha256"`
}

// ExtensionView is an osquery extension in the library, with its files and
// how many environments and nodes it is assigned to.
type ExtensionView struct {
	ID               uint                `json:"id"`
	Name             string              `json:"name"`
	Description      string              `json:"description"`
	Version          string              `json:"version"`
	CommandExecution bool                `json:"command_execution"`
	Files            []ExtensionFileView `json:"files"`
	Environments     int                 `json:"environments"`
	Nodes            int                 `json:"nodes"`
	CreatedBy        string              `json:"created_by"`
	UpdatedAt        time.Time           `json:"updated_at"`
}

// ExtensionFileView is an extension binary for one platform and arch.
type ExtensionFileView struct {
	Platform  string    `json:"platform"`
	Arch      string    `json:"arch"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Filename  string    `json:"filename"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by"`
}

// ExtensionCreateRequest adds an extension to the library.
type ExtensionCreateRequest struct {
	Name             string `json:"name"`
	Description      string `json:"description"`
	Version          string `json:"version"`
	CommandExecution bool   `json:"command_execution"`
}

// ExtensionUpdateRequest changes the fields that are set.
type ExtensionUpdateRequest struct {
	Description      *string `json:"description,omitempty"`
	Version          *string `json:"version,omitempty"`
	CommandExecution *bool   `json:"command_execution,omitempty"`
}

// ExtensionSummary is a library extension as environment and node admins see
// it. Platforms lists the platforms it has a file for.
type ExtensionSummary struct {
	ID               uint     `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	Version          string   `json:"version"`
	CommandExecution bool     `json:"command_execution"`
	Platforms        []string `json:"platforms"`
}

// EnvironmentExtensionsResponse is what an environment runs and the ordinary
// extensions an environment admin can add to it.
type EnvironmentExtensionsResponse struct {
	Assigned  []ExtensionSummary `json:"assigned"`
	Available []ExtensionSummary `json:"available"`
}

// NodeExtensionsResponse is a node's extensions. Status is reported by the
// host and is untrusted. Library, the command-execution extensions that can be
// assigned to the node, is null unless the caller is a super admin.
type NodeExtensionsResponse struct {
	Effective   []NodeExtensionEffective  `json:"effective"`
	Assignments []NodeExtensionAssignment `json:"assignments"`
	Status      []NodeExtensionStatusView `json:"status"`
	Library     []ExtensionSummary        `json:"library"`
}

// NodeExtensionEffective is an extension the node should run. Source is
// "environment" or "host"; Available is whether there is a file for the
// node's platform.
type NodeExtensionEffective struct {
	Name             string   `json:"name"`
	Source           string   `json:"source"`
	CommandExecution bool     `json:"command_execution"`
	Platforms        []string `json:"platforms"`
	Available        bool     `json:"available"`
}

// NodeExtensionAssignment is a command-execution extension assigned to a node.
type NodeExtensionAssignment struct {
	ExtensionID uint       `json:"extension_id"`
	Name        string     `json:"name"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Expired     bool       `json:"expired"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
}

// NodeExtensionStatusView is the last status osctrld reported for one
// extension. Every field but ReportedAt comes from the host.
type NodeExtensionStatusView struct {
	Name       string     `json:"name"`
	SHA256     string     `json:"sha256"`
	Result     string     `json:"result"`
	Error      string     `json:"error"`
	At         *time.Time `json:"at"`
	ReportedAt time.Time  `json:"reported_at"`
	// Lingering is set by osctrl when osctrld reports a command-execution extension as kept (its removal failed) and the node has no unexpired assignment for it.
	Lingering bool `json:"lingering"`
}

// NodeExtensionAssignRequest assigns a command-execution extension to a node
// until ExpiresAt. The key is required: only an explicit null means no expiry.
type NodeExtensionAssignRequest struct {
	ExpiresAt *time.Time `json:"expires_at" binding:"required"`
}

// CertRequest to retrieve certificate
type CertRequest FlagsRequest

// VerifyRequest to verify nodes
type VerifyRequest FlagsRequest

// VerifyResponse for verify requests from osctrld
type VerifyResponse struct {
	Flags          string `json:"flags"`
	Certificate    string `json:"certificate"`
	OsqueryVersion string `json:"osquery_version"`
	// OsquerySHA256 is the expected SHA-256 of the osquery package osctrld
	// should install. osctrld refuses to install an unverified package
	// unless it is given a digest another way, so an empty value here is a
	// safe default rather than a silent downgrade in security: the node
	// falls back to its own --osquery-sha256, or refuses.
	//
	// One digest covers one artifact, and osquery ships a different package
	// per format and architecture (deb amd64/arm64, rpm x86_64/aarch64, the
	// macOS pkg, the Windows msi). osctrld picks its URL from its own
	// runtime.GOOS/GOARCH and does not tell the server which one it will
	// fetch, so osctrl can only answer this correctly for a deployment that
	// installs a single package. Mixed fleets leave it unset and configure
	// the digest on the node until the verify request carries the node's
	// package format.
	OsquerySHA256 string `json:"osquery_sha256"`
}

// ScriptRequest to retrieve script
type ScriptRequest struct {
	Secret      string `json:"secret"`
	SecrefFile  string `json:"secretFile"`
	FlagsFile   string `json:"flagsFile"`
	Certificate string `json:"certificate"`
}

// OsqueryConfigRequest to receive osquery configuration requests
type OsqueryConfigRequest struct {
	Configuration string `json:"configuration"`
	Integrity     string `json:"integrity"`
}

// ApiDistributedQueryRequest to receive query requests
type ApiDistributedQueryRequest struct {
	UUIDs        []string `json:"uuid_list"`
	Platforms    []string `json:"platform_list"`
	Environments []string `json:"environment_list"`
	Hosts        []string `json:"host_list"`
	Tags         []string `json:"tag_list"`
	Query        string   `json:"query"`
	Path         string   `json:"path"`
	Hidden       bool     `json:"hidden"`
	ExpHours     int      `json:"exp_hours"`
}

// ApiNodeGenericRequest to receive generic node requests
type ApiNodeGenericRequest struct {
	UUID string `json:"uuid"`
}

// ApiNodesArchiveRequest to archive many nodes of an environment
type ApiNodesArchiveRequest struct {
	UUIDs []string `json:"uuids" binding:"required" maxItems:"500"`
	// Preview reports what would be archived and changes nothing
	Preview bool `json:"preview"`
}

// NodeConfigResponse is a node's osquery configuration override state.
// Applied equals Environment when there is no override or it has expired.
type NodeConfigResponse struct {
	Environment string     `json:"environment"`
	Override    string     `json:"override"`
	Applied     string     `json:"applied"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Expired     bool       `json:"expired"`
	UpdatedBy   string     `json:"updated_by"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

// NodeConfigRequest sets a node's osquery configuration override.
type NodeConfigRequest struct {
	Override  string     `json:"override"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// NodeFlagsResponse is a node's osquery flags override state. Environment and
// Applied keep the __SECRET_FILE__ and __CERT_FILE__ placeholders. Applied
// equals Environment when there is no override or it has expired.
type NodeFlagsResponse struct {
	Environment string             `json:"environment"`
	Override    string             `json:"override"`
	Applied     string             `json:"applied"`
	ExpiresAt   *time.Time         `json:"expires_at"`
	Expired     bool               `json:"expired"`
	UpdatedBy   string             `json:"updated_by"`
	UpdatedAt   *time.Time         `json:"updated_at"`
	Conflicts   []string           `json:"conflicts"`
	Osctrld     *OsctrldStatusView `json:"osctrld"`
}

// OsctrldStatusView is the node's last osctrld flags fetch and apply result.
// The apply and report fields are reported by the host and are untrusted.
// LastFetchedAt is omitted when the row exists only because of a health report.
type OsctrldStatusView struct {
	LastFetchedAt   *time.Time `json:"last_fetched_at,omitempty"`
	ApplyResult     string     `json:"apply_result"`
	ApplyError      string     `json:"apply_error"`
	ApplyAt         *time.Time `json:"apply_at"`
	RejectedCurrent bool       `json:"rejected_current"`
	// Health report: osquery_running, down_since and the stages come from the
	// host; reported_at is the server's receive time.
	OsqueryRunning  *bool      `json:"osquery_running,omitempty"`
	DownSince       *time.Time `json:"down_since,omitempty"`
	ReportedAt      *time.Time `json:"reported_at,omitempty"`
	ReportStale     bool       `json:"report_stale,omitempty"`
	FlagsStage      string     `json:"flags_stage,omitempty"`
	ExtensionsStage string     `json:"extensions_stage,omitempty"`
}

// NodeFlagsRequest sets a node's osquery flags override.
type NodeFlagsRequest struct {
	Override  string     `json:"override"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// ApiNodeTagRequest to receive tag node requests
type ApiNodeTagRequest struct {
	UUID   string `json:"uuid"`
	Tag    string `json:"tag"`
	Type   uint   `json:"type"`
	Custom string `json:"custom"`
}

// ApiLoginRequest to receive login requests
type ApiLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	ExpHours int    `json:"exp_hours"`
}

// LoginEnvironment is the pre-auth-safe projection of an environment returned
// by GET /api/v1/login/environments. UUID + name only — every other field
// stays behind auth.
type LoginEnvironment struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

// ApiErrorResponse to be returned to API requests with the error message
type ApiErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// ApiQueriesResponse to be returned to API requests for queries
type ApiQueriesResponse struct {
	Name string `json:"query_name"`
}

// ApiGenericResponse to be returned to API requests for anything
type ApiGenericResponse struct {
	Message string `json:"message"`
}

// ApiDataResponse to be returned to API requests for generic data
type ApiDataResponse struct {
	Data string `json:"data"`
}

// ApiLoginResponse to be returned to API login requests with the generated token
type ApiLoginResponse struct {
	Token     string `json:"token"`
	CSRFToken string `json:"csrf_token,omitempty"`
}

// ApiActionsRequest to receive action requests
type ApiActionsRequest struct {
	Certificate string `json:"certificate"`
	MacPkgURL   string `json:"url_mac_pkg"`
	MsiPkgURL   string `json:"url_msi_pkg"`
	RpmPkgURL   string `json:"url_rpm_pkg"`
	DebPkgURL   string `json:"url_deb_pkg"`
}

// ApiAddPackageRequest to add an enrolling package to an environment.
type ApiAddPackageRequest struct {
	Type      string `json:"type"`
	Arch      string `json:"architecture"`
	URL       string `json:"url"`
	IsDefault bool   `json:"is_default"`
}

// ApiUpdatePackageRequest to update an enrolling package URL.
type ApiUpdatePackageRequest struct {
	URL string `json:"url"`
}

// ApiSensitivePathRequest to add a sensitive carve path to an environment
type ApiSensitivePathRequest struct {
	Path string `json:"path"`
}

// ApiEnvRequest to receive environment action requests
type ApiEnvRequest struct {
	Action   string `json:"action"`
	Name     string `json:"name"`
	UUID     string `json:"uuid"`
	Hostname string `json:"hostname"`
	Icon     string `json:"icon"`
	Type     string `json:"type"`
}

// ApiTagsRequest to receive tag requests
type ApiTagsRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Color       string `json:"color"`
	Icon        string `json:"icon"`
	Env         string `json:"env"`
	TagType     uint   `json:"tagtype"`
	Custom      string `json:"custom"`
	Sensitive   *bool  `json:"sensitive,omitempty"`
}

// ApiLookupRequest to receive lookup requests
type ApiLookupRequest struct {
	Identifier string `json:"identifier"`
}

// ApiUserRequest to receive user requests
type ApiUserRequest struct {
	Username     string   `json:"username"`
	Password     string   `json:"password"`
	Email        string   `json:"email"`
	Fullname     string   `json:"fullname"`
	Admin        bool     `json:"admin"`
	NotAdmin     bool     `json:"not_admin"`
	Service      bool     `json:"service"`
	NotService   bool     `json:"not_service"`
	API          bool     `json:"api"`
	Environments []string `json:"environments"`
	UserAccess   *bool    `json:"user_access,omitempty"`
	QueryAccess  *bool    `json:"query_access,omitempty"`
	CarveAccess  *bool    `json:"carve_access,omitempty"`
	AdminAccess  *bool    `json:"admin_access,omitempty"`
	// Global roles; nil leaves the stored value unchanged.
	UserAdmin     *bool `json:"user_admin,omitempty"`
	EnvManager    *bool `json:"env_manager,omitempty"`
	ReadOnlyAdmin *bool `json:"read_only_admin,omitempty"`
	AlertAdmin    *bool `json:"alert_admin,omitempty"`
}

// NodesPagedResponse is the SPA-canonical paginated response for GET /api/v1/nodes/{env}.
// Items are NodeView — OsqueryNode plus the optional `system_info` enrichment
// block (CPU cores, BIOS, hardware vendor/model) parsed from RawEnrollment.
// The embed keeps every previous OsqueryNode JSON field at the same key, so
// existing consumers (CLI, dashboards) are unaffected.
type NodesPagedResponse struct {
	Items      []NodeView `json:"items"`
	Page       int        `json:"page"`
	PageSize   int        `json:"page_size"`
	TotalItems int64      `json:"total_items"`
	TotalPages int        `json:"total_pages"`
}

// QueriesPagedResponse is the SPA-canonical paginated response for
// GET /api/v1/queries/{env}/list/{target}.
type QueriesPagedResponse struct {
	Items      []queries.DistributedQuery `json:"items"`
	Page       int                        `json:"page"`
	PageSize   int                        `json:"page_size"`
	TotalItems int64                      `json:"total_items"`
	TotalPages int                        `json:"total_pages"`
}

// QueryResultsResponse is the SPA-canonical paginated response for
// GET /api/v1/queries/{env}/results/{name}.
type QueryResultsResponse struct {
	Items      []map[string]any `json:"items"`
	Page       int              `json:"page"`
	PageSize   int              `json:"page_size"`
	TotalItems int64            `json:"total_items"`
	TotalPages int              `json:"total_pages"`
	Since      string           `json:"since,omitempty"`
}

// SavedQueryView is the SPA-canonical projection of a saved query.
// We use a hand-typed struct (rather than queries.SavedQuery directly) so the
// JSON envelope stays stable even if the storage struct gains fields.
// Timestamps are emitted as RFC3339 (Go time.Time default JSON encoding), to
// match the OpenAPI schema (date-time) and the SPA's formatRelative parser.
type SavedQueryView struct {
	ID            uint      `json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Name          string    `json:"name"`
	Creator       string    `json:"creator"`
	Query         string    `json:"query"`
	EnvironmentID uint      `json:"environment_id"`
	ExtraData     string    `json:"extra_data,omitempty"`
}

// SavedQueriesPagedResponse is the SPA-canonical paginated response for
// GET /api/v1/saved-queries/{env}.
type SavedQueriesPagedResponse struct {
	Items      []SavedQueryView `json:"items"`
	Page       int              `json:"page"`
	PageSize   int              `json:"page_size"`
	TotalItems int64            `json:"total_items"`
	TotalPages int              `json:"total_pages"`
}

// SavedQueryCreateRequest is the body shape for POST /api/v1/saved-queries/{env}.
type SavedQueryCreateRequest struct {
	Name  string `json:"name"`
	Query string `json:"query"`
}

// SavedQueryUpdateRequest is the body shape for PATCH /api/v1/saved-queries/{env}/{name}.
type SavedQueryUpdateRequest struct {
	Query string `json:"query"`
}

// CarvesPagedResponse is the SPA-canonical paginated response for
// GET /api/v1/carves/{env}. Items are carve-type DistributedQuery rows
// (one per carve operation, regardless of how many nodes the carve targeted).
type CarvesPagedResponse struct {
	Items      []queries.DistributedQuery `json:"items"`
	Page       int                        `json:"page"`
	PageSize   int                        `json:"page_size"`
	TotalItems int64                      `json:"total_items"`
	TotalPages int                        `json:"total_pages"`
}

// CarveFileView is the SPA-canonical projection of a single carved file
// row (one per node that completed the carve). Timestamps are RFC3339 so
// the SPA's formatRelative parser handles them; CarveID is the disambiguator
// when downloading the archive of a multi-node carve.
type CarveFileView struct {
	CarveID         string    `json:"carve_id"`
	SessionID       string    `json:"session_id"`
	UUID            string    `json:"uuid"`
	Path            string    `json:"path"`
	Status          string    `json:"status"`
	CarveSize       int       `json:"carve_size"`
	BlockSize       int       `json:"block_size"`
	TotalBlocks     int       `json:"total_blocks"`
	CompletedBlocks int       `json:"completed_blocks"`
	Archived        bool      `json:"archived"`
	CreatedAt       time.Time `json:"created_at"`
	CompletedAt     time.Time `json:"completed_at"`
}

// QueryTargetView is the SPA-facing shape for stored distributed-query targets.
type QueryTargetView struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// DistributedQueryView augments a query row with its recorded targets.
type DistributedQueryView struct {
	queries.DistributedQuery
	Targets []QueryTargetView `json:"targets"`
}

// CarveDetailResponse is the SPA-canonical response for
// GET /api/v1/carves/{env}/{name}. It pairs the carve QUERY metadata with
// the per-node CarvedFile rows produced by the carve.
type CarveDetailResponse struct {
	Query DistributedQueryView `json:"query"`
	Files []CarveFileView      `json:"files"`
}

// EnvAccessView mirrors users.EnvAccess but lives in the types package so
// the API request/response shapes don't pull in pkg/users for SPA-side codegen.
type EnvAccessView struct {
	User  bool `json:"user"`
	Query bool `json:"query"`
	Carve bool `json:"carve"`
	Admin bool `json:"admin"`
	// QueryTier and CarveTier are "none", "tags", "standard" or "full"; on
	// input they apply only when the matching bool is true (false means none),
	// and empty or "none" means the legacy bool applies. ScopeTags limits the "tags" tier
	// and is accepted only for a single environment.
	QueryTier string `json:"query_tier,omitempty"`
	CarveTier string `json:"carve_tier,omitempty"`
	ScopeTags []uint `json:"scope_tags,omitempty"`
}

// SetPermissionsRequest is the body for POST /api/v1/users/{username}/permissions.
type SetPermissionsRequest struct {
	EnvUUID string        `json:"env_uuid"`
	Access  EnvAccessView `json:"access"`
}

// SetPermissionsAllRequest is the body for
// POST /api/v1/users/{username}/permissions/all — sets the same access
// shape across every environment currently in the system. No env_uuid;
// the server enumerates envs server-side.
//
// "All current envs" semantics: this applies to the env list at the
// time the request is handled. Envs created LATER do not inherit; the
// operator re-applies as needed.
type SetPermissionsAllRequest struct {
	Access EnvAccessView `json:"access"`
}

// GetPermissionsResponse is what
// GET /api/v1/users/{username}/permissions returns.
//
// Permissions maps env UUID → EnvAccessView. An env with no
// permission rows for the user is OMITTED — the SPA treats absence
// as "no access yet" (the default zero-value EnvAccess). Returning
// every env even with all-false rows would bloat responses for
// tenants with hundreds of envs without adding signal.
type GetPermissionsResponse struct {
	Username    string                   `json:"username"`
	Permissions map[string]EnvAccessView `json:"permissions"`
}

// SetPermissionsAllResponse is what
// POST /api/v1/users/{username}/permissions/all returns.
//
// Updated is the count of environments where the user's permissions
// were successfully (re-)written. Total is the count of envs the
// server iterated. On the happy path Updated == Total; if any single
// env's write failed mid-iteration the handler aborts the transaction
// and returns 5xx — partial-success is not exposed.
type SetPermissionsAllResponse struct {
	Updated int           `json:"updated"`
	Total   int           `json:"total"`
	Access  EnvAccessView `json:"access"`
}

// TokenResponse is returned by POST /api/v1/users/{username}/token/refresh
// and by login. The Token is shown ONCE to the operator (so they can copy it
// for CLI use); it isn't returned by any GET endpoint after refresh.
type TokenResponse struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
}

// UserMeResponse is the SPA-canonical projection of the currently-authenticated
// user. Used by GET /api/v1/users/me.
//
// Permissions is the env-UUID → EnvAccess map for THIS user. Drives
// the SPA's nav-gating: items the operator has no access to are
// hidden from the SideNav. Super-admins (Admin=true) bypass the
// per-env check at the server layer, so the SPA hides nothing for
// them. Envs with no permission rows are omitted from the map; the
// SPA treats absence as "no access" (zero-value EnvAccess).

// SupportedLanguages is the allowlist for preferred_language values —
// it MUST mirror the frontend registry in frontend/src/i18n/locales.ts.
// Adding a UI language requires updating both sides; the API rejects
// anything else so the column cannot be used to store arbitrary data.
var SupportedLanguages = map[string]struct{}{
	"en": {}, "es": {}, "fr": {}, "de": {}, "pt": {},
	"ca": {}, "it": {}, "nl": {}, "ja": {}, "ko": {},
	"zh": {}, "pl": {}, "ru": {}, "fa": {}, "ar": {},
	"hi": {}, "he": {}, "tr": {}, "uk": {}, "el": {},
}

// UserMeResponse is the GET/PATCH /api/v1/users/me payload.
type UserMeResponse struct {
	Username      string    `json:"username"`
	Email         string    `json:"email"`
	Fullname      string    `json:"fullname"`
	Admin         bool      `json:"admin"`
	UserAdmin     bool      `json:"user_admin"`
	EnvManager    bool      `json:"env_manager"`
	ReadOnlyAdmin bool      `json:"read_only_admin"`
	AlertAdmin    bool      `json:"alert_admin"`
	Service       bool      `json:"service"`
	UUID          string    `json:"uuid"`
	TokenExpire   time.Time `json:"token_expire"`
	LastAccess    time.Time `json:"last_access"`
	// PreferredLanguage mirrors AdminUser.PreferredLanguage — the
	// UI language the operator picked. Empty means "no server-side
	// preference"; the SPA falls back to its own detection.
	PreferredLanguage string                   `json:"preferred_language"`
	Permissions       map[string]EnvAccessView `json:"permissions"`
}

// UserMePatchRequest is the body for PATCH /api/v1/users/me — operators can
// update their own profile (email and fullname only).
type UserMePatchRequest struct {
	Email    string `json:"email"`
	Fullname string `json:"fullname"`
	// PreferredLanguage is the UI language tag the operator picked.
	// Validated against the supported-language list; an empty value
	// leaves the stored preference unchanged (same semantics as the
	// other patch fields).
	PreferredLanguage string `json:"preferred_language"`
}

// PasswordChangeRequest is the body for POST /api/v1/users/me/password.
type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// ---------------------------------------------------------------------------
// Environments (Track 8)
// ---------------------------------------------------------------------------

// EnvCreateRequest is the body for POST /api/v1/environments.
type EnvCreateRequest struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Type     string `json:"type,omitempty"`
	Icon     string `json:"icon,omitempty"`
}

// EnvUpdateRequest is the body for PATCH /api/v1/environments/{env}.
// Pointer fields distinguish "unset" from "set to empty"; only supplied
// fields are written.
type EnvUpdateRequest struct {
	Name          *string `json:"name,omitempty"`
	Hostname      *string `json:"hostname,omitempty"`
	Type          *string `json:"type,omitempty"`
	Icon          *string `json:"icon,omitempty"`
	DebugHTTP     *bool   `json:"debug_http,omitempty"`
	AcceptEnrolls *bool   `json:"accept_enrolls,omitempty"`
}

// EnvConfigResponse is the GET /api/v1/environments/config/{env} payload —
// each field is the raw JSON string for that osquery config section so the
// SPA's Monaco editor can render and edit it as-is.
type EnvConfigResponse struct {
	Options    string `json:"options"`
	Schedule   string `json:"schedule"`
	Packs      string `json:"packs"`
	Decorators string `json:"decorators"`
	ATC        string `json:"atc"`
	Flags      string `json:"flags"`
	// Warnings are the scheduled and pack queries osquery may not be able to
	// run. They never stop a configuration from being saved.
	Warnings []QueryWarning `json:"warnings,omitempty"`
}

// QueryWarning is a problem found in one query of an environment configuration.
type QueryWarning struct {
	Section string `json:"section"`
	Pack    string `json:"pack,omitempty"`
	Query   string `json:"query,omitempty"`
	Problem string `json:"problem"`
}

// ScheduleStatus says how the scheduled and pack queries of an environment did
// on the hosts seen since a point in time, from the logs in the database.
type ScheduleStatus struct {
	Since time.Time `json:"since"`
	// HasLogs is false when the database holds no log of those hosts, as when
	// logs go to another destination. The queries then say nothing.
	HasLogs bool                   `json:"has_logs"`
	Queries []ScheduledQueryStatus `json:"queries"`
}

// ScheduledQueryStatus is the status of one scheduled or pack query.
type ScheduledQueryStatus struct {
	Pack     string `json:"pack,omitempty"`
	Query    string `json:"query"`
	Interval int64  `json:"interval"`
	// Snapshot queries send a result on every run, the others only when
	// something changed.
	Snapshot bool `json:"snapshot"`
	// Shard is the percentage of hosts that run the query, 0 for all.
	Shard int64 `json:"shard,omitempty"`
	// Tags are those of the hosts that get the query, none for every host.
	Tags []string `json:"tags,omitempty"`
	// Hosts can run the query, going by tags, platform and osquery version.
	Hosts int64 `json:"hosts"`
	// Reporting hosts sent a result.
	Reporting  int64      `json:"reporting"`
	LastResult *time.Time `json:"last_result,omitempty"`
	// Failing hosts logged an error running the query.
	Failing     int64      `json:"failing"`
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
}

// ScheduleResults is a page of the results of one scheduled or pack query,
// newest first.
type ScheduleResults struct {
	Items []ScheduledQueryResult `json:"items"`
	// Next is the before value of the next page, 0 when there is none.
	Next uint `json:"next"`
}

// ScheduledQueryResult is one result a host sent for a scheduled query.
type ScheduledQueryResult struct {
	ID        uint      `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UUID      string    `json:"uuid"`
	// Hostname is empty for a host that is no longer enrolled.
	Hostname string `json:"hostname"`
	// Action is snapshot, added or removed.
	Action string `json:"action"`
	// Rows holds the first rows of the result. TotalRows counts them all.
	Rows      []json.RawMessage `json:"rows" swaggertype:"array,object"`
	TotalRows int               `json:"total_rows"`
}

// EnvConfigPatchRequest is the body for PATCH /api/v1/environments/config/{env}.
// Pointer fields: nil means "leave this section alone", non-nil writes it.
// Each non-nil value is JSON-validated before persisting; the handler rejects
// the whole payload if any section is invalid (no partial writes).
type EnvConfigPatchRequest struct {
	Options    *string `json:"options,omitempty"`
	Schedule   *string `json:"schedule,omitempty"`
	Packs      *string `json:"packs,omitempty"`
	Decorators *string `json:"decorators,omitempty"`
	ATC        *string `json:"atc,omitempty"`
	Flags      *string `json:"flags,omitempty"`
}

// EnvIntervalsPatchRequest is the body for PATCH /api/v1/environments/intervals/{env}.
// Each interval is in seconds; pointer semantics same as EnvConfigPatchRequest.
type EnvIntervalsPatchRequest struct {
	ConfigInterval *int `json:"config_interval,omitempty"`
	LogInterval    *int `json:"log_interval,omitempty"`
	QueryInterval  *int `json:"query_interval,omitempty"`
}

// EnvExpirationPatchRequest is the body for PATCH /api/v1/environments/expiration/{env}.
// Action is one of: extend, expire, rotate, not-expire.
type EnvExpirationPatchRequest struct {
	Action string `json:"action"`
}

// ---------------------------------------------------------------------------
// Settings (Track 9)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Audit log (Track 10)
// ---------------------------------------------------------------------------

// AuditLogView is the SPA-canonical projection of one pkg/auditlog.AuditLog row.
// We use a hand-typed struct (rather than the storage struct directly) so the
// JSON envelope stays stable as the storage shape evolves. Timestamps are
// RFC3339 to match SavedQueryView / CarveFileView and the SPA's formatRelative
// parser.
type AuditLogView struct {
	ID            uint      `json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	Service       string    `json:"service"`
	Username      string    `json:"username"`
	Line          string    `json:"line"`
	LogType       uint      `json:"log_type"`
	Severity      uint      `json:"severity"`
	SourceIP      string    `json:"source_ip"`
	EnvironmentID uint      `json:"environment_id"`
	EnvUUID       string    `json:"env_uuid,omitempty"`
}

// AuditLogsPagedResponse is the SPA-canonical paginated response for
// GET /api/v1/audit-logs.
type AuditLogsPagedResponse struct {
	Items      []AuditLogView `json:"items"`
	Page       int            `json:"page"`
	PageSize   int            `json:"page_size"`
	TotalItems int64          `json:"total_items"`
	TotalPages int            `json:"total_pages"`
}

// SettingPatchRequest is the body for PATCH /api/v1/settings/{service}/{name}.
// Exactly one of String / Boolean / Integer must be supplied; the handler
// validates the type matches what's stored. Type is informational and
// optional — when omitted the handler infers from the supplied field.
type SettingPatchRequest struct {
	Type    string  `json:"type,omitempty"`
	String  *string `json:"string,omitempty"`
	Boolean *bool   `json:"boolean,omitempty"`
	Integer *int64  `json:"integer,omitempty"`
}

// ServiceConfigUpdateRequest is the body for PUT
// /api/v1/service-config/{service}/{section}. It takes exactly one of two
// forms.
//
// Value replaces the whole section, which pins EVERY field in it: stored
// values then beat flags, environment variables and YAML at startup. Use it to
// set a section from scratch.
//
// Patch and Reset change individual top-level fields. Patch pins each named
// field to the given value; Reset releases a field so it follows the process
// again from the next restart. Only pinned fields override anything, so a
// field you never touched keeps following its flag. Field names match
// case-insensitively; an unknown name is rejected.
type ServiceConfigUpdateRequest struct {
	Value json.RawMessage            `json:"value,omitempty" swaggertype:"object"`
	Patch map[string]json.RawMessage `json:"patch,omitempty" swaggertype:"object"`
	Reset []string                   `json:"reset,omitempty"`
}

// ServiceConfigApplyRequest is the optional body for POST
// /api/v1/service-config/apply. Empty service defaults to osctrl-api.
type ServiceConfigApplyRequest struct {
	Service string `json:"service,omitempty"`
}

type ServiceCommandResponse struct {
	CommandID     string     `json:"command_id"`
	TargetService string     `json:"target_service"`
	Action        string     `json:"action"`
	Status        string     `json:"status"`
	RequestedBy   string     `json:"requested_by"`
	RequestedFrom string     `json:"requested_from"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	ConsumedAt    *time.Time `json:"consumed_at,omitempty"`
	ConsumedBy    string     `json:"consumed_by,omitempty"`
	RecoveredAt   *time.Time `json:"recovered_at,omitempty"`
	RecoveredBy   string     `json:"recovered_by,omitempty"`
}

type ServiceConfigApplyResponse struct {
	Message string                  `json:"message"`
	Service string                  `json:"service"`
	Command *ServiceCommandResponse `json:"command,omitempty"`
}

// ServiceConfigStatusResponse is the body of GET
// /api/v1/service-config/{service}/status. It tells the SPA whether the
// service has DB edits that the YAML file on disk does not have
// (PendingChanges), and whether that service's process could write them out
// if asked (FileWritable, with FileReason explaining a refusal).
type ServiceConfigStatusResponse struct {
	Service        string    `json:"service"`
	PendingChanges bool      `json:"pending_changes"`
	FilePath       string    `json:"file_path"`
	FileWritable   bool      `json:"file_writable"`
	FileReason     string    `json:"file_reason,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

// ServiceConfigPersistRequest is the optional body for POST
// /api/v1/service-config/persist. Empty service defaults to osctrl-api.
type ServiceConfigPersistRequest struct {
	Service string `json:"service,omitempty"`
}

// ServiceConfigPersistResponse is returned by the persist endpoint. For
// osctrl-tls the write is performed asynchronously by the TLS process, so
// Command carries the queued command to poll.
type ServiceConfigPersistResponse struct {
	Message string                  `json:"message"`
	Service string                  `json:"service"`
	Command *ServiceCommandResponse `json:"command,omitempty"`
}

// TLSEnvironmentView is the low-privilege projection of an environment.
// UserLevel operators (env scope) need basic env metadata so the SPA can
// render its env switcher / dashboard / table chrome — but they MUST NOT
// receive the enroll secret, the certificate, or one-liner URLs that
// embed the secret. The full storage struct is admin-only via
// EnvironmentAdminHandler.
type TLSEnvironmentView struct {
	ID             uint      `json:"id"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	UUID           string    `json:"uuid"`
	Name           string    `json:"name"`
	Hostname       string    `json:"hostname"`
	Type           string    `json:"type"`
	Icon           string    `json:"icon"`
	DebugHTTP      bool      `json:"debug_http"`
	ConfigTLS      bool      `json:"config_tls"`
	ConfigInterval int       `json:"config_interval"`
	LoggingTLS     bool      `json:"logging_tls"`
	LogInterval    int       `json:"log_interval"`
	QueryTLS       bool      `json:"query_tls"`
	QueryInterval  int       `json:"query_interval"`
	CarvesTLS      bool      `json:"carves_tls"`
	AcceptEnrolls  bool      `json:"accept_enrolls"`
	EnrollExpire   time.Time `json:"enroll_expire"`
	RemoveExpire   time.Time `json:"remove_expire"`
}

// AdminUserView is the PII-minimized projection of an AdminUser for
// the GET /api/v1/users and GET /api/v1/users/{username} endpoints.
// Drops LastIPAddress / LastUserAgent / LastAccess / LastTokenUse: a
// super-admin reading another super-admin's record gets enough to
// manage them (username, email, fullname, admin/service flags, env
// scope) but not the network/timing metadata that helps an attacker
// who later compromises one super-admin profile target the others.
//
// Users querying THEIR OWN record see the metadata they need via the
// pre-existing UserMeResponse from /api/v1/users/me — this view is
// strictly for the cross-user "list / inspect another admin" paths.
type AdminUserView struct {
	ID            uint      `json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Username      string    `json:"username"`
	Email         string    `json:"email"`
	Fullname      string    `json:"fullname"`
	Admin         bool      `json:"admin"`
	UserAdmin     bool      `json:"user_admin"`
	EnvManager    bool      `json:"env_manager"`
	ReadOnlyAdmin bool      `json:"read_only_admin"`
	AlertAdmin    bool      `json:"alert_admin"`
	Service       bool      `json:"service"`
	UUID          string    `json:"uuid"`
	TokenExpire   time.Time `json:"token_expire"`
	EnvironmentID uint      `json:"environment_id"`
	// AuthSource is empty for the password-login path (the default),
	// "oidc" or "saml" for users of federated login, and "scim" for users
	// SCIM created that have not signed in yet. Surfaced so the SPA Users
	// page can show a badge alongside the existing admin/service labels.
	AuthSource string `json:"auth_source"`
	// Disabled accounts cannot log in; SCIM sets it on deactivation.
	Disabled bool `json:"disabled"`
}

// LogSinkFieldSpec is one field in a sink type's config schema. The SPA
// renders a typed form from this; the backend validates the submitted
// JSON against the registered Decode func.
type LogSinkFieldSpec struct {
	Name        string   `json:"name"`
	Label       string   `json:"label"`
	Type        string   `json:"type"`
	Required    bool     `json:"required"`
	Secret      bool     `json:"secret"`
	Placeholder string   `json:"placeholder,omitempty"`
	Help        string   `json:"help,omitempty"`
	Options     []string `json:"options,omitempty"`
	Default     any      `json:"default,omitempty"`
}

// LogSinkTypeSpec is one entry in the GET /api/v1/log-sinks/types
// response. It advertises a supported sink type, whether its config
// contains secrets (so the SPA masks those fields), the JSON keys that
// hold secrets (so the SPA can render password inputs for them), and
// the typed field schema the SPA renders as a dynamic form.
type LogSinkTypeSpec struct {
	Type         string             `json:"type"`
	Description  string             `json:"description"`
	HasSecret    bool               `json:"has_secret"`
	SecretFields []string           `json:"secret_fields,omitempty"`
	Fields       []LogSinkFieldSpec `json:"fields,omitempty"`
	Categories   []string           `json:"categories"`
}

// LogSinkCreateRequest is the body for POST /api/v1/log-sinks.
type LogSinkCreateRequest struct {
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	Enabled       bool            `json:"enabled"`
	Order         int             `json:"order"`
	Config        json.RawMessage `json:"config" swaggertype:"object"`
	EnvironmentID uint            `json:"environment_id"`
	Info          string          `json:"info,omitempty"`
	Categories    []string        `json:"categories,omitempty"`
}

// LogSinkUpdateRequest is the body for PUT /api/v1/log-sinks/{id}. All
// fields are required; a secret field set to "***" is merged from the
// previously stored value by the handler so the SPA can submit a form
// without re-entering every secret.
type LogSinkUpdateRequest struct {
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Enabled    bool            `json:"enabled"`
	Order      int             `json:"order"`
	Config     json.RawMessage `json:"config" swaggertype:"object"`
	Info       string          `json:"info,omitempty"`
	Categories []string        `json:"categories,omitempty"`
}

// LogSinkCloneRequest is the body for POST /api/v1/log-sinks/clone.
// SourceEnvironmentID 0 means "global". Overwrite=false returns 409 if
// the target environment already has sinks.
type LogSinkCloneRequest struct {
	SourceEnvironmentID uint `json:"source_environment_id"`
	TargetEnvironmentID uint `json:"target_environment_id"`
	Overwrite           bool `json:"overwrite"`
}

// ─────────────────────────────── alerts ───────────────────────────────

// AlertRuleCreateRequest is the body for POST /api/v1/alerts/rules and
// PUT /api/v1/alerts/rules/{id}. All fields are required on update.
type AlertRuleCreateRequest struct {
	Name          string `json:"name"`
	EnvironmentID uint   `json:"environment_id"`
	Source        string `json:"source"`
	// NodeUUID optionally scopes the rule to one node (used by the node
	// detail page's "Alert on this node" button). Empty = all nodes.
	NodeUUID       string `json:"node_uuid,omitempty"`
	MatchType      string `json:"match_type"`
	MatchField     string `json:"match_field,omitempty"`
	MatchValue     string `json:"match_value"`
	StatusSeverity string `json:"status_severity,omitempty"`
	// VulnMinSeverity is the threshold of a "vuln_finding" rule: kev,
	// critical, high, medium, low or any.
	VulnMinSeverity string `json:"vuln_min_severity,omitempty"`
	CooldownMinutes int    `json:"cooldown_minutes,omitempty"`
	// GroupBy selects what the cooldown/digest key keeps apart: detail
	// (default), entity, node or rule.
	GroupBy string `json:"group_by,omitempty"`
	// DigestMinutes buffers hits for this many minutes and sends one
	// summarized notification. 0 notifies immediately.
	DigestMinutes int    `json:"digest_minutes,omitempty"`
	ChannelIDs    []uint `json:"channel_ids,omitempty"`
	Enabled       bool   `json:"enabled"`
	Info          string `json:"info,omitempty"`
}

// AlertChannelCreateRequest is the body for POST /api/v1/alerts/channels
// and PUT /api/v1/alerts/channels/{id}. A secret field set to "***" on
// update is merged from the previously stored value by the handler.
type AlertChannelCreateRequest struct {
	Name          string          `json:"name"`
	EnvironmentID uint            `json:"environment_id"`
	Type          string          `json:"type"`
	Enabled       bool            `json:"enabled"`
	Config        json.RawMessage `json:"config" swaggertype:"object"`
	Info          string          `json:"info,omitempty"`
}

// AlertChannelTestRequest is the body for POST /api/v1/alerts/channels/test:
// deliver one synthetic notification through this config without storing
// it. ID, when set, names the stored channel whose secrets fill in any
// "***" placeholder the form did not touch.
type AlertChannelTestRequest struct {
	ID     uint            `json:"id,omitempty"`
	Type   string          `json:"type"`
	Config json.RawMessage `json:"config" swaggertype:"object"`
}

// AlertSilenceCreateRequest is the body for POST /api/v1/alerts/silences.
// EndsAt is required and must be in the future; StartsAt defaults to now.
// EnvironmentID=0 and RuleID=0 widen the window to every environment/rule.
// TagID narrows it to nodes carrying that tag; 0 = no tag narrowing.
type AlertSilenceCreateRequest struct {
	EnvironmentID uint   `json:"environment_id"`
	RuleID        uint   `json:"rule_id"`
	TagID         uint   `json:"tag_id,omitempty"`
	NodeUUID      string `json:"node_uuid,omitempty"`
	Entity        string `json:"entity,omitempty"`
	Owner         string `json:"owner,omitempty"`
	Reason        string `json:"reason"`
	StartsAt      string `json:"starts_at,omitempty"`
	EndsAt        string `json:"ends_at"`
}

// AlertAcknowledgementCreateRequest is the body for
// POST /api/v1/alerts/acknowledgements. RuleID is required and ExpiresAt must
// be in the future. The owner is always the authenticated user.
type AlertAcknowledgementCreateRequest struct {
	EnvironmentID uint   `json:"environment_id"`
	RuleID        uint   `json:"rule_id"`
	NodeUUID      string `json:"node_uuid,omitempty"`
	Entity        string `json:"entity,omitempty"`
	Note          string `json:"note,omitempty"`
	ExpiresAt     string `json:"expires_at"`
}

// AlertFieldSpec is one field in an alert channel type's config schema.
type AlertFieldSpec struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
	Default     any    `json:"default,omitempty"`
}

// AlertChannelTypeSpec is one entry in the GET /api/v1/alerts/channels/types
// response.
type AlertChannelTypeSpec struct {
	Type         string           `json:"type"`
	Description  string           `json:"description"`
	HasSecret    bool             `json:"has_secret"`
	SecretFields []string         `json:"secret_fields,omitempty"`
	Fields       []AlertFieldSpec `json:"fields,omitempty"`
}

// OsqueryVersionEntry is the SHA-256 of one official osquery package.
type OsqueryVersionEntry struct {
	Platform  string    `json:"platform"`
	Arch      string    `json:"arch"`
	Format    string    `json:"format"`
	SHA256    string    `json:"sha256"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// OsqueryVersionView is a library version with its digests.
type OsqueryVersionView struct {
	Version string                `json:"version"`
	Entries []OsqueryVersionEntry `json:"entries"`
	InUse   bool                  `json:"in_use"`
}

// OsqueryEntryRequest is one digest in a library PUT.
type OsqueryEntryRequest struct {
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	Format   string `json:"format"`
	SHA256   string `json:"sha256"`
}

// OsqueryVersionPutRequest adds or replaces the digests of a library version.
type OsqueryVersionPutRequest struct {
	Entries []OsqueryEntryRequest `json:"entries"`
}

// OsqueryTargetView is the osquery version an environment is rolled out to.
type OsqueryTargetView struct {
	Version   string    `json:"version"`
	RequestID string    `json:"request_id"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// OsqueryVersionHostCount is the number of hosts of an environment on a version.
type OsqueryVersionHostCount struct {
	Version string `json:"version"`
	Count   int64  `json:"count"`
}

// EnvOsqueryResponse is the osquery target of an environment with its host counts.
type EnvOsqueryResponse struct {
	Target *OsqueryTargetView        `json:"target"`
	Counts []OsqueryVersionHostCount `json:"counts"`
	// Available lists the library version names (no digests), ascending.
	Available []string `json:"available"`
	// Rollout is the environment's latest rollout, null when it never had one.
	Rollout *EnvOsqueryRollout `json:"rollout"`
	// WindowsHosts is the number of Windows hosts in the environment; Windows
	// upgrades cannot be rolled back automatically.
	WindowsHosts int `json:"windows_hosts"`
}

// EnvOsqueryRolloutCounts are the host counts of a rollout.
type EnvOsqueryRolloutCounts struct {
	Eligible   int `json:"eligible"`
	Upgraded   int `json:"upgraded"`
	Waiting    int `json:"waiting"`
	RolledBack int `json:"rolled_back"`
}

// EnvOsqueryRolledBackHost is a host that rejected the rollout's version. Host
// and Reason are reported by the host and are untrusted.
type EnvOsqueryRolledBackHost struct {
	Host   string    `json:"host"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// EnvOsqueryRollout is the staged rollout of an environment target. Stage is
// 1-based and Stages lists the share (percent) of hosts per stage.
type EnvOsqueryRollout struct {
	State         string                    `json:"state"`
	RequestID     string                    `json:"request_id"`
	Version       string                    `json:"version"`
	Stage         int                       `json:"stage"`
	Stages        []int                     `json:"stages"`
	StageOpenedAt time.Time                 `json:"stage_opened_at"`
	NextStageAt   *time.Time                `json:"next_stage_at"`
	Counts        EnvOsqueryRolloutCounts   `json:"counts"`
	Paused        *EnvOsqueryRolledBackHost `json:"paused"`
	// RolledBackHosts is newest first, at most 50.
	RolledBackHosts []EnvOsqueryRolledBackHost `json:"rolled_back_hosts"`
}

// OsqueryTargetRequest sets an environment target or a node pin.
type OsqueryTargetRequest struct {
	Version   string     `json:"version"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// OsqueryPinView is a node's pin.
type OsqueryPinView struct {
	Version   string     `json:"version"`
	RequestID string     `json:"request_id"`
	ExpiresAt *time.Time `json:"expires_at"`
	UpdatedBy string     `json:"updated_by"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// OsqueryEffectiveTarget is the version a node is rolled out to and where it comes from.
type OsqueryEffectiveTarget struct {
	Version string `json:"version"`
	Source  string `json:"source"` // pin or environment
}

// OsqueryUpgradeView is the last upgrade report of a node's osctrld. The
// strings are reported by the host and are untrusted; only validated values are stored.
type OsqueryUpgradeView struct {
	Result     string    `json:"result"`
	Version    string    `json:"version"`
	Reason     string    `json:"reason"`
	RequestID  string    `json:"request_id"`
	ReportedAt time.Time `json:"reported_at"`
}

// NodeOsqueryResponse is the osquery upgrade state of a node.
type NodeOsqueryResponse struct {
	Pin              *OsqueryPinView         `json:"pin"`
	Target           *OsqueryEffectiveTarget `json:"target"`
	InstalledVersion string                  `json:"installed_version"`
	Upgrade          *OsqueryUpgradeView     `json:"upgrade"`
	// Available lists the library version names (no digests), ascending.
	Available []string `json:"available"`
	// PlatformUnsupported is true when the node's stored platform has no
	// osquery package (for example freebsd), so osctrld cannot upgrade it.
	// Windows is supported.
	PlatformUnsupported bool `json:"platform_unsupported"`
	// Rollout is set only while the environment's staged rollout (running or
	// paused) is what the node's target comes from; null otherwise.
	Rollout *NodeOsqueryRollout `json:"rollout"`
}

// NodeOsqueryRollout tells where a node stands in the environment rollout.
// Stage is the 1-based stage the host joins, Stages the percent per stage.
// EligibleAt is when that stage opens, null when paused or already open.
type NodeOsqueryRollout struct {
	State      string     `json:"state"`
	Stage      int        `json:"stage"`
	Stages     []int      `json:"stages"`
	EligibleAt *time.Time `json:"eligible_at"`
}
