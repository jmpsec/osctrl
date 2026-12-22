package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/health"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
)

// healthCheckTimeout bounds every DB/Redis check the health endpoint makes.
// This page's entire job is to answer during an outage, so a saturated pool
// or a blackholed connection must not hang the request forever — it must
// render "down" within a fixed budget instead.
const healthCheckTimeout = 3 * time.Second

// versionCheckInterval is the minimum time between on-demand version checks.
// It is longer than the fetch timeout, so two checks never overlap.
const versionCheckInterval = time.Minute

type eventStatsProvider interface {
	Snapshot() events.Stats
}

// healthStatusResponse is the payload the SPA renders. One response carries
// every component and its details, so the page's drill-downs are expansions
// rather than extra round trips.
type healthStatusResponse struct {
	GeneratedAt time.Time          `json:"generated_at"`
	Components  []health.Component `json:"components"`
	Upgrade     health.UpgradeInfo `json:"upgrade"`
}

// HealthStatusHandler — GET /api/v1/health/status
//
// @Summary Deployment health
// @Description Component health, per-service runtime detail, live-update transport counters, and upgrade status. Admin only.
// @Tags health
// @Produce json
// @Success 200 {object} healthStatusResponse
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Health reporting disabled"
// @Security ApiKeyAuth
// @Router /api/v1/health/status [get]
func (h *HandlersApi) HealthStatusHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.HasRoleContext(r.Context(), ctx[ctxUser], users.RoleReadOnly) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use health API by user %s", ctx[ctxUser]))
		return
	}
	if h.Health == nil {
		apiErrorResponse(w, "health reporting not enabled", http.StatusServiceUnavailable, nil)
		return
	}

	checkCtx, cancel := context.WithTimeout(r.Context(), healthCheckTimeout)
	defer cancel()

	now := time.Now()
	components := []health.Component{
		h.databaseComponent(checkCtx),
		h.redisComponent(checkCtx),
		h.apiComponent(),
	}

	row, err := h.Health.GetContext(checkCtx, config.ServiceTLS)
	components = append(components,
		health.ServiceComponent(row, err, now, h.ServiceVersion),
		health.WorkersComponent(row, err, now),
	)
	if provider, ok := h.Events.(eventStatsProvider); ok {
		components = append(components, health.EventsComponent(provider.Snapshot(), row, err, now))
	}
	if h.Vulns != nil {
		components = append(components, h.Vulns.HealthComponent(checkCtx))
	}

	upgrade := health.UpgradeInfo{Current: h.ServiceVersion}
	if h.HealthVersions != nil {
		upgrade = h.HealthVersions.Info(row.Version)
	}
	upgrade.CheckEnabled = h.versionCheckURL != ""

	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, healthStatusResponse{
		GeneratedAt: now,
		Components:  components,
		Upgrade:     upgrade,
	})
}

// HealthVersionCheckHandler — POST /api/v1/health/version-check
//
// @Summary Check for new releases now
// @Description Fetches the upstream release information and returns the updated upgrade status. A failed check keeps the previous result. Superuser only, at most one check per minute.
// @Tags health
// @Produce json
// @Success 200 {object} health.UpgradeInfo
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Health reporting or version check disabled"
// @Failure 429 {object} types.ApiErrorResponse "Checked less than a minute ago"
// @Failure 502 {object} types.ApiErrorResponse "Upstream check failed"
// @Security ApiKeyAuth
// @Router /api/v1/health/version-check [post]
func (h *HandlersApi) HealthVersionCheckHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user := r.Context().Value(ContextKey(contextAPI)).(ContextValue)[ctxUser]
	if !h.Users.HasRoleContext(r.Context(), user, users.RoleSuperuser) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to run version check by user %s", user))
		return
	}
	if h.Health == nil || h.HealthVersions == nil || h.versionCheckURL == "" {
		apiErrorResponse(w, "version check not enabled", http.StatusNotFound, nil)
		return
	}
	// One shared key: the limit protects the external host, not a client.
	if !h.versionCheckLimiter.Allow("") {
		w.Header().Set("Retry-After", strconv.Itoa(int(versionCheckInterval.Seconds())))
		apiErrorResponse(w, "version check already ran in the last minute, try again later", http.StatusTooManyRequests, nil)
		return
	}
	if err := h.HealthVersions.Refresh(h.versionCheckURL); err != nil {
		log.Err(err).Msg("error running on-demand version check")
		h.AuditLog.SettingsAction(user, "version check failed", utils.GetIP(r))
		apiErrorResponse(w, "could not retrieve release information", http.StatusBadGateway, err)
		return
	}
	h.AuditLog.SettingsAction(user, "version check", utils.GetIP(r))

	// The TLS version only feeds the skew warning; without it the check
	// result is still good.
	dbCtx, cancel := context.WithTimeout(r.Context(), healthCheckTimeout)
	defer cancel()
	row, err := h.Health.GetContext(dbCtx, config.ServiceTLS)
	if err != nil {
		log.Debug().Err(err).Msg("no osctrl-tls status for version check")
	}
	upgrade := h.HealthVersions.Info(row.Version)
	upgrade.CheckEnabled = true
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, upgrade)
}

// databaseComponent pings the database, on top of the existing background
// health monitor's verdict. ctx carries the bounded health-check deadline.
func (h *HandlersApi) databaseComponent(ctx context.Context) health.Component {
	var degraded bool
	if h.DBHealth != nil {
		degraded = h.DBHealth.IsDegraded()
	}
	start := time.Now()
	var pingErr error
	sqlDB, err := h.DB.DB()
	if err != nil {
		pingErr = err
	} else {
		pingErr = sqlDB.PingContext(ctx)
	}
	return health.DatabaseComponent(degraded, pingErr, time.Since(start))
}

// redisComponent reuses the existing cache manager check. ctx carries the
// bounded health-check deadline.
func (h *HandlersApi) redisComponent(ctx context.Context) health.Component {
	start := time.Now()
	var err error
	if h.Redis == nil {
		err = fmt.Errorf("redis is not configured")
	} else {
		err = h.Redis.CheckContext(ctx)
	}
	return health.RedisComponent(err, time.Since(start))
}

// apiComponent reports this process. It is operational by definition — it
// answered the request — so the value here is the runtime detail.
func (h *HandlersApi) apiComponent() health.Component {
	stats := health.Snapshot(h.StartedAt)
	return health.Component{
		ID:      "api",
		Name:    "osctrl-api",
		Status:  health.StatusOperational,
		Summary: fmt.Sprintf("up %s, %d goroutines", time.Since(h.StartedAt).Round(time.Minute), stats.Goroutines),
		Details: map[string]any{
			"version":        h.ServiceVersion,
			"uptime_seconds": stats.UptimeSeconds,
			"goroutines":     stats.Goroutines,
			"runtime":        stats,
		},
	}
}
