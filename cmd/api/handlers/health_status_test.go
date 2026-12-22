package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/health"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func setupHealthHandler(t *testing.T) (*HandlersApi, *health.Manager) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+strings.NewReplacer("/", "_", " ", "_").Replace(t.Name())+"?mode=memory&cache=shared"), &gorm.Config{})
	require.NoError(t, err)
	userManager := users.CreateUserManager(db)
	require.NoError(t, userManager.Create(users.AdminUser{Username: "alice", Admin: true}))
	require.NoError(t, userManager.Create(users.AdminUser{Username: "bob"}))
	auditLog, err := auditlog.CreateAuditLogManager(db, "osctrl-api", false)
	require.NoError(t, err)
	mgr := health.NewManager(db)
	h := CreateHandlersApi(
		WithDB(db),
		WithUsers(userManager),
		WithAuditLog(auditLog),
		WithDebugHTTP(&config.YAMLConfigurationDebug{}),
		WithHealth(mgr),
		WithHealthVersions(health.NewVersionCache("0.5.8")),
		WithStartedAt(time.Now().Add(-time.Hour)),
	)
	return h, mgr
}

func healthRequest(user string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health/status", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	return req.WithContext(alertsCtx(user))
}

func TestHealthStatusRejectsNonAdmin(t *testing.T) {
	h, _ := setupHealthHandler(t)
	rr := httptest.NewRecorder()
	h.HealthStatusHandler(rr, healthRequest("bob"))
	require.Equal(t, http.StatusForbidden, rr.Code)
}

func TestHealthStatusReturns503WhenDisabled(t *testing.T) {
	h, _ := setupHealthHandler(t)
	h.Health = nil
	rr := httptest.NewRecorder()
	h.HealthStatusHandler(rr, healthRequest("alice"))
	require.Equal(t, http.StatusServiceUnavailable, rr.Code)
}

func TestHealthStatusReportsComponents(t *testing.T) {
	h, mgr := setupHealthHandler(t)
	h.Events = &testEventSource{stats: events.Stats{Enabled: true, Healthy: true, Subscribers: 2}}
	require.NoError(t, mgr.Report(health.ServiceStatus{
		Service: "tls", Version: "0.5.8",
		StartedAt: time.Now().Add(-2 * time.Hour), ReportedAt: time.Now(),
		Goroutines: 71,
		Payload:    `{"alerts":{"enabled":true,"queue_depth":0,"queue_capacity":8192,"dispatched":9},"events":{"enabled":true,"healthy":true}}`,
	}))

	rr := httptest.NewRecorder()
	h.HealthStatusHandler(rr, healthRequest("alice"))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	var resp healthStatusResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))

	byID := map[string]health.Component{}
	for _, c := range resp.Components {
		byID[c.ID] = c
	}
	require.Contains(t, byID, "database")
	require.Contains(t, byID, "redis")
	require.Contains(t, byID, "api")
	require.Contains(t, byID, "events")
	require.Equal(t, health.StatusOperational, byID["api"].Status)
	require.Equal(t, health.StatusOperational, byID["events"].Status)
	require.Equal(t, health.StatusOperational, byID["tls"].Status)
	require.Equal(t, health.StatusOperational, byID["workers"].Status)
	require.Equal(t, "0.5.8", resp.Upgrade.Current)
	require.False(t, resp.Upgrade.Skew)
}

func TestHealthStatusFlagsMissingTLS(t *testing.T) {
	h, _ := setupHealthHandler(t)
	rr := httptest.NewRecorder()
	h.HealthStatusHandler(rr, healthRequest("alice"))
	require.Equal(t, http.StatusOK, rr.Code)

	var resp healthStatusResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	for _, c := range resp.Components {
		if c.ID == "tls" {
			require.Equal(t, health.StatusUnknown, c.Status)
			require.Contains(t, c.Summary, "--health-enabled")
			return
		}
	}
	t.Fatal("tls component missing from the response")
}

func TestHealthStatusIncludesAdvisoryFeedsWhenEnabled(t *testing.T) {
	h, _ := setupHealthHandler(t)
	require.NoError(t, vulns.Migrate(h.DB))
	h.Vulns = vulns.NewReader(h.DB, 0)
	rr := httptest.NewRecorder()
	h.HealthStatusHandler(rr, healthRequest("alice"))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), `"id":"vulnerabilities"`)
}

func versionCheck(h *HandlersApi, user string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/health/version-check", nil)
	rr := httptest.NewRecorder()
	h.HealthVersionCheckHandler(rr, req.WithContext(alertsCtx(user)))
	return rr
}

func TestHealthVersionCheck(t *testing.T) {
	h, mgr := setupHealthHandler(t)
	h.AuditLog.Enabled = true
	require.NoError(t, h.Users.Create(users.AdminUser{Username: "carol", ReadOnlyAdmin: true}))
	require.NoError(t, mgr.Report(health.ServiceStatus{Service: "tls", Version: "0.5.7", ReportedAt: time.Now()}))
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches++
		_, _ = w.Write([]byte(`{"latestRelease":"9.9.9","suggestedRelease":"9.9.8"}`))
	}))
	t.Cleanup(srv.Close)
	require.Equal(t, http.StatusNotFound, versionCheck(h, "alice").Code)
	WithVersionCheck(srv.URL)(h)

	// Refused callers neither fetch nor use up the shared limit.
	require.Equal(t, http.StatusForbidden, versionCheck(h, "bob").Code)
	require.Equal(t, http.StatusForbidden, versionCheck(h, "carol").Code)
	require.Zero(t, fetches)

	rr := versionCheck(h, "alice")
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var got health.UpgradeInfo
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	require.True(t, got.Checked)
	require.True(t, got.CheckEnabled)
	require.True(t, got.Skew)
	require.Equal(t, "9.9.9", got.Latest)
	require.Equal(t, "9.9.8", got.Suggested)
	require.WithinDuration(t, time.Now(), got.CheckedAt, time.Minute)
	logs, err := h.AuditLog.GetAll()
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Equal(t, "alice", logs[0].Username)

	rr = versionCheck(h, "alice")
	require.Equal(t, http.StatusTooManyRequests, rr.Code)
	require.Equal(t, "60", rr.Header().Get("Retry-After"))
	require.Equal(t, 1, fetches)
}

func TestHealthVersionCheckFailureKeepsPreviousResult(t *testing.T) {
	h, _ := setupHealthHandler(t)
	h.HealthVersions.Set(version.VersionData{LatestRelease: "0.6.2", SuggestedRelease: "0.5.8"})
	before := h.HealthVersions.Info("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	WithVersionCheck(srv.URL)(h)

	require.Equal(t, http.StatusBadGateway, versionCheck(h, "alice").Code)
	require.Equal(t, before, h.HealthVersions.Info(""))
}

func TestHealthStatusReportsCheckEnabled(t *testing.T) {
	h, _ := setupHealthHandler(t)
	for _, url := range []string{"", "https://example.com"} {
		WithVersionCheck(url)(h)
		rr := httptest.NewRecorder()
		h.HealthStatusHandler(rr, healthRequest("alice"))
		var resp healthStatusResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		require.Equal(t, url != "", resp.Upgrade.CheckEnabled)
	}
}
