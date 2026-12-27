package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupAutoArchive(t *testing.T) (*gorm.DB, *HandlersApi, environments.TLSEnvironment) {
	t.Helper()
	db, h, env, _ := setupConsoleHandlers(t)
	var err error
	h.AuditLog, err = auditlog.CreateAuditLogManager(db, "osctrl-api", true)
	require.NoError(t, err)
	h.NodeConfig, err = nodeconfig.NewManager(db, nil)
	require.NoError(t, err)
	require.NoError(t, db.Unscoped().Where("1 = 1").Delete(&nodes.OsqueryNode{}).Error)
	return db, h, env
}

func addNode(t *testing.T, db *gorm.DB, env environments.TLSEnvironment, uuid string, daysAgo int) {
	t.Helper()
	at := time.Now().AddDate(0, 0, -daysAgo)
	require.NoError(t, db.Create(&nodes.OsqueryNode{
		UUID: uuid, Hostname: "host-" + uuid, EnvironmentID: env.ID, Environment: env.Name, LastSeen: at, UpdatedAt: at,
	}).Error)
}

func autoArchiveCall(h *HandlersApi, method, env, user, query, body string) *httptest.ResponseRecorder {
	req := consoleRequest(method, "/api/v1/environments/auto-archive/"+env+query, []byte(body), user)
	req.SetPathValue("env", env)
	rr := httptest.NewRecorder()
	if method == http.MethodPut {
		h.EnvironmentAutoArchiveSetHandler(rr, req)
	} else {
		h.EnvironmentAutoArchiveHandler(rr, req)
	}
	return rr
}

func TestEnvironmentAutoArchiveAPI(t *testing.T) {
	db, h, env := setupAutoArchive(t)
	other := environments.TLSEnvironment{Name: "other", UUID: "other-uuid"}
	require.NoError(t, db.Create(&other).Error)
	require.NoError(t, h.Users.CreatePermission(users.UserPermission{Username: "bob", AccessType: int(users.UserLevel), AccessValue: true, Environment: env.UUID, EnvironmentID: env.ID}))
	addNode(t, db, env, "LIVE", 0)
	addNode(t, db, env, "D40", 40)
	addNode(t, db, env, "D100", 100)
	check := func(rr *httptest.ResponseRecorder, want nodes.AutoArchive) {
		t.Helper()
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var got nodes.AutoArchive
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		require.Equal(t, want, got)
	}
	check(autoArchiveCall(h, http.MethodGet, env.Name, "alice", "", ""), nodes.AutoArchive{})
	check(autoArchiveCall(h, http.MethodGet, env.Name, "alice", "?days=30", ""), nodes.AutoArchive{Days: 30, StaleNodes: 2})
	check(autoArchiveCall(h, http.MethodGet, env.Name, "alice", "", ""), nodes.AutoArchive{})
	check(autoArchiveCall(h, http.MethodPut, env.UUID, "alice", "", `{"days":90}`), nodes.AutoArchive{Days: 90, StaleNodes: 1})
	check(autoArchiveCall(h, http.MethodGet, env.Name, "alice", "", ""), nodes.AutoArchive{Days: 90, StaleNodes: 1})
	check(autoArchiveCall(h, http.MethodPut, env.UUID, "alice", "", `{"days":0}`), nodes.AutoArchive{})
	var audit []auditlog.AuditLog
	require.NoError(t, db.Order("id").Find(&audit).Error)
	require.Len(t, audit, 2)
	require.Contains(t, audit[0].Line, "auto_archive_days: 0 -> 90")
	require.Contains(t, audit[1].Line, "auto_archive_days: 90 -> 0")
	require.Equal(t, env.ID, audit[0].EnvironmentID)

	for _, method := range []string{http.MethodGet, http.MethodPut} {
		require.Equal(t, http.StatusForbidden, autoArchiveCall(h, method, env.Name, "bob", "", `{"days":30}`).Code)
		require.Equal(t, http.StatusForbidden, autoArchiveCall(h, method, "other", "alice", "", `{"days":30}`).Code)
		require.Equal(t, http.StatusNotFound, autoArchiveCall(h, method, "missing", "alice", "", `{"days":30}`).Code)
	}
	for _, query := range []string{"?days=x", "?days=6", "?days=-1", "?days=3651"} {
		require.Equal(t, http.StatusBadRequest, autoArchiveCall(h, http.MethodGet, env.Name, "alice", query, "").Code, query)
	}
	for _, body := range []string{`{}`, `null`, `{"days":null}`, `{"days":6}`, `{"days":"30"}`, `{"days":30.5}`, `{"days":30,"x":1}`, `{"days":30} {}`, strings.Repeat(" ", 1025)} {
		require.Equal(t, http.StatusBadRequest, autoArchiveCall(h, http.MethodPut, env.Name, "alice", "", body).Code, body)
	}
	days, err := h.Settings.AutoArchiveDays(env.ID)
	require.NoError(t, err)
	require.Zero(t, days)
}

func TestAutoArchiveNodes(t *testing.T) {
	db, h, env := setupAutoArchive(t)
	off := environments.TLSEnvironment{Name: "off", UUID: "off-uuid"}
	require.NoError(t, db.Create(&off).Error)
	for _, e := range []environments.TLSEnvironment{env, off} {
		addNode(t, db, e, "LIVE-"+e.Name, 0)
		addNode(t, db, e, "OLD-"+e.Name, 40)
	}
	// The same host is also enrolled, and alive, in the other environment.
	addNode(t, db, env, "BOTH", 40)
	addNode(t, db, off, "BOTH", 0)
	for _, uuid := range []string{"OLD-env", "BOTH"} {
		require.NoError(t, db.Create(&nodeconfig.Override{NodeUUID: uuid}).Error)
	}
	require.Zero(t, h.AutoArchiveNodes(t.Context()), "off by default")

	_, err := h.Envs.SetAutoArchiveDays(env.ID, 30)
	require.NoError(t, err)
	require.Equal(t, 2, h.AutoArchiveNodes(t.Context()))
	var left []string
	require.NoError(t, db.Model(&nodes.OsqueryNode{}).Order("environment, uuid").Pluck("uuid", &left).Error)
	require.Equal(t, []string{"LIVE-env", "BOTH", "LIVE-off", "OLD-off"}, left)
	var overrides []string
	require.NoError(t, db.Model(&nodeconfig.Override{}).Order("node_uuid").Pluck("node_uuid", &overrides).Error)
	require.Equal(t, []string{"BOTH"}, overrides, "the override of a host enrolled elsewhere stays")

	var audit []auditlog.AuditLog
	require.NoError(t, db.Order("id").Find(&audit).Error)
	require.Len(t, audit, 2)
	require.Contains(t, audit[0].Line, "archived node OLD-env (host-OLD-env), last seen 20")
	require.Contains(t, audit[0].Line, "by the 30-day auto-archive policy")
	require.Equal(t, "osctrl-api", audit[0].Username)
	require.Equal(t, env.ID, audit[0].EnvironmentID)
}
