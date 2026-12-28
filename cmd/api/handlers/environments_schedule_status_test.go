package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
)

func TestEnvScheduleStatus(t *testing.T) {
	h, _ := setupEnvConfigPatch(t)
	require.NoError(t, h.DB.AutoMigrate(&nodes.OsqueryNode{}, &logging.OsqueryResultData{}, &logging.OsqueryStatusData{}))
	require.NoError(t, h.DB.Model(&environments.TLSEnvironment{}).Where("uuid = ?", "env-a").
		Update("schedule", `{"q":{"query":"select 1","interval":60}}`).Error)
	require.NoError(t, h.DB.Create(&environments.TLSEnvironment{UUID: "env-b", Name: "b"}).Error)
	env, err := h.Envs.Get("a")
	require.NoError(t, err)
	for _, uuid := range []string{"ONE", "TWO"} {
		require.NoError(t, h.DB.Create(&nodes.OsqueryNode{UUID: uuid, Platform: "ubuntu", EnvironmentID: env.ID, LastSeen: time.Now()}).Error)
	}
	require.NoError(t, h.DB.Create(&logging.OsqueryResultData{UUID: "ONE", Environment: "a", Name: "q"}).Error)
	handler := h.EnvScheduleStatusHandler
	call := func(user, env, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/x"+query, nil)
		req.SetPathValue("env", env)
		req = req.WithContext(context.WithValue(req.Context(), ContextKey(contextAPI), ContextValue{ctxUser: user}))
		rr := httptest.NewRecorder()
		handler(rr, req)
		return rr
	}
	require.NoError(t, h.Users.Create(users.AdminUser{Username: "a-admin"}))
	require.NoError(t, h.Users.SetEnvLevel("a-admin", "env-a", users.AdminLevel, true))
	read := func(query string) types.ScheduleStatus {
		t.Helper()
		rr := call("a-admin", "a", query)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var s types.ScheduleStatus
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &s))
		return s
	}

	s := read("")
	require.True(t, s.HasLogs)
	require.Len(t, s.Queries, 1)
	require.EqualValues(t, 2, s.Queries[0].Hosts)
	require.EqualValues(t, 1, s.Queries[0].Reporting)
	require.WithinDuration(t, time.Now().Add(-24*time.Hour), s.Since, time.Minute)
	require.WithinDuration(t, time.Now().Add(-168*time.Hour), read("?hours=168").Since, time.Minute)
	for _, hours := range []string{"0", "-1", "169", "x"} {
		require.Equal(t, http.StatusBadRequest, call("root", "a", "?hours="+hours).Code, hours)
	}
	require.Equal(t, http.StatusNotFound, call("root", "missing", "").Code)

	require.NoError(t, h.Users.Create(users.AdminUser{Username: "viewer"}))
	require.NoError(t, h.Users.SetEnvLevel("viewer", "env-a", users.UserLevel, true))
	require.NoError(t, h.Users.Create(users.AdminUser{Username: "b-admin"}))
	require.NoError(t, h.Users.SetEnvLevel("b-admin", "env-b", users.AdminLevel, true))
	require.Equal(t, http.StatusForbidden, call("viewer", "a", "").Code)
	require.Equal(t, http.StatusForbidden, call("b-admin", "a", "").Code)

	handler = h.EnvScheduleResultsHandler
	rr := call("a-admin", "a", "?query=q&limit=5")
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var page types.ScheduleResults
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &page))
	require.Len(t, page.Items, 1)
	require.Equal(t, "ONE", page.Items[0].UUID)
	for query, code := range map[string]int{
		"": http.StatusBadRequest, "?query=q&hours=0": http.StatusBadRequest, "?query=q&limit=0": http.StatusBadRequest,
		"?query=q&limit=101": http.StatusBadRequest, "?query=q&before=x": http.StatusBadRequest,
		"?query=nope": http.StatusNotFound, "?query=q&pack=nope": http.StatusNotFound,
	} {
		require.Equal(t, code, call("a-admin", "a", query).Code, query)
	}
	require.Equal(t, http.StatusForbidden, call("viewer", "a", "?query=q").Code)
	require.Equal(t, http.StatusForbidden, call("b-admin", "a", "?query=q").Code)
}
