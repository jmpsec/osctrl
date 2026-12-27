package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
)

func configVersionsCall(h http.HandlerFunc, method, user, env string, id uint) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/x", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.SetPathValue("env", env)
	req.SetPathValue("id", strconv.FormatUint(uint64(id), 10))
	req = req.WithContext(context.WithValue(req.Context(), ContextKey(contextAPI), ContextValue{ctxUser: user}))
	rr := httptest.NewRecorder()
	h(rr, req)
	return rr
}

// setupConfigVersions is setupEnvConfigPatch with every section filled in, as
// in an environment osctrl created.
func setupConfigVersions(t *testing.T) (*HandlersApi, *environments.EnvManager) {
	t.Helper()
	h, envs := setupEnvConfigPatch(t)
	require.NoError(t, h.DB.Model(&environments.TLSEnvironment{}).Where("uuid = ?", "env-a").
		Updates(environments.TLSEnvironment{Options: "{}", Schedule: "{}", Packs: "{}", Decorators: "{}", ATC: "{}"}).Error)
	return h, envs
}

func TestEnvConfigVersionsListShowRestore(t *testing.T) {
	h, envs := setupConfigVersions(t)
	schedule := `{"q":{"query":"select 1","interval":60}}`
	require.Equal(t, http.StatusOK, patchEnvConfig(t, h, map[string]string{"schedule": schedule, "flags": "--new=1"}).Code)
	require.Equal(t, http.StatusOK, patchEnvConfig(t, h, map[string]string{"schedule": "{}"}).Code)

	rr := configVersionsCall(h.EnvConfigVersionsHandler, http.MethodGet, "root", "a", 0)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var list []environments.ConfigVersion
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &list))
	require.Len(t, list, 3)
	require.Equal(t, "root", list[0].Username)
	require.NotContains(t, rr.Body.String(), "select 1")

	rr = configVersionsCall(h.EnvConfigVersionHandler, http.MethodGet, "root", "a", list[1].ID)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var version environments.ConfigVersion
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &version))
	require.Equal(t, schedule, version.Schedule)

	require.NoError(t, h.DB.Unscoped().Where("1 = 1").Delete(&auditlog.AuditLog{}).Error)
	rr = configVersionsCall(h.EnvConfigVersionRestoreHandler, http.MethodPost, "root", "a", list[1].ID)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var conf types.EnvConfigResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &conf))
	require.Equal(t, schedule, conf.Schedule)
	require.Equal(t, "--new=1", conf.Flags, "flags are not part of a version")
	env, err := envs.Get("a")
	require.NoError(t, err)
	require.Contains(t, env.Configuration, "select 1")
	var audit []auditlog.AuditLog
	require.NoError(t, h.DB.Find(&audit).Error)
	require.Len(t, audit, 1)
	require.Contains(t, audit[0].Line, "restore config version "+strconv.FormatUint(uint64(list[1].ID), 10)+" on env a")
	require.Equal(t, env.ID, audit[0].EnvironmentID)
}

func TestEnvConfigVersionsNeedEnvAdmin(t *testing.T) {
	h, envs := setupConfigVersions(t)
	require.NoError(t, h.DB.Create(&environments.TLSEnvironment{UUID: "env-b", Name: "b"}).Error)
	require.Equal(t, http.StatusOK, patchEnvConfig(t, h, map[string]string{"schedule": `{"q":{"query":"select 1","interval":60}}`}).Code)
	env, err := envs.Get("a")
	require.NoError(t, err)
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)

	require.NoError(t, h.Users.Create(users.AdminUser{Username: "viewer"}))
	require.NoError(t, h.Users.Create(users.AdminUser{Username: "b-admin"}))
	require.NoError(t, h.Users.SetEnvLevel("viewer", "env-a", users.UserLevel, true))
	require.NoError(t, h.Users.SetEnvLevel("b-admin", "env-b", users.AdminLevel, true))

	for _, call := range []struct {
		h      http.HandlerFunc
		method string
	}{
		{h.EnvConfigVersionsHandler, http.MethodGet},
		{h.EnvConfigVersionHandler, http.MethodGet},
		{h.EnvConfigVersionRestoreHandler, http.MethodPost},
	} {
		for _, user := range []string{"viewer", "b-admin"} {
			require.Equal(t, http.StatusForbidden, configVersionsCall(call.h, call.method, user, "a", list[1].ID).Code, user)
		}
		require.Equal(t, http.StatusNotFound, configVersionsCall(call.h, call.method, "root", "missing", list[1].ID).Code)
	}
	// A version of another environment is not reachable through this one.
	require.Equal(t, http.StatusNotFound, configVersionsCall(h.EnvConfigVersionHandler, http.MethodGet, "b-admin", "b", list[1].ID).Code)
	require.Equal(t, http.StatusNotFound, configVersionsCall(h.EnvConfigVersionRestoreHandler, http.MethodPost, "b-admin", "b", list[1].ID).Code)
	after, err := envs.Get("a")
	require.NoError(t, err)
	require.Contains(t, after.Schedule, "select 1")
}
