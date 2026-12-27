package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
)

// Queries osquery may not be able to run are saved, and reported by every
// endpoint that returns the configuration.
func TestEnvConfigReportsQueryWarnings(t *testing.T) {
	h, envs := setupConfigVersions(t)
	h.OsqueryTables = []types.OsqueryTable{{Name: "users", Columns: []types.OsqueryTableColumn{{Name: "uid"}}}}
	warnings := func(rr *httptest.ResponseRecorder) []types.QueryWarning {
		t.Helper()
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var conf types.EnvConfigResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &conf))
		return conf.Warnings
	}
	schedule := `{"good":{"query":"select uid from users","interval":60},"bad":{"query":"select nme from users","interval":60}}`
	want := []types.QueryWarning{{Section: environments.SectionSchedule, Query: "bad", Problem: "no such column: nme"}}

	require.Equal(t, want, warnings(patchEnvConfig(t, h, map[string]string{"schedule": schedule})))
	env, err := envs.Get("a")
	require.NoError(t, err)
	require.Equal(t, schedule, env.Schedule, "a warning does not stop the save")
	require.Equal(t, want, warnings(configVersionsCall(h.EnvironmentConfigHandler, http.MethodGet, "root", "a", 0)))

	require.Empty(t, warnings(patchEnvConfig(t, h, map[string]string{"schedule": "{}"})))
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Equal(t, want, warnings(configVersionsCall(h.EnvConfigVersionRestoreHandler, http.MethodPost, "root", "a", list[1].ID)))
}

// A stored section that can not be read must stay readable and fixable.
func TestEnvConfigIsReturnedWhenItCanNotBeChecked(t *testing.T) {
	h, _ := setupConfigVersions(t)
	require.NoError(t, h.DB.Model(&environments.TLSEnvironment{}).Where("uuid = ?", "env-a").Update("schedule", "[1]").Error)
	rr := configVersionsCall(h.EnvironmentConfigHandler, http.MethodGet, "root", "a", 0)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), "[1]")
}
