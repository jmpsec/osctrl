package apiclient

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestGetEnvConfig(t *testing.T) {
	mux := http.NewServeMux()
	var gotEnv string
	mux.HandleFunc("GET /api/v1/environments/config/{env}", func(w http.ResponseWriter, r *http.Request) {
		gotEnv = r.PathValue("env")
		if gotEnv == "nope" {
			http.Error(w, `{"error":"no access"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(types.EnvConfigResponse{Schedule: `{"q":{}}`, Options: `{}`})
	})
	api := newRealURLServer(t, mux)
	cnf, err := api.GetEnvConfig("a b")
	require.NoError(t, err)
	require.Equal(t, "a b", gotEnv)
	require.Equal(t, `{"q":{}}`, cnf.Schedule)
	_, err = api.GetEnvConfig("nope")
	require.ErrorContains(t, err, "403")
	require.ErrorContains(t, err, "no access")
}

func TestPatchEnvConfig(t *testing.T) {
	mux := http.NewServeMux()
	var got map[string]*string
	mux.HandleFunc("PATCH /api/v1/environments/config/{env}", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "dev", r.PathValue("env"))
		got = nil
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		if v := got["schedule"]; v != nil && *v == "bad" {
			http.Error(w, `{"error":"section \"schedule\" is not valid JSON"}`, http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	api := newRealURLServer(t, mux)
	for _, section := range []string{"options", "schedule", "packs", "decorators", "atc", "flags"} {
		require.NoError(t, api.PatchEnvConfig("dev", section, `{"x":1}`), section)
		require.Len(t, got, 1, "only the edited section is sent")
		require.NotNil(t, got[section], section)
		require.Equal(t, `{"x":1}`, *got[section])
	}
	err := api.PatchEnvConfig("dev", "schedule", "bad")
	require.ErrorContains(t, err, "400")
	require.ErrorContains(t, err, "not valid JSON")
	require.ErrorContains(t, api.PatchEnvConfig("dev", "bogus", "{}"), "unknown configuration section")
}

func TestPatchEnvConfigSections(t *testing.T) {
	mux := http.NewServeMux()
	var calls int
	var got map[string]*string
	mux.HandleFunc("PATCH /api/v1/environments/config/{env}", func(w http.ResponseWriter, r *http.Request) {
		calls++
		got = nil
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		_, _ = w.Write([]byte(`{"warnings":[{"section":"schedule","query":"q","problem":"p"}]}`))
	})
	api := newRealURLServer(t, mux)
	warnings, err := api.PatchEnvConfigSections("dev", map[string]string{
		"schedule":   `{"q":{"query":"SELECT 1;"}}`,
		"decorators": `{"load":["SELECT 2;"]}`,
	})
	require.NoError(t, err)
	require.Equal(t, []types.QueryWarning{{Section: "schedule", Query: "q", Problem: "p"}}, warnings)
	require.Equal(t, 1, calls)
	require.Len(t, got, 2)
	require.Equal(t, `{"q":{"query":"SELECT 1;"}}`, *got["schedule"])
	require.Equal(t, `{"load":["SELECT 2;"]}`, *got["decorators"])

	_, err = api.PatchEnvConfigSections("dev", map[string]string{"bogus": "{}"})
	require.ErrorContains(t, err, "unknown configuration section")
	require.Equal(t, 1, calls, "unknown section fails before sending a request")
}
