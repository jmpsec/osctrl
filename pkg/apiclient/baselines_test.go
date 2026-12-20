package apiclient

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/stretchr/testify/require"
)

func TestBaselineClientPathsAndBodies(t *testing.T) {
	var got []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.EscapedPath()+queryOf(r))
		if r.Method == http.MethodPost || r.Method == http.MethodPatch {
			var req baselines.Request
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			require.NoError(t, dec.Decode(&req))
			require.Equal(t, "gpu", req.Name)
			require.Equal(t, []string{"560.*"}, req.Expected["driver"])
		}
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/v1/baselines/a b":
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":3,"name":"gpu"}`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":3,"name":"gpu"}]`))
		default:
			_, _ = w.Write([]byte(`{"id":3,"name":"gpu","status":"drifted","items":[],"category":"gpu"}`))
		}
	})
	api := newRealURLServer(t, mux)
	req := baselines.Request{Name: "gpu", Category: "gpu", Expected: map[string][]string{"driver": {"560.*"}}, MaxAgeMinutes: 60}

	list, err := api.GetBaselines("a b")
	require.NoError(t, err)
	require.Len(t, list, 1)
	_, err = api.GetBaseline("a b", 3)
	require.NoError(t, err)
	v, err := api.CreateBaseline("a b", req)
	require.NoError(t, err)
	require.EqualValues(t, 3, v.ID)
	_, err = api.UpdateBaseline("a b", 3, req)
	require.NoError(t, err)
	require.NoError(t, api.DeleteBaseline("a b", 3))
	_, err = api.GetBaselineNodes("a b", 3, "drifted", 2, 25)
	require.NoError(t, err)
	_, err = api.GetBaselineNodes("a b", 3, "", 0, 0)
	require.NoError(t, err)
	d, err := api.GetNodeDrift("a b", "NODE-1")
	require.NoError(t, err)
	require.Equal(t, "drifted", d.Status)
	_, err = api.GetNodeBaselineEvidence("a b", "NODE-1", "gpu")
	require.NoError(t, err)

	require.Equal(t, []string{
		"GET /api/v1/baselines/a%20b",
		"GET /api/v1/baselines/a%20b/3",
		"POST /api/v1/baselines/a%20b",
		"PATCH /api/v1/baselines/a%20b/3",
		"DELETE /api/v1/baselines/a%20b/3",
		"GET /api/v1/baselines/a%20b/3/nodes?page=2&page_size=25&status=drifted",
		"GET /api/v1/baselines/a%20b/3/nodes",
		"GET /api/v1/nodes/a%20b/node/NODE-1/drift",
		"GET /api/v1/nodes/a%20b/node/NODE-1/baseline-evidence/gpu",
	}, got)
}

func queryOf(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

// baselineServer answers every baseline route with code and body, and
// /features with features (or 500 when features is empty).
func baselineServer(t *testing.T, code int, body, features string) (*OsctrlAPI, *int) {
	featureCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/features", func(w http.ResponseWriter, _ *http.Request) {
		featureCalls++
		if features == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(features))
	})
	mux.HandleFunc("/api/v1/baselines/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	})
	return newRealURLServer(t, mux), &featureCalls
}

func TestBaselineNotEnabledFrom404(t *testing.T) {
	api, _ := baselineServer(t, http.StatusNotFound, "404 page not found\n", `{"baselines":false}`)
	_, err := api.GetBaselines("dev")
	require.ErrorIs(t, err, ErrBaselinesNotEnabled)
	require.EqualError(t, err, "baselines are not enabled")
}

func TestBaselineNotFoundWhenEnabled(t *testing.T) {
	api, _ := baselineServer(t, http.StatusNotFound, `{"error":"baseline not found"}`, `{"baselines":true}`)
	_, err := api.GetBaseline("dev", 9)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrBaselinesNotEnabled))
	require.ErrorContains(t, err, "baseline not found")
}

func TestBaselineErrorWhenFeaturesUnreadable(t *testing.T) {
	api, _ := baselineServer(t, http.StatusNotFound, "404 page not found\n", "")
	_, err := api.GetBaselines("dev")
	require.False(t, errors.Is(err, ErrBaselinesNotEnabled))
	require.ErrorContains(t, err, "HTTP Code 404")
}

func TestBaseline403PassesThrough(t *testing.T) {
	api, calls := baselineServer(t, http.StatusForbidden, `{"error":"no access"}`, `{"baselines":true}`)
	_, err := api.GetBaselines("dev")
	require.ErrorContains(t, err, "HTTP Code 403")
	require.Zero(t, *calls)
}

func TestHTTPErrorKeepsMessage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	api := newRealURLServer(t, mux)
	_, err := api.GetGeneric(api.Configuration.URL+"/x", nil)
	require.EqualError(t, err, "HTTP Code 418")
	var he *HTTPError
	require.True(t, errors.As(err, &he))
	require.Equal(t, http.StatusTeapot, he.Code)
}
