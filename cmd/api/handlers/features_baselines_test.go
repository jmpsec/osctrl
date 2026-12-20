package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/stretchr/testify/require"
)

func TestFeaturesHandlerReportsBaselines(t *testing.T) {
	get := func(h *HandlersApi) FeaturesResponse {
		w := httptest.NewRecorder()
		h.FeaturesHandler(w, httptest.NewRequest(http.MethodGet, "/api/v1/features", nil))
		require.Equal(t, http.StatusOK, w.Code)
		var resp FeaturesResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		return resp
	}
	require.False(t, get(&HandlersApi{}).Baselines, "baselines must default off")
	require.True(t, get(&HandlersApi{Baselines: &baselines.Manager{}}).Baselines)
}
