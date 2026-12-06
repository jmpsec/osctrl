package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestQueryRunUnsetSelectorsBothModes(t *testing.T) {
	r := newParityRig(t)
	env, err := r.Envs.Get("dev")
	require.NoError(t, err)
	node := nodes.OsqueryNode{
		UUID:          "NODE-1",
		Hostname:      "host-1",
		Platform:      "darwin",
		Environment:   env.Name,
		EnvironmentID: env.ID,
		LastSeen:      time.Now(),
	}
	require.NoError(t, r.DB.Create(&node).Error)

	for mode, run := range r.modes() {
		sql := "SELECT '" + mode + "';"
		out, err := run("query", "run", "-e", env.Name, "-q", sql, "-u", node.UUID)
		require.NoError(t, err, mode)
		require.Contains(t, out, "created successfully", mode)

		var q queries.DistributedQuery
		require.NoError(t, r.DB.Where("query = ? AND environment_id = ?", sql, env.ID).First(&q).Error, mode)
		require.Equal(t, 1, q.Expected, mode)

		var count int64
		require.NoError(t, r.DB.Model(&queries.NodeQuery{}).Where("query_id = ? AND node_id = ?", q.ID, node.ID).Count(&count).Error, mode)
		require.Equal(t, int64(1), count, mode)
	}
}

func TestQueryRunAPIOmitsUnsetSelectors(t *testing.T) {
	var got types.ApiDistributedQueryRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && strings.HasPrefix(req.URL.Path, "/api/v1/queries/") {
			require.NoError(t, json.NewDecoder(req.Body).Decode(&got))
			_ = json.NewEncoder(w).Encode(types.ApiQueriesResponse{Name: "query_test"})
			return
		}
		http.NotFound(w, req)
	}))
	t.Cleanup(srv.Close)

	r := newParityRig(t)
	r.URL = srv.URL
	_, err := r.RunAPI("query", "run", "-e", "dev", "-q", "SELECT 1;", "-u", "NODE-1, NODE-2")
	require.NoError(t, err)
	require.Equal(t, []string{"NODE-1", "NODE-2"}, got.UUIDs)
	require.Empty(t, got.Platforms)
	require.Empty(t, got.Hosts)
	require.Empty(t, got.Tags)
}
