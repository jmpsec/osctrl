package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/apiclient"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
)

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	var out bytes.Buffer
	done := make(chan struct{})
	go func() { _, _ = io.Copy(&out, pr); close(done) }()
	stdout := os.Stdout
	os.Stdout = pw
	runErr := func() error {
		defer func() { os.Stdout = stdout; _ = pw.Close(); <-done; _ = pr.Close() }()
		return fn()
	}()
	require.NoError(t, runErr)
	return out.String()
}

func TestPrintCarveQueries(t *testing.T) {
	oFormat := formatFlag
	t.Cleanup(func() { formatFlag = oFormat })
	qs := []queries.DistributedQuery{{Name: "carve-1", Creator: "admin", Query: "select * from carves", Type: queries.CarveQueryType, Expiration: time.Unix(0, 0)}}
	formatFlag = prettyFormat
	out := captureStdout(t, func() error { return printCarveQueries("all", qs) })
	require.Contains(t, out, "Existing all carve queries (1)")
	require.Contains(t, out, "carve-1")
	formatFlag = csvFormat
	out = captureStdout(t, func() error { return printCarveQueries("all", qs) })
	require.Contains(t, out, "Name,Creator,Query")
	require.Contains(t, out, "carve-1,admin")
	formatFlag = prettyFormat
	out = captureStdout(t, func() error { return printCarveQueries("all", nil) })
	require.Contains(t, out, "No all carve queries")
}

func TestCarveQueryToRow(t *testing.T) {
	r := carveQueryToRow(queries.DistributedQuery{Name: "c1", CarveStatus: "completed"})
	require.Equal(t, "c1", r.QueryName)
	require.Equal(t, "completed", r.Status)
	require.Empty(t, r.Path)
	// Without a derived carve status, it falls back to the query status.
	q := queries.DistributedQuery{Name: "c2", Active: true}
	require.Equal(t, queryStatus(q), carveQueryToRow(q).Status)
}

func TestAPIStoreCarvesMapsCarveQueries(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/carves/{env}/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(types.CarvesPagedResponse{
			Items: []queries.DistributedQuery{{Name: "c1", CarveStatus: "completed"}}, Page: 1, PageSize: 500, TotalItems: 1, TotalPages: 1})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	api, err := apiclient.CreateAPI(apiclient.JSONConfigurationAPI{URL: srv.URL, Token: "t"}, false)
	require.NoError(t, err)
	rows, err := newAPIStore(api).Carves("dev")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "c1", rows[0].QueryName)
	require.Equal(t, "completed", rows[0].Status)
}

func TestCarveRunUnsetSelectorsBothModes(t *testing.T) {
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
		carvePath := "/tmp/" + mode + ".txt"
		out, err := run("carve", "run", "-e", env.Name, "-p", carvePath, "-u", node.UUID)
		require.NoError(t, err, mode)
		require.Contains(t, out, "created successfully", mode)

		var q queries.DistributedQuery
		require.NoError(t, r.DB.Where("path = ? AND environment_id = ?", carvePath, env.ID).First(&q).Error, mode)
		require.Equal(t, 1, q.Expected, mode)

		var count int64
		require.NoError(t, r.DB.Model(&queries.NodeQuery{}).Where("query_id = ? AND node_id = ?", q.ID, node.ID).Count(&count).Error, mode)
		require.Equal(t, int64(1), count, mode)
	}
}

func TestCarveRunAPIOmitsUnsetSelectors(t *testing.T) {
	var got types.ApiDistributedQueryRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && strings.HasPrefix(req.URL.Path, "/api/v1/carves/") {
			require.NoError(t, json.NewDecoder(req.Body).Decode(&got))
			_ = json.NewEncoder(w).Encode(types.ApiQueriesResponse{Name: "carve_test"})
			return
		}
		http.NotFound(w, req)
	}))
	t.Cleanup(srv.Close)

	r := newParityRig(t)
	r.URL = srv.URL
	_, err := r.RunAPI("carve", "run", "-e", "dev", "-p", "/tmp/test.txt", "-u", "NODE-1, NODE-2")
	require.NoError(t, err)
	require.Equal(t, []string{"NODE-1", "NODE-2"}, got.UUIDs)
	require.Empty(t, got.Platforms)
	require.Empty(t, got.Hosts)
	require.Empty(t, got.Tags)
}
