package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSyncCompletedCarveQueryCompletesParentWhenAllTargetsFinish(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	queryManager := queries.CreateQueries(db)
	carveManager := carves.CreateFileCarves(db, "", nil)

	query := queries.DistributedQuery{
		Name:          "carve_test_1",
		Query:         "SELECT * FROM carves WHERE carve=1 AND path = '/tmp/file';",
		Type:          queries.CarveQueryType,
		Active:        true,
		Expected:      2,
		Executions:    2,
		EnvironmentID: 1,
		Expiration:    time.Now().Add(time.Hour),
	}
	require.NoError(t, queryManager.Create(&query))

	files := []carves.CarvedFile{
		{
			CarveID:       "carve-1",
			RequestID:     "req-1",
			SessionID:     "session-1",
			QueryName:     query.Name,
			UUID:          "node-1",
			NodeID:        1,
			Environment:   "dev",
			Path:          "/tmp/file",
			Status:        carves.StatusCompleted,
			EnvironmentID: query.EnvironmentID,
		},
		{
			CarveID:       "carve-2",
			RequestID:     "req-2",
			SessionID:     "session-2",
			QueryName:     query.Name,
			UUID:          "node-2",
			NodeID:        2,
			Environment:   "dev",
			Path:          "/tmp/file",
			Status:        carves.StatusCompleted,
			EnvironmentID: query.EnvironmentID,
		},
	}
	for _, file := range files {
		require.NoError(t, carveManager.CreateCarve(file))
	}

	h := &HandlersTLS{
		Queries: queryManager,
		Carves:  carveManager,
	}

	require.NoError(t, h.syncCompletedCarveQuery(query.Name, query.EnvironmentID))

	updated, err := queryManager.Get(query.Name, query.EnvironmentID)
	require.NoError(t, err)
	assert.True(t, updated.Completed)
	assert.False(t, updated.Active)
}

// A carve chosen by a query can collect several files from one node and none
// from another, so it completes on answers and finished files, not file count.
func TestSyncCompletedCarveQueryCountsAnswers(t *testing.T) {
	for _, tc := range []struct {
		name               string
		executions, errors int
		files              []string
		queryType          string
		want               bool
	}{
		{"several files, a node still to answer", 1, 0, []string{carves.StatusCompleted, carves.StatusCompleted}, queries.CarveQueryType, false},
		{"all answered, a file still uploading", 2, 0, []string{carves.StatusCompleted, carves.StatusInProgress}, queries.CarveQueryType, false},
		{"all answered, all files in", 2, 0, []string{carves.StatusCompleted, carves.StatusCompleted, carves.StatusCompleted}, queries.CarveQueryType, true},
		{"all answered, nothing matched", 1, 1, nil, queries.CarveQueryType, true},
		{"not a carve", 2, 0, nil, queries.ConsoleQueryType, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
			require.NoError(t, err)
			h := &HandlersTLS{Queries: queries.CreateQueries(db), Carves: carves.CreateFileCarves(db, "", nil)}
			require.NoError(t, h.Queries.Create(&queries.DistributedQuery{
				Name: "q", Type: tc.queryType, Active: true, EnvironmentID: 1,
				Expected: 2, Executions: tc.executions, Errors: tc.errors,
			}))
			for i, status := range tc.files {
				session := fmt.Sprintf("s%d", i)
				require.NoError(t, h.Carves.CreateCarve(carves.CarvedFile{
					CarveID: session, SessionID: session, QueryName: "q", NodeID: 1, Status: status, EnvironmentID: 1,
				}))
			}
			require.NoError(t, h.syncCompletedCarveQuery("q", 1))
			q, err := h.Queries.Get("q", 1)
			require.NoError(t, err)
			require.Equal(t, tc.want, q.Completed)
		})
	}
}

// Nothing is uploaded when no file matches, so the last answer completes it.
func TestQueryWriteCompletesCarveWithoutFiles(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1) // the handler answers from a goroutine
	env := environments.TLSEnvironment{UUID: "11111111-1111-4111-8111-111111111111", Name: "env"}
	envs := environments.CreateEnvironment(db)
	require.NoError(t, db.Create(&env).Error)
	nodesmgr := nodes.CreateNodes(db)
	node := nodes.OsqueryNode{UUID: "NODE-A", NodeKey: "key-a", EnvironmentID: env.ID, Environment: "env"}
	require.NoError(t, nodesmgr.Create(&node))
	queriesmgr := queries.CreateQueries(db)
	query := queries.DistributedQuery{Name: "carve_none", Type: queries.CarveQueryType, Active: true, Expected: 1, EnvironmentID: env.ID}
	require.NoError(t, queriesmgr.Create(&query))
	stored, err := nodesmgr.GetByKey("key-a")
	require.NoError(t, err)
	require.NoError(t, queriesmgr.CreateNodeQueries([]uint{stored.ID}, query.ID))
	h := CreateHandlersTLS(WithEnvs(envs), WithNodes(nodesmgr), WithQueries(queriesmgr),
		WithCarves(carves.CreateFileCarves(db, "", nil)),
		WithWriteHandler(NewBatchWriter(10, time.Second, 10, *nodesmgr)),
		WithLogs(logging.CreateLoggerTLSWith(map[uint]*logging.MultiExporter{0: logging.NewMultiExporter(&switchExporter{})}, nodesmgr, queriesmgr)))

	r := httptest.NewRequest(http.MethodPost, "/write", strings.NewReader(`{"node_key":"key-a","queries":{"carve_none":[]},"statuses":{"carve_none":0}}`))
	r.SetPathValue("env", env.UUID)
	h.QueryWriteHandler(httptest.NewRecorder(), r)
	require.Eventually(t, func() bool {
		q, err := queriesmgr.Get("carve_none", env.ID)
		return err == nil && q.Completed
	}, 2*time.Second, 10*time.Millisecond)
}
