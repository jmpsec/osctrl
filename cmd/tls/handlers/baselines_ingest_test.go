package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// Baseline results are stored for the authenticated node only when the
// feature is on; with a nil store the same batch leaves nothing behind.
func TestLogHandlerStoresBaselineEvidenceOnlyWhenEnabled(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, baselines.Migrate(db))
		envs := environments.CreateEnvironment(db)
		env := environments.TLSEnvironment{UUID: "11111111-1111-4111-8111-111111111111", Name: "env"}
		require.NoError(t, db.Create(&env).Error)
		nodesmgr := nodes.CreateNodes(db)
		node := nodes.OsqueryNode{UUID: "NODE-A", NodeKey: "key-a", EnvironmentID: env.ID, Environment: "env"}
		require.NoError(t, nodesmgr.Create(&node))
		var store *baselines.Store
		if enabled {
			store = baselines.NewStore(db)
		}
		h := CreateHandlersTLS(WithEnvs(envs), WithNodes(nodesmgr), WithBaselines(store),
			WithLogs(logging.CreateLoggerTLSWith(map[uint]*logging.MultiExporter{0: logging.NewMultiExporter(&switchExporter{})}, nodesmgr, nil)))

		body := `{"node_key":"key-a","log_type":"result","data":[{"name":"osctrl:baseline:gpu","action":"snapshot","unixTime":1700000000,"hostIdentifier":"OTHER","snapshot":[{"driver":"560.35"}]}]}`
		r := httptest.NewRequest(http.MethodPost, "/log", strings.NewReader(body))
		r.SetPathValue("env", env.UUID)
		w := httptest.NewRecorder()
		h.LogHandler(w, r)
		require.Equal(t, http.StatusOK, w.Code)

		var stored []baselines.Evidence
		require.NoError(t, db.Find(&stored).Error)
		if !enabled {
			require.Empty(t, stored)
			continue
		}
		require.Len(t, stored, 1)
		require.Equal(t, node.ID, stored[0].NodeID, "attributed to the authenticated node, not hostIdentifier")
		require.Equal(t, env.ID, stored[0].EnvironmentID)
		require.JSONEq(t, `[{"driver":"560.35"}]`, stored[0].Rows)
	}
}
