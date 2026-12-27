package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
)

func TestArchiveNodesAPI(t *testing.T) {
	db, h, env := setupAutoArchive(t)
	other := environments.TLSEnvironment{Name: "other", UUID: "other-uuid"}
	require.NoError(t, db.Create(&other).Error)
	require.NoError(t, h.Users.CreatePermission(users.UserPermission{Username: "bob", AccessType: int(users.UserLevel), AccessValue: true, Environment: env.UUID, EnvironmentID: env.ID}))
	addNode(t, db, env, "LIVE", 0)
	addNode(t, db, env, "OLD", 40)
	addNode(t, db, env, "KEEP", 40)
	addNode(t, db, other, "THEIRS", 40)
	require.NoError(t, db.Create(&nodeconfig.Override{NodeUUID: "OLD"}).Error)

	call := func(envName, user, body string) *httptest.ResponseRecorder {
		req := consoleRequest(http.MethodPost, "/api/v1/nodes/"+envName+"/archive", []byte(body), user)
		req.SetPathValue("env", envName)
		rr := httptest.NewRecorder()
		h.NodesArchiveHandler(rr, req)
		return rr
	}
	statuses := func(rr *httptest.ResponseRecorder) (out []string) {
		t.Helper()
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var results []nodes.ArchiveResult
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &results))
		for _, r := range results {
			out = append(out, r.UUID+" "+r.Status)
		}
		return
	}
	left := func() (uuids []string) {
		require.NoError(t, db.Model(&nodes.OsqueryNode{}).Order("uuid").Pluck("uuid", &uuids).Error)
		return
	}
	body := `{"uuids":["old","LIVE","THEIRS"],"preview":true}`
	require.Equal(t, http.StatusForbidden, call(env.Name, "bob", body).Code)
	require.Equal(t, http.StatusForbidden, call("other", "alice", body).Code)
	require.Equal(t, http.StatusNotFound, call("missing", "alice", body).Code)
	require.Equal(t, []string{"OLD ready", "LIVE ready", "THEIRS not_found"}, statuses(call(env.UUID, "alice", body)))
	for _, bad := range []string{``, `{}`, `{"uuids":[]}`, `{"uuids":"OLD"}`, `{"uuids":["OLD"],"dry_run":true}`, `{"uuids":["OLD"]} {}`,
		`{"uuids":["` + strings.Repeat(`x","`, nodes.MaxArchiveNodes) + `x"]}`} {
		require.Equal(t, http.StatusBadRequest, call(env.Name, "alice", bad).Code, bad)
	}
	require.Equal(t, []string{"KEEP", "LIVE", "OLD", "THEIRS"}, left())

	require.Equal(t, []string{"OLD archived", "LIVE archived", "THEIRS not_found"}, statuses(call(env.UUID, "alice", strings.Replace(body, "true", "false", 1))))
	require.Equal(t, []string{"KEEP", "THEIRS"}, left())
	var overrides int64
	require.NoError(t, db.Model(&nodeconfig.Override{}).Count(&overrides).Error)
	require.Zero(t, overrides)
	var audit []auditlog.AuditLog
	require.NoError(t, db.Where("line LIKE ?", "%deleted node%").Order("id").Find(&audit).Error)
	require.Len(t, audit, 2, "one entry per archived node")
	require.Contains(t, audit[0].Line, "deleted node OLD")
	require.Equal(t, "alice", audit[0].Username)
	require.Equal(t, env.ID, audit[0].EnvironmentID)
}
