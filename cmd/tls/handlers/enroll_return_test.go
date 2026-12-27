package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// A host that enrolls again after it was archived is the same node: it keeps
// its tags, so a sensitive node cannot shed that tag, and its queries.
func TestEnrollRestoresArchivedNode(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	envs := environments.CreateEnvironment(db)
	envA := environments.TLSEnvironment{UUID: "11111111-1111-4111-8111-111111111111", Name: "a", Secret: "secret-a", AcceptEnrolls: true}
	envB := environments.TLSEnvironment{UUID: "33333333-3333-4333-8333-333333333333", Name: "b", Secret: "secret-b", AcceptEnrolls: true}
	require.NoError(t, db.Create(&envA).Error)
	require.NoError(t, db.Create(&envB).Error)
	audit, err := auditlog.CreateAuditLogManager(db, config.ServiceTLS, true)
	require.NoError(t, err)
	nodesmgr, tagsmgr, q := nodes.CreateNodes(db), tags.CreateTagManager(db), queries.CreateQueries(db)
	h := CreateHandlersTLS(WithEnvs(envs), WithNodes(nodesmgr), WithTags(tagsmgr))
	h.AuditLog = audit
	enroll := func(env environments.TLSEnvironment, uuid string) nodes.OsqueryNode {
		body, err := json.Marshal(types.EnrollRequest{EnrollSecret: env.Secret, HostIdentifier: uuid})
		require.NoError(t, err)
		r := httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(body))
		r.SetPathValue("env", env.UUID)
		w := httptest.NewRecorder()
		h.EnrollHandler(w, r)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var res types.EnrollResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
		require.False(t, res.NodeInvalid)
		node, err := nodesmgr.GetByKey(res.NodeKey)
		require.NoError(t, err)
		return node
	}

	const uuid = "AAAAAAAA-2222-4222-8222-222222222222"
	first := enroll(envA, uuid)
	require.NoError(t, tagsmgr.TagNode("payments", first, "admin", false, tags.TagTypeTag, ""))
	query := queries.DistributedQuery{Name: "q1", Query: "select 1", Type: queries.StandardQueryType, Active: true, EnvironmentID: envA.ID}
	require.NoError(t, q.Create(&query))
	require.NoError(t, q.CreateNodeQueries([]uint{first.ID}, query.ID))
	require.NoError(t, nodesmgr.ArchiveDelete(first))

	other := enroll(envA, "BBBBBBBB-2222-4222-8222-222222222222")
	elsewhere := enroll(envB, uuid)
	require.NotEqual(t, first.ID, other.ID)
	require.NotEqual(t, first.ID, elsewhere.ID, "another environment does not get the node")

	back := enroll(envA, uuid)
	require.Equal(t, first.ID, back.ID)
	require.NotEqual(t, first.NodeKey, back.NodeKey)
	names := []string{}
	got, err := tagsmgr.GetTagsByNodeIDs([]uint{back.ID})
	require.NoError(t, err)
	for _, tag := range got[back.ID] {
		names = append(names, tag.Name)
	}
	require.Equal(t, []string{"a", "payments"}, names)
	pending, _, err := q.NodeQueries(back)
	require.NoError(t, err)
	require.Contains(t, pending, "q1")

	require.Equal(t, first.ID, enroll(envA, uuid).ID, "enrolling once more keeps the node")
	var count int64
	require.NoError(t, db.Model(&nodes.OsqueryNode{}).Where("uuid = ? AND environment_id = ?", uuid, envA.ID).Count(&count).Error)
	require.EqualValues(t, 1, count)
}
