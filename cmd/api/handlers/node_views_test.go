package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
)

func TestNodeViewsAPI(t *testing.T) {
	db, h, env, _ := setupConsoleHandlers(t)
	var err error
	h.AuditLog, err = auditlog.CreateAuditLogManager(db, "osctrl-api", true)
	require.NoError(t, err)
	other := environments.TLSEnvironment{Name: "other", UUID: "other-uuid"}
	require.NoError(t, db.Create(&other).Error)
	require.NoError(t, h.Users.Create(users.AdminUser{Username: "eve"}))
	require.NoError(t, h.Users.CreatePermission(users.UserPermission{Username: "bob", AccessType: int(users.UserLevel), AccessValue: true, Environment: env.UUID, EnvironmentID: env.ID}))
	require.NoError(t, h.Users.CreatePermission(users.UserPermission{Username: "alice", AccessType: int(users.AdminLevel), AccessValue: true, Environment: other.UUID, EnvironmentID: other.ID}))

	call := func(method, envName, user string, id any, body string) *httptest.ResponseRecorder {
		req := consoleRequest(method, "/api/v1/nodes/"+envName+"/views", []byte(body), user)
		req.SetPathValue("env", envName)
		req.SetPathValue("id", fmt.Sprint(id))
		rr := httptest.NewRecorder()
		map[string]http.HandlerFunc{http.MethodGet: h.NodeViewsHandler, http.MethodPut: h.NodeViewSaveHandler, http.MethodDelete: h.NodeViewDeleteHandler}[method](rr, req)
		return rr
	}
	save := func(user, body string) nodes.NodeView {
		t.Helper()
		rr := call(http.MethodPut, env.Name, user, "", body)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var v nodes.NodeView
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &v))
		return v
	}
	list := func(user string) []nodes.NodeView {
		t.Helper()
		rr := call(http.MethodGet, env.UUID, user, "", "")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var v []nodes.NodeView
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &v))
		return v
	}
	require.Equal(t, "[]", strings.TrimSpace(call(http.MethodGet, env.Name, "bob", "", "").Body.String()))

	mine := save("bob", `{"name":"web","filters":{"q":"web","status":"active","page_size":100}}`)
	require.Equal(t, nodes.ViewFilters{Q: "web", Status: "active", PageSize: 100}, mine.Filters)
	require.False(t, mine.Shared)
	shared := save("alice", `{"name":"stale","shared":true,"filters":{"status":"inactive"}}`)
	require.True(t, shared.Shared)
	require.Len(t, list("bob"), 2)
	require.Len(t, list("alice"), 1, "bob's private view stays private")

	// Only environment admins change what everyone sees.
	require.Equal(t, http.StatusForbidden, call(http.MethodPut, env.Name, "bob", "", `{"name":"stale","shared":true,"filters":{}}`).Code)
	require.Equal(t, http.StatusForbidden, call(http.MethodDelete, env.Name, "bob", shared.ID, "").Code)
	require.Equal(t, http.StatusNotFound, call(http.MethodDelete, env.Name, "alice", mine.ID, "").Code, "nor does an admin reach a private view")
	require.Equal(t, http.StatusNotFound, call(http.MethodDelete, "other", "alice", shared.ID, "").Code, "nor through another environment")
	require.Len(t, list("bob"), 2)
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		require.Equal(t, http.StatusForbidden, call(method, env.Name, "eve", shared.ID, `{"name":"x","filters":{}}`).Code, method)
		require.Equal(t, http.StatusNotFound, call(method, "missing", "alice", shared.ID, `{"name":"x","filters":{}}`).Code, method)
	}
	for _, body := range []string{``, `{}`, `{"name":" ","filters":{}}`, `{"name":"x","filters":{"sort":"password"}}`, `{"name":"x","filters":{"env":"other"}}`,
		`{"name":"x","filters":{}} {}`, `{"name":"x","filters":{"q":"` + strings.Repeat("x", 9000) + `"}}`} {
		require.Equal(t, http.StatusBadRequest, call(http.MethodPut, env.Name, "bob", "", body).Code, body)
	}
	require.Equal(t, http.StatusBadRequest, call(http.MethodDelete, env.Name, "bob", "x", "").Code)

	require.Equal(t, http.StatusOK, call(http.MethodDelete, env.Name, "bob", mine.ID, "").Code)
	require.Equal(t, http.StatusOK, call(http.MethodDelete, env.Name, "alice", shared.ID, "").Code)
	require.Empty(t, list("bob"))

	var audit []auditlog.AuditLog
	require.NoError(t, db.Order("id").Find(&audit).Error)
	require.Len(t, audit, 2, "shared views only")
	require.Contains(t, audit[0].Line, "saved shared node view stale")
	require.Contains(t, audit[1].Line, "deleted shared node view stale")
}

// Views must not outlive their environment or, for private ones, their user:
// someone who gets the same username would read them.
func TestNodeViewsAreRemovedWithTheirOwner(t *testing.T) {
	db, h, env, node := setupConsoleHandlers(t)
	require.NoError(t, db.Unscoped().Delete(&node).Error)
	for _, user := range []string{"alice", "bob"} {
		_, err := h.Nodes.SaveView(env.ID, user, "mine", false, nodes.ViewFilters{})
		require.NoError(t, err)
	}
	_, err := h.Nodes.SaveView(env.ID, "bob", "ours", true, nodes.ViewFilters{})
	require.NoError(t, err)
	_, err = h.Nodes.SaveView(env.ID+1, "alice", "mine", false, nodes.ViewFilters{})
	require.NoError(t, err)
	names := func() (left []string) {
		require.NoError(t, db.Model(&nodes.NodeView{}).Order("id").Pluck("owner || ':' || name || ':' || environment_id", &left).Error)
		return
	}
	require.NoError(t, h.Users.Delete("bob"))
	require.Equal(t, []string{"alice:mine:1", ":ours:1", "alice:mine:2"}, names())
	require.NoError(t, h.Envs.Delete(env.Name))
	require.Equal(t, []string{"alice:mine:2"}, names())
}
