package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/users"
)

// The version breakdown spans environments, so it must count only the nodes in
// the ones the caller can access.
func TestOsqueryVersionsHandlerOnlyCountsAccessibleEnvironments(t *testing.T) {
	db, h, env, _ := setupConsoleHandlers(t)
	h.DebugHTTPConfig = &config.YAMLConfigurationDebug{}
	var err error
	h.AuditLog, err = auditlog.CreateAuditLogManager(db, config.ServiceAPI, false)
	require.NoError(t, err)

	other := environments.TLSEnvironment{UUID: "other-uuid", Name: "other"}
	require.NoError(t, db.Create(&other).Error)
	for _, n := range []nodes.OsqueryNode{
		{UUID: "A", EnvironmentID: env.ID, OsqueryVersion: "5.24.1"},
		{UUID: "B", EnvironmentID: env.ID, OsqueryVersion: "5.24.1"},
		{UUID: "C", EnvironmentID: env.ID, OsqueryVersion: "5.2.2"},
		{UUID: "D", EnvironmentID: other.ID, OsqueryVersion: "5.2.2"},
		{UUID: "E", EnvironmentID: other.ID, OsqueryVersion: "4.9.0"},
	} {
		require.NoError(t, db.Create(&n).Error)
	}
	require.NoError(t, h.Users.Create(users.AdminUser{Username: "root", Admin: true}))

	for _, tc := range []struct {
		name, user string
		want       []nodes.OsqueryVersionCount
	}{
		{"one environment", "alice", []nodes.OsqueryVersionCount{{Version: "5.24.1", Count: 2}, {Version: "5.2.2", Count: 1}}},
		{"no environments", "bob", []nodes.OsqueryVersionCount{}},
		{"unknown user", "mallory", []nodes.OsqueryVersionCount{}},
		{"super admin", "root", []nodes.OsqueryVersionCount{{Version: "5.2.2", Count: 2}, {Version: "5.24.1", Count: 2}, {Version: "4.9.0", Count: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			h.OsqueryVersionsHandler(rr, consoleRequest(http.MethodGet, "/stats/osquery-versions", nil, tc.user))
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			// Decoding null leaves this nil, which would not equal an empty list.
			var got []nodes.OsqueryVersionCount
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
			require.Equal(t, tc.want, got)
		})
	}
}
