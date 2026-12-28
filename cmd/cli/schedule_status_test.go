package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestScheduleStatusBothModes(t *testing.T) {
	r := newParityRig(t)
	require.NoError(t, logging.Migrate(r.DB))
	var env environments.TLSEnvironment
	require.NoError(t, r.DB.Where("name = ?", "dev").First(&env).Error)
	for mode, run := range r.modes() {
		out, err := run("env", "schedule-status", "-n", "dev")
		require.NoError(t, err, mode)
		require.Contains(t, out, "has no logs", mode)
		_, err = run("env", "schedule-status")
		require.ErrorContains(t, err, "environment name is required", mode)
		_, err = run("env", "schedule-status", "-n", "dev", "--hours", "169")
		require.ErrorContains(t, err, "between 1 and 168", mode)
	}

	require.NoError(t, r.DB.Model(&env).Update("schedule", `{"up":{"query":"select 1","interval":60,"shard":50}}`).Error)
	require.NoError(t, r.DB.Create(&nodes.OsqueryNode{UUID: "STATUS-1", Platform: "ubuntu", EnvironmentID: env.ID, Environment: "dev", LastSeen: time.Now()}).Error)
	require.NoError(t, r.DB.Create(&logging.OsqueryResultData{UUID: "STATUS-1", Environment: "dev", Name: "up"}).Error)
	require.NoError(t, r.DB.Create(&logging.OsqueryStatusData{UUID: "STATUS-1", Environment: "dev", Severity: "2",
		Message: "Error executing scheduled query up: no such table: a"}).Error)
	for mode, run := range r.modes() {
		out, err := run("-o", "json", "env", "schedule-status", "-n", "dev")
		require.NoError(t, err, mode)
		var s types.ScheduleStatus
		require.NoError(t, json.Unmarshal([]byte(out), &s), out)
		require.Len(t, s.Queries, 1, mode)
		require.EqualValues(t, 1, s.Queries[0].Reporting, mode)
		out, err = run("env", "schedule-status", "-n", "dev", "--hours", "1")
		require.NoError(t, err, mode)
		for _, want := range []string{"up", "50%", "no such table: a"} {
			require.Contains(t, out, want, mode)
		}
	}

	require.NoError(t, r.DB.Create(&logging.OsqueryResultData{UUID: "STATUS-1", Environment: "dev", Name: "up", Action: "snapshot", Columns: `[{"days":"3"},{"days":"4"}]`}).Error)
	for mode, run := range r.modes() {
		out, err := run("-o", "json", "env", "schedule-results", "-n", "dev", "--query", "up")
		require.NoError(t, err, mode)
		var page types.ScheduleResults
		require.NoError(t, json.Unmarshal([]byte(out), &page), out)
		require.Len(t, page.Items, 2, mode)
		require.Equal(t, "snapshot", page.Items[0].Action, mode)
		out, err = run("env", "schedule-results", "-n", "dev", "--query", "up", "--limit", "1")
		require.NoError(t, err, mode)
		for _, want := range []string{"STATUS-1", `{"days":"3"}`, `{"days":"4"}`} {
			require.Contains(t, out, want, mode)
		}
		_, err = run("env", "schedule-results", "-n", "dev", "--query", "up", "--pack", "nope")
		require.Error(t, err, mode)
		_, err = run("env", "schedule-results", "-n", "dev")
		require.ErrorContains(t, err, "query is required", mode)
		_, err = run("env", "schedule-results", "-n", "dev", "--query", "up", "--limit", "101")
		require.ErrorContains(t, err, "between 1 and 100", mode)
	}
}
