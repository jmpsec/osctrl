package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/stretchr/testify/require"
)

func TestAutoArchiveBothModes(t *testing.T) {
	r := newParityRig(t)
	env, err := r.Envs.Get("dev")
	require.NoError(t, err)
	for uuid, daysAgo := range map[string]int{"LIVE": 0, "OLD": 40} {
		at := time.Now().AddDate(0, 0, -daysAgo)
		require.NoError(t, r.DB.Create(&nodes.OsqueryNode{UUID: uuid, EnvironmentID: env.ID, Environment: env.Name, LastSeen: at, UpdatedAt: at}).Error)
	}
	for mode, run := range r.modes() {
		envAuditRows(t, r, "dev")
		call := func(want nodes.AutoArchive, args ...string) {
			t.Helper()
			out, err := run(append([]string{"-o", "json", "env", "auto-archive", "-n", "dev"}, args...)...)
			require.NoError(t, err, mode)
			var got nodes.AutoArchive
			require.NoError(t, json.Unmarshal([]byte(out), &got), out)
			require.Equal(t, want, got, mode)
		}
		call(nodes.AutoArchive{})
		call(nodes.AutoArchive{Days: 30, StaleNodes: 1}, "--days", "30", "--preview")
		call(nodes.AutoArchive{})
		require.Empty(t, envAuditRows(t, r, "dev"), mode)
		call(nodes.AutoArchive{Days: 30, StaleNodes: 1}, "--days", "30")
		call(nodes.AutoArchive{Days: 30, StaleNodes: 1})
		audit := envAuditRows(t, r, "dev")
		require.Len(t, audit, 1, mode)
		require.Contains(t, audit[0].Line, "auto_archive_days: 0 -> 30", mode)

		out, err := run("env", "auto-archive", "-n", "dev")
		require.NoError(t, err, mode)
		require.Equal(t, "Nodes of environment dev are archived after 30 days without a check-in (1 now)\n", out, mode)
		out, err = run("env", "auto-archive", "-n", "dev", "--days", "0")
		require.NoError(t, err, mode)
		require.Equal(t, "✅ Auto-archiving is off in environment dev\n", out, mode)

		_, err = run("env", "auto-archive", "-n", "dev", "--days", "3")
		require.ErrorContains(t, err, "between 7 and 3650", mode)
		_, err = run("env", "auto-archive", "-n", "dev", "--preview")
		require.ErrorContains(t, err, "days", mode)
	}
}
