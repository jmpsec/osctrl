package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/stretchr/testify/require"
)

func TestArchiveNodesBothModes(t *testing.T) {
	r := newParityRig(t)
	env, err := r.Envs.Get("dev")
	require.NoError(t, err)
	for mode, run := range r.modes() {
		seed := func(uuid string, daysAgo int) {
			require.NoError(t, r.DB.Create(&nodes.OsqueryNode{UUID: uuid, Hostname: "host-" + uuid, EnvironmentID: env.ID, Environment: env.Name, LastSeen: time.Now().AddDate(0, 0, -daysAgo)}).Error)
		}
		seed("A", 0)
		seed("B", 40)
		require.NoError(t, r.DB.Create(&nodeconfig.Override{NodeUUID: "B"}).Error)
		// More nodes than one request takes.
		list := []string{"# retired in December", "b", "", "missing"}
		for i := range nodes.MaxArchiveNodes {
			uuid := fmt.Sprintf("N%d", i)
			list = append(list, uuid)
			seed(uuid, 40)
		}
		file := filepath.Join(t.TempDir(), "nodes.txt")
		require.NoError(t, os.WriteFile(file, []byte(strings.Join(list, "\r\n")), 0o600))
		count := func() (n int64) {
			require.NoError(t, r.DB.Model(&nodes.OsqueryNode{}).Count(&n).Error)
			return
		}
		before := count()
		envAuditRows(t, r, "dev")

		out, err := run("-o", "json", "node", "archive", "-e", "dev", "-u", "a", "--file", file, "--preview")
		require.NoError(t, err, mode)
		var results []nodes.ArchiveResult
		require.NoError(t, json.Unmarshal([]byte(out), &results), out)
		require.Len(t, results, nodes.MaxArchiveNodes+3)
		require.Equal(t, "A", results[0].UUID)
		require.True(t, results[0].Active)
		require.Equal(t, nodes.ArchiveReady, results[1].Status)
		require.Equal(t, nodes.ArchiveNotFound, results[2].Status)
		require.Equal(t, before, count(), mode)
		require.Empty(t, envAuditRows(t, r, "dev"), mode)

		out, err = run("node", "archive", "-e", "dev", "-u", "A", "--file", file)
		require.ErrorContains(t, err, "1 of 503 nodes were not archived", mode)
		require.Contains(t, out, "MISSING", mode)
		require.Contains(t, out, "Archived: 502 (still active: 1)", mode)
		require.Equal(t, before-502, count(), mode)
		require.Len(t, envAuditRows(t, r, "dev"), 502, mode)
		var overrides int64
		require.NoError(t, r.DB.Model(&nodeconfig.Override{}).Count(&overrides).Error)
		require.Zero(t, overrides, mode)

		_, err = run("node", "archive", "-e", "dev")
		require.ErrorContains(t, err, "--uuid or --file", mode)
		_, err = run("node", "archive", "-u", "A")
		require.ErrorContains(t, err, "environment is required", mode)
		require.Equal(t, before-502, count(), mode)
	}
}
