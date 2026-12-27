package main

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/stretchr/testify/require"
)

func TestConfigHistoryBothModes(t *testing.T) {
	r := newParityRig(t)
	r.SeedEnv("prod")
	for mode, run := range r.modes() {
		for _, q := range []string{"select 1", "select 2"} {
			_, err := run("env", "add-scheduled-query", "-n", "dev", "-Q", "q", "-q", q+" -- "+mode, "-i", "60")
			require.NoError(t, err, mode)
		}
		out, err := run("-o", "json", "env", "config-history", "list", "-n", "dev")
		require.NoError(t, err, mode)
		var list []environments.ConfigVersion
		require.NoError(t, json.Unmarshal([]byte(out), &list), out)
		require.Equal(t, "schedule", list[0].Changed, mode)
		require.NotEmpty(t, list[0].Username, mode)
		id := strconv.FormatUint(uint64(list[1].ID), 10)
		out, err = run("env", "config-history", "list", "-n", "dev")
		require.NoError(t, err, mode)
		require.Contains(t, out, id, mode)

		out, err = run("env", "config-history", "show", "-n", "dev", "--id", id)
		require.NoError(t, err, mode)
		sections, err := environments.ConfigSections([]byte(out))
		require.NoError(t, err, "show prints a file import-config accepts")
		require.Contains(t, sections[environments.SectionSchedule], "select 1 -- "+mode)

		envAuditRows(t, r, "dev")
		_, err = run("env", "config-history", "restore", "-n", "dev", "--id", id)
		require.NoError(t, err, mode)
		conf := storedConf(t, r, "dev")
		require.Contains(t, conf["schedule"], "select 1 -- "+mode)
		require.Contains(t, conf["configuration"], "select 1 -- "+mode)
		audit := envAuditRows(t, r, "dev")
		require.Len(t, audit, 1, mode)
		require.Contains(t, audit[0].Line, "restore config version "+id+" on env dev", mode)

		// A version belongs to one environment.
		before := storedConf(t, r, "prod")
		_, err = run("env", "config-history", "restore", "-n", "prod", "--id", id)
		require.Error(t, err, mode)
		require.Equal(t, before, storedConf(t, r, "prod"), mode)
		_, err = run("env", "config-history", "show", "-n", "prod", "--id", id)
		require.Error(t, err, mode)
		_, err = run("env", "config-history", "restore", "-n", "dev")
		require.ErrorContains(t, err, "id is required", mode)
	}
}
