package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPackFileBothModes(t *testing.T) {
	r := newParityRig(t)
	r.SeedEnv("pdb")
	r.SeedEnv("papi")
	file := filepath.Join(t.TempDir(), "incident-response.conf")
	content := `{"queries":{"cron":{"query":"SELECT * FROM crontab WHERE minute < 5;","interval":"3600","description":"kept"}}}`
	require.NoError(t, os.WriteFile(file, []byte("# comment\n"+content), 0o600))
	for mode, run := range r.modes() {
		env := map[string]string{"db": "pdb", "api": "papi"}[mode]
		require.NotEmpty(t, env, mode)
		envAuditRows(t, r, env)
		out, err := run("env", "import-pack", "-n", env, "-f", file)
		require.NoError(t, err, mode)
		require.Contains(t, out, "incident-response", "the file names the pack")
		require.Len(t, envAuditRows(t, r, env), 1, mode)
		require.Contains(t, storedConf(t, r, env)["configuration"], "incident-response", mode)

		out, err = run("env", "export-pack", "-n", env, "-p", "incident-response")
		require.NoError(t, err, mode)
		require.JSONEq(t, content, out, mode)

		before := storedConf(t, r, env)
		_, err = run("env", "import-pack", "-n", env, "-f", file)
		require.ErrorContains(t, err, "already exists", mode)
		require.Equal(t, before, storedConf(t, r, env), mode)
		_, err = run("env", "import-pack", "-n", env, "-f", file, "--replace")
		require.NoError(t, err, mode)
		_, err = run("env", "import-pack", "-n", env, "-f", file, "-p", "other")
		require.NoError(t, err, mode)
		require.Contains(t, storedConf(t, r, env)["packs"], `"other"`, mode)

		_, err = run("env", "export-pack", "-n", env, "-p", "missing")
		require.ErrorContains(t, err, "no pack", mode)
		_, err = run("env", "import-pack", "-n", env)
		require.ErrorContains(t, err, "file is required", mode)
		_, err = run("env", "export-pack", "-n", env)
		require.ErrorContains(t, err, "pack name is required", mode)
	}
	require.Equal(t, storedConf(t, r, "pdb"), storedConf(t, r, "papi"))
}
