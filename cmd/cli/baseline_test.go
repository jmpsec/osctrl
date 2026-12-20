package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/stretchr/testify/require"
)

func TestBaselineCLILifecycle(t *testing.T) {
	rig := newParityRig(t, withBaselines())
	env, err := rig.Envs.Get("dev")
	require.NoError(t, err)
	require.NoError(t, tags.CreateTagManager(rig.DB).NewTag("gpu-nodes", "", "", "", "t", env.ID, false, 0, ""))
	require.NoError(t, rig.DB.Create(&nodes.OsqueryNode{UUID: "NODE-1", Hostname: "gpu-01", EnvironmentID: env.ID, Environment: env.Name}).Error)
	expFile := filepath.Join(t.TempDir(), "expected.json")
	require.NoError(t, os.WriteFile(expFile, []byte(`{"driver":["560.35.*"],"cuda":["12.4"]}`), 0o600))

	out, err := rig.RunAPI("baseline", "create", "-e", "dev", "-n", "gpu-drivers", "-c", "gpu", "--tag", "gpu-nodes", "--expected", "@"+expFile)
	require.NoError(t, err)
	require.Contains(t, out, "Baseline gpu-drivers created (id 1)")

	out, err = rig.RunAPI("baseline", "list", "-e", "dev")
	require.NoError(t, err)
	require.Contains(t, out, "gpu-drivers")

	out, err = rig.RunAPI("baseline", "update", "-e", "dev", "-i", "1", "--max-age", "60")
	require.NoError(t, err)
	require.Contains(t, out, "Baseline gpu-drivers updated")

	out, err = rig.RunAPI("baseline", "show", "-e", "dev", "-i", "1")
	require.NoError(t, err)
	var v baselines.View
	require.NoError(t, json.Unmarshal([]byte(out), &v))
	require.Equal(t, "gpu-drivers", v.Name)
	require.Equal(t, "gpu", v.Category)
	require.Equal(t, 60, v.MaxAgeMinutes)
	require.NotZero(t, v.TagID)
	require.Equal(t, map[string][]string{"driver": {"560.35.*"}, "cuda": {"12.4"}}, v.Expected)

	// A baseline for every node, so NODE-1 has a status (unknown: no evidence).
	_, err = rig.RunAPI("baseline", "create", "-e", "dev", "-n", "all", "-c", "os", "--expected", `{"name":["Ubuntu"]}`)
	require.NoError(t, err)
	out, err = rig.RunAPI("baseline", "nodes", "-e", "dev", "-i", "2")
	require.NoError(t, err)
	require.Contains(t, out, "NODE-1")
	require.Contains(t, out, "unknown")
	out, err = rig.RunAPI("baseline", "drift", "-e", "dev", "-u", "NODE-1")
	require.NoError(t, err)
	require.Contains(t, out, "unknown")

	_, err = rig.RunAPI("baseline", "delete", "-e", "dev", "-i", "1")
	require.NoError(t, err)
	out, err = rig.RunAPI("baseline", "list", "-e", "dev")
	require.NoError(t, err)
	require.NotContains(t, out, "gpu-drivers")
}

func TestBaselineCLINotEnabled(t *testing.T) {
	rig := newParityRig(t)
	_, err := rig.RunAPI("baseline", "list", "-e", "dev")
	require.EqualError(t, err, "baselines are not enabled")
}

func TestBaselineCLIUnknownIDWhenEnabled(t *testing.T) {
	rig := newParityRig(t, withBaselines())
	_, err := rig.RunAPI("baseline", "show", "-e", "dev", "-i", "999")
	require.ErrorContains(t, err, "baseline not found")
	require.NotContains(t, err.Error(), "not enabled")
}

func TestBaselineCLIViewOnlyUser(t *testing.T) {
	rig := newParityRig(t, withBaselines())
	token := rig.SeedUser("viewer", false)
	_, err := rig.RunAPIAs(token, "baseline", "list", "-e", "dev")
	require.ErrorContains(t, err, "403")
	_, err = rig.RunAPIAs(token, "baseline", "create", "-e", "dev", "-n", "x", "-c", "x", "--expected", `{"a":["b"]}`)
	require.ErrorContains(t, err, "403")
	var n int64
	require.NoError(t, rig.DB.Model(&baselines.Baseline{}).Count(&n).Error)
	require.Zero(t, n)
}

func TestBaselineCLIRejectsDBMode(t *testing.T) {
	rig := newParityRig(t, withBaselines())
	_, err := rig.RunDB("baseline", "list", "-e", "dev")
	require.EqualError(t, err, "this command works through the API only: run it without --db")
}

func TestBaselineCLIBadExpected(t *testing.T) {
	rig := newParityRig(t, withBaselines())
	_, err := rig.RunAPI("baseline", "create", "-e", "dev", "-n", "x", "-c", "x", "--expected", `{"a":"x"}`)
	require.ErrorContains(t, err, "--expected")
	_, err = rig.RunAPI("baseline", "create", "-e", "dev", "-n", "x", "-c", "x")
	require.ErrorContains(t, err, "--expected")
	var n int64
	require.NoError(t, rig.DB.Model(&baselines.Baseline{}).Count(&n).Error)
	require.Zero(t, n)
}

func TestBaselineCLISilentWrites(t *testing.T) {
	rig := newParityRig(t, withBaselines())
	for _, args := range [][]string{
		{"--silent", "baseline", "create", "-e", "dev", "-n", "gpu", "-c", "gpu", "--expected", `{"driver":["560.*"]}`},
		{"--silent", "baseline", "update", "-e", "dev", "-i", "1", "--max-age", "60"},
		{"--silent", "baseline", "delete", "-e", "dev", "-i", "1"},
	} {
		out, err := rig.RunAPI(args...)
		require.NoError(t, err, args[2])
		require.Empty(t, out, args[2])
	}
}
