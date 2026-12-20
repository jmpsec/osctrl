package baselines

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMigrateCreatesBaselineTables(t *testing.T) {
	db := newTestDB(t)
	for _, table := range []string{"baselines", "baseline_evidence", "baseline_status"} {
		require.True(t, db.Migrator().HasTable(table), table)
	}
	require.True(t, db.Migrator().HasIndex(&Status{}, "idx_baseline_status_baseline_node"))
	require.True(t, db.Migrator().HasIndex(&Evidence{}, "idx_baseline_evidence_node_cat"))
	require.True(t, db.Migrator().HasIndex(&Baseline{}, "idx_baselines_env_name"))
}
