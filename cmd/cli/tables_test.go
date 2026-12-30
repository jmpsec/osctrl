package main

import (
	"testing"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/mfa"
	"github.com/stretchr/testify/require"
)

// With --db, the CLI only checks the tables when a core migration is missing.
func TestDBModeChecksTablesOnlyWhenNeeded(t *testing.T) {
	r := newParityRig(t)
	hasTable := func(model any) bool { return r.DB.Migrator().HasTable(model) }
	forget := func(where string) {
		require.NoError(t, r.DB.Exec("DELETE FROM schema_migrations WHERE "+where).Error)
	}

	// Up to date: the tables are left alone. Features that are off in the
	// services have no migration applied, and do not count.
	forget("name = 'alerts'")
	require.NoError(t, r.DB.Migrator().DropTable(&mfa.Challenge{}, &alerts.AlertRule{}))
	_, err := r.RunDB("env", "list")
	require.NoError(t, err)
	require.False(t, hasTable(&mfa.Challenge{}), "the tables were checked although they are up to date")

	// The tables of a feature are still created by the commands that need them.
	_, err = r.RunDB("migrate")
	require.NoError(t, err)
	require.True(t, hasTable(&alerts.AlertRule{}))

	// A core migration is missing, as after upgrading only the CLI.
	forget("name = 'node_views'")
	_, err = r.RunDB("env", "list")
	require.NoError(t, err)
	require.True(t, hasTable(&mfa.Challenge{}), "missing tables were not created")

	// No migrations at all, as in a database made by an old version.
	require.NoError(t, r.DB.Migrator().DropTable(&mfa.Challenge{}, "schema_migrations"))
	_, err = r.RunDB("env", "list")
	require.NoError(t, err)
	require.True(t, hasTable(&mfa.Challenge{}))
}
