package all

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/authproviders"
	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/changes"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/console"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/extensions"
	"github.com/jmpsec/osctrl/pkg/fileexplorer"
	"github.com/jmpsec/osctrl/pkg/health"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/logsinks"
	"github.com/jmpsec/osctrl/pkg/mfa"
	"github.com/jmpsec/osctrl/pkg/migrations"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/osqueryversions"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/santa"
	"github.com/jmpsec/osctrl/pkg/scim"
	"github.com/jmpsec/osctrl/pkg/servicecommands"
	"github.com/jmpsec/osctrl/pkg/serviceconfig"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/vulns"
)

func newDB(t *testing.T, name string) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"-"+name+"?mode=memory"), &gorm.Config{})
	require.NoError(t, err)
	return db
}

func tables(t *testing.T, db *gorm.DB) map[string]struct{} {
	t.Helper()
	list, err := db.Migrator().GetTables()
	require.NoError(t, err)
	out := make(map[string]struct{}, len(list))
	for _, table := range list {
		out[table] = struct{}{}
	}
	return out
}

func tablesFrom(t *testing.T, name string, migrations ...func(*gorm.DB) error) map[string]struct{} {
	t.Helper()
	db := newDB(t, name)
	for _, migrate := range migrations {
		require.NoError(t, migrate(db))
	}
	return tables(t, db)
}

// TestAllMigrationsCreateExpectedTables runs the registered migrations and then
// builds the same schema through each package's Migrate function on a fresh
// database. Any model added to a package Migrate but not to the versioned
// registry makes the two table sets diverge, which is the CI guard against
// changing an already-applied migration in place.
func TestAllMigrationsCreateExpectedTables(t *testing.T) {
	migrations.ResetForTests()
	Register(nil)

	migrationDB := newDB(t, "migrated")
	require.NoError(t, migrations.Run(migrationDB))
	applied := tables(t, migrationDB)
	delete(applied, "schema_migrations")

	expected := make(map[string]struct{})
	for name, set := range map[string]map[string]struct{}{
		"settings":        tablesFrom(t, "settings", settings.Migrate),
		"users":           tablesFrom(t, "users", users.Migrate),
		"environments":    tablesFrom(t, "environments", environments.Migrate),
		"nodes":           tablesFrom(t, "nodes", nodes.Migrate),
		"tags":            tablesFrom(t, "tags", tags.Migrate),
		"queries":         tablesFrom(t, "queries", queries.Migrate),
		"carves":          tablesFrom(t, "carves", carves.Migrate),
		"logging":         tablesFrom(t, "logging", logging.Migrate),
		"auditlog":        tablesFrom(t, "auditlog", auditlog.Migrate),
		"serviceconfig":   tablesFrom(t, "serviceconfig", serviceconfig.Migrate),
		"logsinks":        tablesFrom(t, "logsinks", logsinks.Migrate),
		"authproviders":   tablesFrom(t, "authproviders", authproviders.Migrate),
		"mfa":             tablesFrom(t, "mfa", mfa.Migrate),
		"console":         tablesFrom(t, "console", console.Migrate),
		"fileexplorer":    tablesFrom(t, "fileexplorer", fileexplorer.Migrate),
		"changes":         tablesFrom(t, "changes", changes.Migrate),
		"extensions":      tablesFrom(t, "extensions", extensions.Migrate),
		"nodeconfig":      tablesFrom(t, "nodeconfig", nodeconfig.Migrate),
		"nodeflags":       tablesFrom(t, "nodeflags", nodeconfig.MigrateFlags),
		"osqueryversions": tablesFrom(t, "osqueryversions", osqueryversions.Migrate),
		"scim":            tablesFrom(t, "scim", scim.Migrate),
		"servicecommands": tablesFrom(t, "servicecommands", servicecommands.Migrate),
		"alerts":          tablesFrom(t, "alerts", alerts.Migrate),
		"posture":         tablesFrom(t, "posture", posture.Migrate),
		"vulns":           tablesFrom(t, "vulns", vulns.Migrate),
		"santa":           tablesFrom(t, "santa", santa.Migrate),
		"health":          tablesFrom(t, "health", health.Migrate),
		"baselines":       tablesFrom(t, "baselines", baselines.Migrate),
	} {
		for table := range set {
			expected[table] = struct{}{}
		}
		_ = name
	}

	missing := difference(expected, applied)
	extra := difference(applied, expected)
	require.Empty(t, missing, "tables created by package Migrate but missing from the migration registry")
	require.Empty(t, extra, "tables created by the registry but missing from package Migrate")

	var count int64
	require.NoError(t, migrationDB.Model(&appliedProbe{}).Count(&count).Error)
	require.EqualValues(t, len(migrations.Registered()), count)
	require.NoError(t, migrations.Run(migrationDB))
	require.NoError(t, migrationDB.Model(&appliedProbe{}).Count(&count).Error)
	require.EqualValues(t, len(migrations.Registered()), count)
}

// Services with a feature turned off never apply its migrations, and their
// database is still up to date.
func TestCoreAppliedIgnoresFeatures(t *testing.T) {
	Register(nil)
	migrations.ResetForTests()
	register(&config.ServiceParameters{Service: &config.YAMLConfigurationService{}})
	db := newDB(t, "core")
	require.False(t, CoreApplied(db))
	require.NotContains(t, tables(t, db), "schema_migrations")
	require.NoError(t, migrations.Run(db))
	require.NotContains(t, tables(t, db), "alert_rules")
	require.True(t, CoreApplied(db))

	require.NoError(t, db.Delete(&appliedProbe{}, "version = ?", 2800).Error)
	require.False(t, CoreApplied(db), "the last core migration is missing")
}

func difference(a, b map[string]struct{}) []string {
	var out []string
	for item := range a {
		if _, ok := b[item]; !ok {
			out = append(out, item)
		}
	}
	sort.Strings(out)
	return out
}

type appliedProbe struct {
	Version int64 `gorm:"primaryKey"`
}

func (appliedProbe) TableName() string { return "schema_migrations" }
