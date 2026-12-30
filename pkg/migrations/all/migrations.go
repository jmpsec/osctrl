// Package all registers every osctrl migration. Services import it for its
// init side effects; the runner applies the registered steps in version order.
package all

import (
	"sync"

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
	"github.com/jmpsec/osctrl/pkg/schema"
	"github.com/jmpsec/osctrl/pkg/scim"
	"github.com/jmpsec/osctrl/pkg/servicecommands"
	"github.com/jmpsec/osctrl/pkg/serviceconfig"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"gorm.io/gorm"
)

var (
	once sync.Once
	// core are the migrations that do not depend on a feature.
	core []migrations.Migration
)

// Register adds the migrations relevant to cfg. Core tables are always
// registered; feature-gated tables are registered only when the feature is on
// so a disabled deployment keeps the historical "no tables" behavior. Logging
// tables are always registered because per-environment DB sinks can be enabled
// without changing the global logger type.
func Register(cfg *config.ServiceParameters) {
	once.Do(func() {
		register(cfg)
	})
}

// CoreApplied reports whether db has the current core tables, those that exist
// whichever features are enabled. It registers the migrations if needed.
func CoreApplied(db *gorm.DB) bool {
	Register(nil)
	return migrations.Applied(db, core)
}

func register(cfg *config.ServiceParameters) {
	addModels(100, "settings", &settings.SettingValue{})
	addModels(200, "users",
		&users.AdminUser{}, &users.UserPermission{}, &users.UserScopeTag{},
		&users.GroupMapping{}, &users.GroupGrant{}, &users.UserIdPGroups{})
	addModels(300, "environments",
		&environments.TLSEnvironment{}, &environments.EnvironmentPackage{}, &environments.SensitivePath{})
	addModels(400, "nodes", &nodes.OsqueryNode{}, &nodes.ArchiveOsqueryNode{})
	addModels(500, "tags", &tags.AdminTag{}, &tags.TaggedNode{})
	addModels(600, "queries",
		&queries.NodeQuery{}, &queries.DistributedQuery{}, &queries.DistributedQueryTarget{}, &queries.SavedQuery{})
	addModels(700, "carves", &carves.CarvedFile{}, &carves.CarvedBlock{})
	addModels(800, "logging",
		&logging.OsqueryStatusData{}, &logging.OsqueryResultData{}, &logging.OsqueryQueryData{})
	addModels(900, "auditlog", &auditlog.AuditLog{})
	addModels(1000, "serviceconfig", &serviceconfig.ServiceConfig{}, &serviceconfig.ConfigFileStatus{})
	addModels(1100, "logsinks", &logsinks.LogSink{})
	addModels(1200, "authproviders", &authproviders.AuthProvider{})
	addModels(1300, "mfa",
		&mfa.TOTPEnrollment{}, &mfa.RecoveryCode{}, &mfa.Credential{}, &mfa.Challenge{})
	addModels(1400, "console", &console.Session{}, &console.Command{})
	addModels(1500, "fileexplorer", &fileexplorer.Session{}, &fileexplorer.Request{})
	addModels(1600, "changes", &changes.Change{})
	addModels(1700, "extensions",
		&extensions.Extension{}, &extensions.ExtensionFile{}, &extensions.ExtensionChunk{},
		&extensions.EnvExtension{}, &extensions.NodeExtension{}, &extensions.NodeExtensionStatus{})
	addModels(1800, "nodeconfig", &nodeconfig.Override{})
	addModels(1900, "nodeflags",
		&nodeconfig.FlagsOverride{}, &nodeconfig.OsctrldStatus{}, &nodeconfig.OsctrldEvent{})
	addModels(2000, "osqueryversions",
		&osqueryversions.DigestEntry{}, &osqueryversions.EnvTarget{}, &osqueryversions.NodePin{}, &osqueryversions.Rollout{})
	addRaw(2100, "scim", "scim-v1", scim.Migrate)
	addModels(2200, "servicecommands", &servicecommands.ServiceCommand{})
	addModels(2790, "env_config_versions", &environments.ConfigVersion{})
	addModels(2800, "node_views", &nodes.NodeView{})

	core = migrations.Registered()

	// A nil config is the CLI "migrate everything" mode.
	allFeatures := cfg == nil
	if allFeatures || cfg.Service.AlertsEnabled {
		addModels(2300, "alerts", &alerts.AlertRule{}, &alerts.AlertChannel{}, &alerts.AlertHistory{})
		// Acknowledgements, silences, and maintenance windows. This also
		// re-runs AutoMigrate on AlertHistory to add its outcome columns
		// without editing the already-applied 2300 migration.
		addModels(2750, "alert_suppressions",
			&alerts.AlertHistory{}, &alerts.AlertSilence{}, &alerts.AlertAcknowledgement{})
		// Tag-scoped silences (maintenance windows). Re-runs AutoMigrate on
		// AlertSilence to add tag_id without editing the applied 2750.
		addModels(2760, "alert_silence_tags", &alerts.AlertSilence{})
		// Alert grouping and digest windows. Re-runs AutoMigrate on AlertRule
		// (group_by, digest_minutes) and AlertHistory (digest_count,
		// digest_minutes) rather than editing the applied 2300/2750.
		addModels(2770, "alert_grouping_digest", &alerts.AlertRule{}, &alerts.AlertHistory{})
	}
	if allFeatures || cfg.Service.PostureEnabled {
		addRaw(2400, "posture", "posture-v1", posture.Migrate)
	}
	if allFeatures || cfg.Service.VulnEnabled {
		addRaw(2500, "vulns", "vulns-v1", vulns.Migrate)
	}
	if allFeatures || cfg.Service.BaselineEnabled {
		addRaw(2780, "baselines", "baselines-v1", baselines.Migrate)
	}
	if allFeatures || cfg.Service.SantaEnabled {
		addRaw(2600, "santa", "santa-v1", santa.Migrate)
	}
	if allFeatures || cfg.Service.HealthEnabled {
		addModels(2700, "health", &health.ServiceStatus{})
	}
}

func addModels(version int64, name string, list ...any) {
	up := func(db *gorm.DB) error {
		return schema.AutoMigrate(db, list...)
	}
	// Use a static identity fingerprint, not a hash of the live model structs.
	// Otherwise adding a field to a shared model would change the fingerprint
	// of every already-applied migration that mentions it and block startup.
	// Schema changes belong in a new migration version; the table-set test in
	// migrations_test.go catches a model that was never registered at all.
	addRaw(version, name, name+"-v1", up)
}

func addRaw(version int64, name, fingerprint string, up func(*gorm.DB) error) {
	migrations.Register(migrations.Migration{
		Version:     version,
		Name:        name,
		Up:          up,
		Fingerprint: fingerprint,
	})
}
