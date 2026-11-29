// Package all registers every osctrl migration. Services import it for its
// init side effects; the runner applies the registered steps in version order.
package all

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"sync"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/authproviders"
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

var once sync.Once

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

	// A nil config is the CLI "migrate everything" mode.
	allFeatures := cfg == nil
	if allFeatures || cfg.Service.AlertsEnabled {
		addModels(2300, "alerts", &alerts.AlertRule{}, &alerts.AlertChannel{}, &alerts.AlertHistory{})
	}
	if allFeatures || cfg.Service.PostureEnabled {
		addRaw(2400, "posture", "posture-v1", posture.Migrate)
	}
	if allFeatures || cfg.Service.VulnEnabled {
		addRaw(2500, "vulns", "vulns-v1", vulns.Migrate)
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
	migrations.Register(migrations.Migration{
		Version:     version,
		Name:        name,
		Up:          up,
		Fingerprint: modelFingerprint(list...),
	})
}

func addRaw(version int64, name, fingerprint string, up func(*gorm.DB) error) {
	migrations.Register(migrations.Migration{
		Version:     version,
		Name:        name,
		Up:          up,
		Fingerprint: fingerprint,
	})
}

func modelFingerprint(models ...any) string {
	h := sha256.New()
	for _, model := range models {
		t := reflect.TypeOf(model)
		if t == nil {
			continue
		}
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		fmt.Fprintf(h, "%s\n", t.String())
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			fmt.Fprintf(h, "%s %s %s\n", field.Name, field.Type.String(), string(field.Tag))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
