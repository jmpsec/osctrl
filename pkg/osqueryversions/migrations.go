package osqueryversions

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the osquery version rollout tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &DigestEntry{}, &EnvTarget{}, &NodePin{}, &Rollout{})
}
