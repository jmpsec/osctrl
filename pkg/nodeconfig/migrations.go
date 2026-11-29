package nodeconfig

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the per-node configuration override table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &Override{})
}

// MigrateFlags creates the per-node flags override, osctrld status, and
// rollback event tables.
func MigrateFlags(db *gorm.DB) error {
	return schema.AutoMigrate(db, &FlagsOverride{}, &OsctrldStatus{}, &OsctrldEvent{})
}
