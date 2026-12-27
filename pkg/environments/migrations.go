package environments

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the environment, package, sensitive-path, and configuration version tables. Legacy
// package backfill remains in the environment constructor because it depends on
// existing row data, not schema creation.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &TLSEnvironment{}, &EnvironmentPackage{}, &SensitivePath{}, &ConfigVersion{})
}
