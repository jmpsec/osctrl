package serviceconfig

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the service configuration and file-status tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &ServiceConfig{}, &ConfigFileStatus{})
}
