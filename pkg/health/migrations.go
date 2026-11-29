package health

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the service heartbeat table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &ServiceStatus{})
}
