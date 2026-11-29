package servicecommands

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the service command handoff table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &ServiceCommand{})
}
