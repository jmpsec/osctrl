package settings

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the setting value table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &SettingValue{})
}
