package console

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the console session and command tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &Session{}, &Command{})
}
