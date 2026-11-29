package fileexplorer

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the file-explorer session and request tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &Session{}, &Request{})
}
