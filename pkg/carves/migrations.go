package carves

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the carve metadata and block tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &CarvedFile{}, &CarvedBlock{})
}
