package changes

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the held-changes table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &Change{})
}
