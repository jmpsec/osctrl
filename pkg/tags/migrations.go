package tags

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the tag and tagged-node tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &AdminTag{}, &TaggedNode{})
}
