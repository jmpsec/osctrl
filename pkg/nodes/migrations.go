package nodes

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the node registry and archive tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &OsqueryNode{}, &ArchiveOsqueryNode{}, &NodeView{})
}
