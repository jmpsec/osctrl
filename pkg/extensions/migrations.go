package extensions

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the extension library, assignment, and status tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db,
		&Extension{}, &ExtensionFile{}, &ExtensionChunk{},
		&EnvExtension{}, &NodeExtension{}, &NodeExtensionStatus{})
}
