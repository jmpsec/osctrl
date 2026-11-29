package logging

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the database-backed osquery log tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &OsqueryStatusData{}, &OsqueryResultData{}, &OsqueryQueryData{})
}
