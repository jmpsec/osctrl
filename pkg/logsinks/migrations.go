package logsinks

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the log-sink configuration table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &LogSink{})
}
