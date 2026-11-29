package auditlog

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the audit log table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &AuditLog{})
}
