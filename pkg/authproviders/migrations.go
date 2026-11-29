package authproviders

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the auth provider table.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &AuthProvider{})
}
