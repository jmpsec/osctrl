package scim

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the SCIM users, groups, members, and token tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &User{}, &Group{}, &Member{}, &token{})
}
