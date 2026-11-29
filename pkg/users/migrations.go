package users

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the users, permissions, scope tags, and IdP group tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db,
		&AdminUser{}, &UserPermission{}, &UserScopeTag{},
		&GroupMapping{}, &GroupGrant{}, &UserIdPGroups{})
}
