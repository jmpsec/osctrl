package queries

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the distributed query, node-query, target, and saved-query
// tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &NodeQuery{}, &DistributedQuery{}, &DistributedQueryTarget{}, &SavedQuery{})
}
