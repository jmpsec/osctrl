package alerts

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the alerting tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db,
		&AlertRule{}, &AlertChannel{}, &AlertHistory{},
		&AlertSilence{}, &AlertAcknowledgement{},
	)
}
