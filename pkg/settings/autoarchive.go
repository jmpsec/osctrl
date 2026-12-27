package settings

import (
	"fmt"

	"github.com/jmpsec/osctrl/pkg/config"
)

// AutoArchiveDays is how many days without a check-in it takes for a node to be
// archived. It is set per environment only: without a row, nothing is archived.
const AutoArchiveDays string = "auto_archive_days"

const (
	MinAutoArchiveDays int64 = 7
	MaxAutoArchiveDays int64 = 3650
)

// ValidateAutoArchiveDays accepts 0, which is off, and the allowed range.
func ValidateAutoArchiveDays(days int64) error {
	if days != 0 && (days < MinAutoArchiveDays || days > MaxAutoArchiveDays) {
		return fmt.Errorf("days must be an integer between %d and %d, or 0 to turn auto-archiving off", MinAutoArchiveDays, MaxAutoArchiveDays)
	}
	return nil
}

// AutoArchiveDays returns the days set for an environment, or 0 when it has
// none or an invalid value.
func (conf *Settings) AutoArchiveDays(envID uint) (int64, error) {
	if envID == NoEnvironmentID {
		return 0, nil
	}
	var values []SettingValue
	if err := conf.DB.Where("service = ? AND name = ? AND environment_id = ?", config.ServiceAPI, AutoArchiveDays, envID).
		Order("id").Limit(1).Find(&values).Error; err != nil {
		return 0, err
	}
	if len(values) == 0 || values[0].Type != TypeInteger || ValidateAutoArchiveDays(values[0].Integer) != nil {
		return 0, nil
	}
	return values[0].Integer, nil
}
