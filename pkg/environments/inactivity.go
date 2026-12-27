package environments

import (
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/settings"
	"gorm.io/gorm"
)

// SetInactiveHours replaces the override atomically; nil restores inheritance.
func (environment *EnvManager) SetInactiveHours(envID uint, hours *int64) (before, after settings.InactivityPolicy, err error) {
	if hours != nil {
		if err = settings.ValidateInactiveHours(*hours); err != nil {
			return
		}
	}
	err = environment.changeSetting(envID, func(tx *gorm.DB) error {
		mgr := &settings.Settings{DB: tx}
		var readErr error
		before, readErr = mgr.InactivityPolicy(envID)
		if readErr != nil {
			return readErr
		}
		if err := replaceSetting(tx, envID, settings.InactiveHours, hours); err != nil {
			return err
		}
		after, readErr = mgr.InactivityPolicy(envID)
		return readErr
	})
	return
}

// SetAutoArchiveDays sets after how many days without a check-in the nodes of an
// environment are archived; 0 turns it off. It returns the days set before.
func (environment *EnvManager) SetAutoArchiveDays(envID uint, days int64) (before int64, err error) {
	if err = settings.ValidateAutoArchiveDays(days); err != nil {
		return
	}
	err = environment.changeSetting(envID, func(tx *gorm.DB) (err error) {
		if before, err = (&settings.Settings{DB: tx}).AutoArchiveDays(envID); err != nil {
			return err
		}
		if days == 0 {
			return replaceSetting(tx, envID, settings.AutoArchiveDays, nil)
		}
		return replaceSetting(tx, envID, settings.AutoArchiveDays, &days)
	})
	return
}

// changeSetting runs change in a transaction that holds the environment row.
func (environment *EnvManager) changeSetting(envID uint, change func(tx *gorm.DB) error) error {
	if envID == settings.NoEnvironmentID {
		return gorm.ErrRecordNotFound
	}
	return environment.DB.Transaction(func(tx *gorm.DB) error {
		// An existing parent row serializes even the first override insertion.
		// A no-op write also takes the write lock on SQLite, unlike FOR UPDATE.
		lock := tx.Model(&TLSEnvironment{}).Where("id = ?", envID).UpdateColumn("id", gorm.Expr("id"))
		if lock.Error != nil {
			return lock.Error
		}
		var env TLSEnvironment
		if err := tx.First(&env, envID).Error; err != nil {
			return err
		}
		return change(tx)
	})
}

// replaceSetting replaces an integer setting of an environment; nil removes it.
func replaceSetting(tx *gorm.DB, envID uint, name string, value *int64) error {
	if err := tx.Unscoped().Where("service = ? AND name = ? AND environment_id = ?", config.ServiceAPI, name, envID).
		Delete(&settings.SettingValue{}).Error; err != nil || value == nil {
		return err
	}
	return (&settings.Settings{DB: tx}).NewIntegerValue(config.ServiceAPI, name, *value, envID)
}
