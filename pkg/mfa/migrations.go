package mfa

import (
	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// Migrate creates the TOTP, WebAuthn, and recovery-code tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &TOTPEnrollment{}, &RecoveryCode{}, &Credential{}, &Challenge{})
}
