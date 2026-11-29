// Package schema gates GORM AutoMigrate per database handle.
//
// Production startup runs the versioned migrations in pkg/migrations and then
// marks the primary database as schema-managed. Manager constructors still call
// schema.AutoMigrate so their unit tests and auxiliary databases (such as a
// dedicated logging database) keep working, but those calls become no-ops for a
// database whose schema is already managed by the migration runner.
package schema

import (
	"sync"

	"gorm.io/gorm"
)

var managed sync.Map // map[*gorm.DB]struct{}

// MarkMigrated records that db is managed by the versioned migration runner.
func MarkMigrated(db *gorm.DB) {
	if db != nil {
		managed.Store(db, struct{}{})
	}
}

// ShouldAutoMigrate reports whether AutoMigrate is still responsible for db.
func ShouldAutoMigrate(db *gorm.DB) bool {
	if db == nil {
		return false
	}
	_, ok := managed.Load(db)
	return !ok
}

// AutoMigrate is the constructor-facing replacement for db.AutoMigrate. It is a
// no-op for a database already migrated by the versioned runner.
func AutoMigrate(db *gorm.DB, models ...any) error {
	if db == nil || !ShouldAutoMigrate(db) {
		return nil
	}
	return db.AutoMigrate(models...)
}

// Forget is for tests that need to reuse a database handle after marking it.
func Forget(db *gorm.DB) {
	if db != nil {
		managed.Delete(db)
	}
}
