// Package migrations applies ordered, versioned schema and data migrations.
//
// Migrations are registered by domain packages and run once per database. The
// runner records applied versions in schema_migrations, takes a database-level
// lock so multiple replicas do not race, and leaves a database untouched when
// every registered migration is already applied.
package migrations

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Migration is one ordered step. Down is optional; baseline migrations that
// create tables deliberately leave it nil, while future data migrations can
// provide a safe inverse.
type Migration struct {
	Version int64
	Name    string
	Up      func(*gorm.DB) error
	Down    func(*gorm.DB) error
	// Fingerprint, when set, is a static identity for the migration, not a
	// hash of the live Go structs it migrates. Changing an already-applied
	// migration without bumping its version is rejected, so adding a field to
	// a shared model must not alter it; schema changes belong in a new version.
	Fingerprint string
}

type appliedMigration struct {
	Version     int64     `gorm:"primaryKey;autoIncrement:false"`
	Name        string    `gorm:"not null"`
	AppliedAt   time.Time `gorm:"not null"`
	Fingerprint string    `gorm:"type:varchar(64)"`
}

func (appliedMigration) TableName() string { return "schema_migrations" }

var (
	registryMu sync.Mutex
	registry   []Migration
	versions   = map[int64]struct{}{}
	names      = map[string]struct{}{}
	runMu      sync.Mutex
)

// Register adds a migration. Duplicate versions or names panic at startup,
// before any database is touched.
func Register(m Migration) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if m.Version <= 0 {
		panic(fmt.Sprintf("migration %q has invalid version %d", m.Name, m.Version))
	}
	if m.Name == "" {
		panic(fmt.Sprintf("migration version %d has an empty name", m.Version))
	}
	if m.Up == nil {
		panic(fmt.Sprintf("migration %s has no Up function", m.Name))
	}
	if _, ok := versions[m.Version]; ok {
		panic(fmt.Sprintf("duplicate migration version %d", m.Version))
	}
	if _, ok := names[m.Name]; ok {
		panic(fmt.Sprintf("duplicate migration name %q", m.Name))
	}
	versions[m.Version] = struct{}{}
	names[m.Name] = struct{}{}
	registry = append(registry, m)
}

// ResetForTests clears the registry. Production code must never call it.
func ResetForTests() {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry = nil
	versions = map[int64]struct{}{}
	names = map[string]struct{}{}
}

// Registered returns a sorted copy of the registry.
func Registered() []Migration {
	registryMu.Lock()
	defer registryMu.Unlock()
	out := append([]Migration(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

// Run applies all pending migrations. It is safe to call from multiple
// replicas: a database-level lock serializes them and each applied version is
// recorded before the next starts.
func Run(db *gorm.DB) error {
	if db == nil {
		return fmt.Errorf("migrations: nil database")
	}
	runMu.Lock()
	defer runMu.Unlock()

	unlock, err := acquireLock(db)
	if err != nil {
		return err
	}
	defer unlock()

	if err := db.AutoMigrate(&appliedMigration{}); err != nil {
		return fmt.Errorf("migrations: create schema_migrations: %w", err)
	}
	applied, err := appliedMigrations(db)
	if err != nil {
		return err
	}
	for _, migration := range Registered() {
		if row, ok := applied[migration.Version]; ok {
			if migration.Fingerprint != "" && row.Fingerprint != "" && migration.Fingerprint != row.Fingerprint {
				return fmt.Errorf("migrations: %s (%d) changed after it was applied; add a new migration version", migration.Name, migration.Version)
			}
			continue
		}
		if err := migration.Up(db); err != nil {
			return fmt.Errorf("migrations: %s (%d): %w", migration.Name, migration.Version, err)
		}
		row := appliedMigration{
			Version:     migration.Version,
			Name:        migration.Name,
			AppliedAt:   time.Now().UTC(),
			Fingerprint: migration.Fingerprint,
		}
		if err := db.Create(&row).Error; err != nil {
			return fmt.Errorf("migrations: record %s (%d): %w", migration.Name, migration.Version, err)
		}
	}
	return nil
}

// Applied reports whether every one of the given migrations is applied to db. It
// changes nothing, and a database without a ledger has none.
func Applied(db *gorm.DB, list []Migration) bool {
	applied, err := appliedMigrations(db.Session(&gorm.Session{Logger: logger.Discard}))
	if err != nil {
		return false
	}
	for _, migration := range list {
		row, ok := applied[migration.Version]
		if !ok || row.Fingerprint != migration.Fingerprint {
			return false
		}
	}
	return true
}

// Down reverts the highest applied migration that defines a Down function.
// It returns the migration that was reverted, or nil when nothing applied.
func Down(db *gorm.DB) (*Migration, error) {
	if db == nil {
		return nil, fmt.Errorf("migrations: nil database")
	}
	runMu.Lock()
	defer runMu.Unlock()

	unlock, err := acquireLock(db)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := db.AutoMigrate(&appliedMigration{}); err != nil {
		return nil, fmt.Errorf("migrations: create schema_migrations: %w", err)
	}
	var last appliedMigration
	if err := db.Order("version DESC").First(&last).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var found *Migration
	for _, migration := range Registered() {
		if migration.Version == last.Version {
			m := migration
			found = &m
			break
		}
	}
	if found == nil {
		return nil, fmt.Errorf("migrations: applied version %d is not registered", last.Version)
	}
	if found.Down == nil {
		return nil, fmt.Errorf("migrations: %s (%d) has no Down function", found.Name, found.Version)
	}
	if err := found.Down(db); err != nil {
		return nil, fmt.Errorf("migrations: down %s (%d): %w", found.Name, found.Version, err)
	}
	if err := db.Unscoped().Delete(&appliedMigration{}, "version = ?", found.Version).Error; err != nil {
		return nil, fmt.Errorf("migrations: forget %s (%d): %w", found.Name, found.Version, err)
	}
	return found, nil
}

func appliedMigrations(db *gorm.DB) (map[int64]appliedMigration, error) {
	var rows []appliedMigration
	if err := db.Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("migrations: list applied versions: %w", err)
	}
	out := make(map[int64]appliedMigration, len(rows))
	for _, row := range rows {
		out[row.Version] = row
	}
	return out, nil
}

const advisoryLockKey = 0x6f736374726c // "osctrl"

func acquireLock(db *gorm.DB) (func(), error) {
	switch db.Name() {
	case "postgres":
		for attempt := 0; attempt < 60; attempt++ {
			var locked bool
			if err := db.Raw("SELECT pg_try_advisory_lock(?)", advisoryLockKey).Scan(&locked).Error; err != nil {
				return nil, fmt.Errorf("migrations: acquire postgres lock: %w", err)
			}
			if locked {
				return func() { _ = db.Exec("SELECT pg_advisory_unlock(?)", advisoryLockKey).Error }, nil
			}
			time.Sleep(time.Second)
		}
		return nil, fmt.Errorf("migrations: timed out acquiring postgres lock")
	case "mysql":
		var locked int
		if err := db.Raw("SELECT GET_LOCK('osctrl_migrations', 60)").Scan(&locked).Error; err != nil {
			return nil, fmt.Errorf("migrations: acquire mysql lock: %w", err)
		}
		if locked != 1 {
			return nil, fmt.Errorf("migrations: timed out acquiring mysql lock")
		}
		return func() { _ = db.Exec("SELECT RELEASE_LOCK('osctrl_migrations')").Error }, nil
	default:
		// SQLite is normally a single-process deployment. runMu serializes
		// goroutines in this process; there is no cross-process lock to take.
		return func() {}, nil
	}
}
