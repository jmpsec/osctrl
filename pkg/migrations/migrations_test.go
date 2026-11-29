package migrations

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory"), &gorm.Config{})
	require.NoError(t, err)
	return db
}

func TestRunAppliesInVersionOrderAndIsIdempotent(t *testing.T) {
	ResetForTests()
	db := testDB(t)
	var order []string
	Register(Migration{Version: 2, Name: "second", Up: func(db *gorm.DB) error {
		order = append(order, "second")
		return db.Exec("CREATE TABLE second (id INTEGER PRIMARY KEY)").Error
	}})
	Register(Migration{Version: 1, Name: "first", Up: func(db *gorm.DB) error {
		order = append(order, "first")
		return db.Exec("CREATE TABLE first (id INTEGER PRIMARY KEY)").Error
	}})

	require.NoError(t, Run(db))
	require.Equal(t, []string{"first", "second"}, order)
	require.True(t, db.Migrator().HasTable("first"))
	require.True(t, db.Migrator().HasTable("second"))

	var applied int64
	require.NoError(t, db.Model(&appliedMigration{}).Count(&applied).Error)
	require.EqualValues(t, 2, applied)

	require.NoError(t, Run(db))
	require.Equal(t, []string{"first", "second"}, order, "applied migrations must not run again")
}

func TestRunStopsOnFailureAndLeavesEarlierMigrationsApplied(t *testing.T) {
	ResetForTests()
	db := testDB(t)
	Register(Migration{Version: 1, Name: "ok", Up: func(db *gorm.DB) error {
		return db.Exec("CREATE TABLE ok_table (id INTEGER PRIMARY KEY)").Error
	}})
	Register(Migration{Version: 2, Name: "bad", Up: func(*gorm.DB) error {
		return errors.New("boom")
	}})

	require.Error(t, Run(db))
	require.True(t, db.Migrator().HasTable("ok_table"))
	var applied int64
	require.NoError(t, db.Model(&appliedMigration{}).Count(&applied).Error)
	require.EqualValues(t, 1, applied)
}

func TestDownRevertsLastMigrationWithDown(t *testing.T) {
	ResetForTests()
	db := testDB(t)
	Register(Migration{
		Version: 1,
		Name:    "reversible",
		Up: func(db *gorm.DB) error {
			return db.Exec("CREATE TABLE reversible (id INTEGER PRIMARY KEY)").Error
		},
		Down: func(db *gorm.DB) error {
			return db.Exec("DROP TABLE reversible").Error
		},
	})

	require.NoError(t, Run(db))
	reverted, err := Down(db)
	require.NoError(t, err)
	require.NotNil(t, reverted)
	require.EqualValues(t, 1, reverted.Version)
	require.False(t, db.Migrator().HasTable("reversible"))
}

func TestRunRejectsChangedAppliedMigration(t *testing.T) {
	ResetForTests()
	db := testDB(t)
	Register(Migration{
		Version: 1, Name: "fingerprinted",
		Up:          func(*gorm.DB) error { return nil },
		Fingerprint: "first",
	})
	require.NoError(t, Run(db))

	ResetForTests()
	Register(Migration{
		Version: 1, Name: "fingerprinted",
		Up:          func(*gorm.DB) error { return nil },
		Fingerprint: "second",
	})
	err := Run(db)
	require.Error(t, err)
	require.Contains(t, err.Error(), "add a new migration version")
}

func TestDownRejectsMigrationWithoutDown(t *testing.T) {
	ResetForTests()
	db := testDB(t)
	Register(Migration{Version: 1, Name: "forward-only", Up: func(*gorm.DB) error { return nil }})
	require.NoError(t, Run(db))
	_, err := Down(db)
	require.Error(t, err)
}
