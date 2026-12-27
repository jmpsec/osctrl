package backend

import (
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type driverRow struct {
	ID        uint   `gorm:"primarykey"`
	Name      string `gorm:"uniqueIndex"`
	Active    bool
	Blob      []byte
	CreatedAt time.Time
	SeenAt    *time.Time
}

func openSQLiteFile(t *testing.T, path string) *gorm.DB {
	t.Helper()
	db, err := CreateDBManager(&config.YAMLConfigurationDB{Type: DBTypeSQLite, FilePath: path})
	require.NoError(t, err)
	t.Cleanup(func() { closeDB(db.Conn) })
	return db.Conn
}

func TestSQLiteTranslatesDuplicateKeys(t *testing.T) {
	db := openSQLiteFile(t, t.TempDir()+"/o.db")
	require.NoError(t, db.AutoMigrate(&driverRow{}))
	require.NoError(t, db.Create(&driverRow{ID: 1, Name: "a"}).Error)
	require.ErrorIs(t, db.Create(&driverRow{Name: "a"}).Error, gorm.ErrDuplicatedKey, "unique index")
	require.ErrorIs(t, db.Create(&driverRow{ID: 1, Name: "b"}).Error, gorm.ErrDuplicatedKey, "primary key")
	require.ErrorContains(t, db.Exec("SELECT * FROM nope").Error, "no such table")
}

// Database files written with the previous driver, mattn/go-sqlite3, must keep
// working: SQLite compares times as text, so both must write the same format.
func TestSQLiteReadsFilesOfThePreviousDriver(t *testing.T) {
	path := t.TempDir() + "/o.db"
	old, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	if err != nil {
		t.Skipf("previous driver needs cgo: %v", err)
	}
	seen := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("", 2*3600))
	row := driverRow{Name: "old", Active: true, Blob: []byte{0, 1, 255}, CreatedAt: seen, SeenAt: &seen}
	require.NoError(t, old.AutoMigrate(&driverRow{}))
	require.NoError(t, old.Create(&row).Error)
	closeDB(old)

	db := openSQLiteFile(t, path)
	require.NoError(t, db.AutoMigrate(&driverRow{}))
	var got driverRow
	require.NoError(t, db.Where("name = ? AND active = ? AND seen_at = ?", "old", true, seen).First(&got).Error)
	require.True(t, got.CreatedAt.Equal(seen))
	require.True(t, got.SeenAt.Equal(seen))
	require.True(t, got.Active)
	require.Equal(t, row.Blob, got.Blob)

	row.ID, row.Name = 0, "new"
	require.NoError(t, db.Create(&row).Error)
	var stored []string
	require.NoError(t, db.Raw("SELECT CAST(seen_at AS TEXT) || typeof(seen_at) || active FROM driver_rows").Scan(&stored).Error)
	require.Len(t, stored, 2)
	require.Equal(t, stored[0], stored[1])
}

// osctrl-api and osctrl-tls share the file, so a write waits for the other.
func TestSQLiteWaitsForLocks(t *testing.T) {
	path := t.TempDir() + "/o.db"
	a, b := openSQLiteFile(t, path), openSQLiteFile(t, path)
	require.NoError(t, a.AutoMigrate(&driverRow{}))
	tx := a.Begin()
	require.NoError(t, tx.Create(&driverRow{Name: "a"}).Error)
	done := make(chan error, 1)
	go func() { done <- b.Create(&driverRow{Name: "b"}).Error }()
	time.Sleep(200 * time.Millisecond)
	require.NoError(t, tx.Commit().Error)
	require.NoError(t, <-done)
}

// SQLite has no SELECT ... FOR UPDATE, so a transaction that reads a row before
// writing it must hold the write lock from the start. Otherwise the write fails
// at once when another transaction wrote in between.
func TestSQLiteReadThenWriteTransactions(t *testing.T) {
	path := t.TempDir() + "/o.db"
	db := openSQLiteFile(t, path)
	require.NoError(t, db.AutoMigrate(&driverRow{}))
	require.NoError(t, db.Create(&driverRow{ID: 1, Name: "x"}).Error)
	const writers = 10
	errs := make(chan error, writers)
	for range writers {
		conn := openSQLiteFile(t, path)
		go func() {
			errs <- conn.Transaction(func(tx *gorm.DB) error {
				var row driverRow
				if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&row, 1).Error; err != nil {
					return err
				}
				time.Sleep(5 * time.Millisecond)
				return tx.Model(&row).Update("name", row.Name+"x").Error
			})
		}()
	}
	for range writers {
		require.NoError(t, <-errs)
	}
	var row driverRow
	require.NoError(t, db.First(&row, 1).Error)
	require.Len(t, row.Name, writers+1, "no edit is lost")
}

func TestSQLiteDSN(t *testing.T) {
	for path, want := range map[string]string{
		"/var/lib/o.db":                 "/var/lib/o.db?_time_format=sqlite&_busy_timeout=5000&_txlock=immediate",
		"file:o.db?mode=rwc":            "file:o.db?mode=rwc&_time_format=sqlite&_busy_timeout=5000&_txlock=immediate",
		"o.db?_busy_timeout=9":          "o.db?_busy_timeout=9&_time_format=sqlite&_txlock=immediate",
		"o.db?_journal=WAL&_timeout=10": "o.db?_journal=WAL&_timeout=10&_time_format=sqlite&_txlock=immediate",
		"o.db?_txlock=deferred":         "o.db?_txlock=deferred&_time_format=sqlite&_busy_timeout=5000",
	} {
		require.Equal(t, want, sqliteDSN(path), path)
	}
}
