package backend

import (
	"errors"
	"strings"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	moderncsqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// sqliteDialector is the GORM SQLite dialect on modernc.org/sqlite. The driver
// GORM uses by default, mattn/go-sqlite3, needs cgo, which released binaries
// and images are built without.
type sqliteDialector struct{ *sqlite.Dialector }

// Translate maps constraint errors. GORM's own version only knows the errors of
// mattn/go-sqlite3.
func (d sqliteDialector) Translate(err error) error {
	var sqliteErr *moderncsqlite.Error
	if errors.As(err, &sqliteErr) {
		switch sqliteErr.Code() {
		case sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY, sqlite3.SQLITE_CONSTRAINT_UNIQUE:
			return gorm.ErrDuplicatedKey
		case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
			return gorm.ErrForeignKeyViolated
		}
	}
	return err
}

func openSQLite(path string) gorm.Dialector {
	return sqliteDialector{&sqlite.Dialector{DriverName: "sqlite", DSN: sqliteDSN(path)}}
}

// sqliteDSN adds connection options to a database path, unless it already sets
// them:
//   - times are stored as mattn/go-sqlite3 did, since SQLite compares them as
//     text and existing files must keep working;
//   - a write waits up to five seconds for other connections, also as before;
//   - transactions take the write lock at the start, because SQLite ignores
//     SELECT ... FOR UPDATE and fails a write that follows an outdated read.
func sqliteDSN(path string) string {
	for _, opt := range []struct{ value, alias string }{
		{"_time_format=sqlite", ""},
		{"_busy_timeout=5000", "_timeout="},
		{"_txlock=immediate", ""},
	} {
		_, query, found := strings.Cut(path, "?")
		name, _, _ := strings.Cut(opt.value, "=")
		if strings.Contains(query, name+"=") || (opt.alias != "" && strings.Contains(query, opt.alias)) {
			continue
		}
		sep := "?"
		if found {
			sep = "&"
		}
		path += sep + opt.value
	}
	return path
}
