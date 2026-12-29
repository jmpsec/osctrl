package backup

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/migrations"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
)

// ledgerTable lists the migrations applied to a database.
const ledgerTable = "schema_migrations"

type kind int

const (
	kindText kind = iota
	kindInt
	kindFloat
	kindBool
	kindTime
	kindBlob
)

type column struct {
	name string
	kind kind
}

func names(columns []column) []string {
	out := make([]string, len(columns))
	for i, c := range columns {
		out[i] = c.name
	}
	return out
}

// layout returns the tables of osctrl and their columns, by running the
// migrations on an empty database in memory. That covers new tables without a
// list to keep, and gives the same types whatever database is backed up.
func layout() (map[string][]column, error) {
	m, err := backend.CreateDBManager(&config.YAMLConfigurationDB{
		// Each connection to :memory: is a database of its own.
		Type: backend.DBTypeSQLite, FilePath: ":memory:", MaxIdleConns: 1, MaxOpenConns: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("prepare the osctrl schema: %w", err)
	}
	m.Conn.Logger = logger.Discard
	defer func() {
		if conn, err := m.Conn.DB(); err == nil {
			_ = conn.Close()
		}
	}()
	allmigrations.Register(nil)
	if err := migrations.Run(m.Conn); err != nil {
		return nil, fmt.Errorf("prepare the osctrl schema: %w", err)
	}
	tables, err := m.Conn.Migrator().GetTables()
	if err != nil {
		return nil, fmt.Errorf("prepare the osctrl schema: %w", err)
	}
	out := map[string][]column{}
	for _, table := range tables {
		if strings.HasPrefix(table, "sqlite_") {
			continue
		}
		types, err := m.Conn.Migrator().ColumnTypes(table)
		if err != nil {
			return nil, fmt.Errorf("prepare the osctrl schema: %w", err)
		}
		for _, t := range types {
			declared, _ := t.ColumnType()
			k, err := kindOf(declared)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", table, t.Name(), err)
			}
			out[table] = append(out[table], column{name: t.Name(), kind: k})
		}
	}
	return out, nil
}

// kindOf reads the types GORM gives SQLite columns.
func kindOf(declared string) (kind, error) {
	switch {
	case declared == "text" || strings.HasPrefix(declared, "varchar("):
		return kindText, nil
	case declared == "integer":
		return kindInt, nil
	case declared == "real":
		return kindFloat, nil
	case declared == "numeric":
		return kindBool, nil
	case declared == "datetime":
		return kindTime, nil
	case declared == "blob":
		return kindBlob, nil
	}
	return 0, fmt.Errorf("backups do not know the column type %q", declared)
}

// existing returns the tables of osctrl that db has, by name. Others may share
// the database.
func existing(db *gorm.DB, tables map[string][]column) ([]string, error) {
	have, err := db.Migrator().GetTables()
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		if slices.Contains(have, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// presentColumns returns the columns of osctrl that a table of db has, and the
// names of the others.
func presentColumns(db *gorm.DB, table string, columns []column) (known []column, unknown []string, err error) {
	rows, err := db.Table(table).Where("1 = 0").Rows()
	if err != nil {
		return nil, nil, fmt.Errorf("read the columns of %s: %w", table, err)
	}
	defer rows.Close()
	have, err := rows.Columns()
	if err != nil {
		return nil, nil, fmt.Errorf("read the columns of %s: %w", table, err)
	}
	for _, c := range columns {
		if slices.Contains(have, c.name) {
			known = append(known, c)
		}
	}
	for _, name := range have {
		if !slices.Contains(names(columns), name) {
			unknown = append(unknown, name)
		}
	}
	return known, unknown, rows.Err()
}

// quoted returns the names of the columns for a statement: one is "order".
func quoted(db *gorm.DB, columns []column) string {
	out := make([]string, len(columns))
	for i, c := range columns {
		out[i] = db.Statement.Quote(c.name)
	}
	return strings.Join(out, ", ")
}

func selectRows(db *gorm.DB, table string, columns []column) (*sql.Rows, error) {
	return db.Raw("SELECT " + quoted(db, columns) + " FROM " + db.Statement.Quote(table)).Rows()
}

// destinations are what to scan a row with these columns into, for encode.
func destinations(columns []column) []any {
	out := make([]any, len(columns))
	for i, c := range columns {
		switch c.kind {
		case kindInt:
			out[i] = &sql.NullInt64{}
		case kindFloat:
			out[i] = &sql.NullFloat64{}
		case kindBool:
			out[i] = &sql.NullBool{}
		case kindTime:
			out[i] = &sql.NullTime{}
		case kindBlob:
			out[i] = &[]byte{}
		default:
			out[i] = &sql.NullString{}
		}
	}
	return out
}

// rawText is text JSON would change because it is not UTF-8.
type rawText struct {
	Base64 string `json:"base64"`
}

// encode returns what to write as JSON for a scanned value.
func encode(k kind, scanned any) (any, error) {
	switch v := scanned.(type) {
	case *[]byte:
		if *v == nil {
			return nil, nil
		}
		return *v, nil
	case *sql.NullTime:
		if !v.Valid {
			return nil, nil
		}
		at := v.Time
		// Old dates, "never" among them, have offsets with seconds in most time
		// zones, which the format cannot hold.
		if _, offset := at.Zone(); offset%60 != 0 {
			at = at.UTC()
		}
		return at.Format(time.RFC3339Nano), nil
	case *sql.NullString:
		if v.Valid && !utf8.ValidString(v.String) {
			return rawText{base64.StdEncoding.EncodeToString([]byte(v.String))}, nil
		}
		return v.Value()
	case *sql.NullInt64:
		return v.Value()
	case *sql.NullFloat64:
		return v.Value()
	case *sql.NullBool:
		return v.Value()
	}
	return nil, fmt.Errorf("unknown kind %d", k)
}

// decode returns the value to store for one written by encode.
func decode(k kind, raw json.RawMessage) (any, error) {
	if string(raw) == "null" {
		return nil, nil
	}
	switch k {
	case kindInt:
		return decodeAs[int64](raw)
	case kindFloat:
		return decodeAs[float64](raw)
	case kindBool:
		return decodeAs[bool](raw)
	case kindTime:
		return decodeAs[time.Time](raw)
	case kindBlob:
		return decodeAs[[]byte](raw)
	}
	if raw[0] == '{' {
		text, err := decodeAs[rawText](raw)
		if err != nil {
			return nil, err
		}
		b, err := base64.StdEncoding.DecodeString(text.(rawText).Base64)
		return string(b), err
	}
	return decodeAs[string](raw)
}

func decodeAs[T any](raw json.RawMessage) (any, error) {
	var v T
	err := json.Unmarshal(raw, &v)
	return v, err
}
