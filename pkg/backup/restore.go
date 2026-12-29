package backup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gorm.io/gorm"

	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/migrations"
)

// maxValues bounds the values of one INSERT. PostgreSQL and MySQL take 65535,
// SQLite 32766.
const maxValues = 30000

// supported fails for a backup this version of osctrl cannot restore in full.
func supported(m *Manifest) error {
	newer := func(what string) error {
		return fmt.Errorf("the backup is from a newer osctrl (%s): %s; restore it with that version", m.Version, what)
	}
	if m.Format != formatVersion {
		return newer(fmt.Sprintf("its format is %d, this one reads %d", m.Format, formatVersion))
	}
	tables, err := layout()
	if err != nil {
		return err
	}
	for _, table := range m.Tables {
		known := names(tables[table.Name])
		if len(known) == 0 {
			return newer(fmt.Sprintf("unknown table %q", table.Name))
		}
		for _, c := range table.Columns {
			if !slices.Contains(known, c) {
				return newer(fmt.Sprintf("unknown column %q in %s", c, table.Name))
			}
		}
	}
	for _, version := range m.Migrations {
		if !slices.ContainsFunc(migrations.Registered(), func(r migrations.Migration) bool { return r.Version == version }) {
			return newer(fmt.Sprintf("unknown migration %d", version))
		}
	}
	return nil
}

// CheckTarget fails if the database already has osctrl data.
func CheckTarget(db *gorm.DB) error {
	tables, err := layout()
	if err != nil {
		return err
	}
	exists, err := existing(db, tables)
	if err != nil {
		return err
	}
	var used []string
	for _, name := range exists {
		if name == ledgerTable {
			continue
		}
		rows, err := countRows(db.Table(name).Select("1").Limit(1))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if rows > 0 {
			used = append(used, name)
		}
	}
	if len(used) > 0 {
		return fmt.Errorf("the database already has osctrl data (in %s): restore into an empty one, before starting the services", strings.Join(used, ", "))
	}
	return nil
}

func countRows(query *gorm.DB) (int, error) {
	var found []int
	err := query.Scan(&found).Error
	return len(found), err
}

// Restore puts a backup into a database without osctrl data. It checks the whole
// file before writing. The rows go in together: if it fails, none stay, and it
// can run again. progress, if set, is called after each table with
// rows.
func Restore(ctx context.Context, db *gorm.DB, file io.ReadSeeker, progress func(table string, rows int64)) (*Manifest, error) {
	m, err := Check(file)
	if err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	db = db.WithContext(ctx)
	if err := CheckTarget(db); err != nil {
		return nil, err
	}
	// Creates the tables.
	if err := migrations.Run(db); err != nil {
		return nil, err
	}
	if err := db.Transaction(func(tx *gorm.DB) error { return load(tx, m, file, progress) }); err != nil {
		return nil, err
	}
	// The backup brought its own list of applied migrations, so those added
	// since then run on its rows now.
	return m, migrations.Run(db)
}

func load(tx *gorm.DB, m *Manifest, file io.Reader, progress func(string, int64)) error {
	tables, err := layout()
	if err != nil {
		return err
	}
	if err := tx.Exec("DELETE FROM " + ledgerTable).Error; err != nil {
		return err
	}
	columns := map[string][]column{}
	rowsOf, left := map[string]int64{}, map[string]int64{}
	for _, table := range m.Tables {
		rowsOf[table.Name], left[table.Name] = table.Rows, table.Rows
		for _, name := range table.Columns {
			i := slices.IndexFunc(tables[table.Name], func(c column) bool { return c.name == name })
			columns[table.Name] = append(columns[table.Name], tables[table.Name][i])
		}
	}
	err = readEntries(file, func(name string, data io.Reader) error {
		if name == manifestName {
			return nil
		}
		table := tableOf(name)
		rows, err := loadRows(tx, table, columns[table], data)
		if err != nil {
			return fmt.Errorf("restore %s: %w", table, err)
		}
		if left[table] -= rows; left[table] == 0 && progress != nil {
			progress(table, rowsOf[table])
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, table := range m.Tables {
		var rows int64
		if err := tx.Table(table.Name).Count(&rows).Error; err != nil {
			return fmt.Errorf("count %s: %w", table.Name, err)
		}
		if rows != table.Rows {
			return fmt.Errorf("%s has %d rows after the restore, not the %d in the backup", table.Name, rows, table.Rows)
		}
	}
	return advanceSequences(tx, m)
}

// tableOf returns the table of an entry named tables/<table>/<number>.jsonl.
func tableOf(entry string) string {
	table, _, _ := strings.Cut(strings.TrimPrefix(entry, "tables/"), "/")
	return table
}

// loadRows inserts the rows of one entry and returns how many it had.
func loadRows(tx *gorm.DB, table string, columns []column, data io.Reader) (int64, error) {
	insert := "INSERT INTO " + tx.Statement.Quote(table) + " (" + quoted(tx, columns) + ") VALUES "
	placeholders := "(" + strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",") + ")"
	var values []any
	var loaded int64
	flush := func() error {
		if len(values) == 0 {
			return nil
		}
		rows := len(values) / len(columns)
		err := tx.Exec(insert+strings.TrimSuffix(strings.Repeat(placeholders+",", rows), ","), values...).Error
		values = values[:0]
		return err
	}
	lines := bufio.NewReader(data)
	for {
		line, err := lines.ReadBytes('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return loaded, flush()
		}
		if err != nil {
			return loaded, damaged(err)
		}
		var row []json.RawMessage
		if err := json.Unmarshal(line, &row); err != nil {
			return loaded, damaged(err)
		}
		if len(row) != len(columns) {
			return loaded, damaged(fmt.Errorf("a row has %d values for %d columns", len(row), len(columns)))
		}
		for i, raw := range row {
			v, err := decode(columns[i].kind, raw)
			if err != nil {
				return loaded, damaged(fmt.Errorf("column %s: %w", columns[i].name, err))
			}
			values = append(values, v)
		}
		loaded++
		if len(values)+len(columns) > maxValues {
			if err := flush(); err != nil {
				return loaded, err
			}
		}
	}
}

// advanceSequences makes PostgreSQL number new rows after the restored ones, as
// MySQL and SQLite do by themselves.
//
// ponytail: ids of rows deleted from the end of a table are used again; keep the
// sequences in the backup if leftovers of deleted rows ever cause trouble.
func advanceSequences(tx *gorm.DB, m *Manifest) error {
	if tx.Name() != backend.DBTypePostgres {
		return nil
	}
	for _, table := range m.Tables {
		var numbered []string
		if err := tx.Raw("SELECT column_name FROM information_schema.columns WHERE table_schema = CURRENT_SCHEMA() AND table_name = ? AND column_default LIKE 'nextval(%'", table.Name).
			Scan(&numbered).Error; err != nil {
			return fmt.Errorf("read the sequences of %s: %w", table.Name, err)
		}
		for _, c := range numbered {
			name, from := tx.Statement.Quote(c), tx.Statement.Quote(table.Name)
			if err := tx.Exec("SELECT setval(pg_get_serial_sequence(?, ?), MAX("+name+")) FROM "+from+" HAVING MAX("+name+") > 0", from, c).Error; err != nil {
				return fmt.Errorf("advance the sequence of %s: %w", table.Name, err)
			}
		}
	}
	return nil
}
