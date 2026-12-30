package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/migrations"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
	"github.com/jmpsec/osctrl/pkg/nodes"
)

// engines are the databases to test: SQLite, and the servers in
// OSCTRL_TEST_POSTGRES_DSN and OSCTRL_TEST_MYSQL_DSN when they are set.
func engines() []string {
	out := []string{backend.DBTypeSQLite}
	for _, e := range []string{backend.DBTypePostgres, backend.DBTypeMySQL} {
		if dsnOf(e) != "" {
			out = append(out, e)
		}
	}
	return out
}

func dsnOf(engine string) string { return os.Getenv("OSCTRL_TEST_" + strings.ToUpper(engine) + "_DSN") }

func open(t *testing.T, cfg config.YAMLConfigurationDB) *gorm.DB {
	t.Helper()
	cfg.MaxIdleConns, cfg.MaxOpenConns = 5, 5
	m, err := backend.CreateDBManager(&cfg)
	require.NoError(t, err)
	m.Conn.Logger = logger.Discard
	t.Cleanup(func() {
		if conn, err := m.Conn.DB(); err == nil {
			_ = conn.Close()
		}
	})
	return m.Conn
}

// emptyDB opens a new database on engine, connected as the services do.
func emptyDB(t *testing.T, engine string) *gorm.DB {
	t.Helper()
	cfg := config.YAMLConfigurationDB{Type: engine}
	switch engine {
	case backend.DBTypeSQLite:
		cfg.FilePath = filepath.Join(t.TempDir(), "osctrl.db")
		return open(t, cfg)
	case backend.DBTypePostgres:
		c := map[string]string{}
		for _, option := range strings.Fields(dsnOf(engine)) {
			key, value, _ := strings.Cut(option, "=")
			c[key] = value
		}
		_, err := fmt.Sscan(c["port"], &cfg.Port)
		require.NoError(t, err)
		cfg.Host, cfg.Username, cfg.Password, cfg.Name, cfg.SSLMode = c["host"], c["user"], c["password"], c["dbname"], c["sslmode"]
	case backend.DBTypeMySQL:
		c, err := mysqldriver.ParseDSN(dsnOf(engine))
		require.NoError(t, err)
		host, port, _ := strings.Cut(c.Addr, ":")
		_, err = fmt.Sscan(port, &cfg.Port)
		require.NoError(t, err)
		cfg.Host, cfg.Username, cfg.Password, cfg.Name = host, c.User, c.Passwd, c.DBName
	}
	admin := open(t, cfg)
	cfg.Name = fmt.Sprintf("backup_t%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec("CREATE DATABASE "+cfg.Name).Error)
	t.Cleanup(func() { require.NoError(t, admin.Exec("DROP DATABASE "+cfg.Name).Error) })
	return open(t, cfg)
}

func migratedDB(t *testing.T, engine string) *gorm.DB {
	t.Helper()
	db := emptyDB(t, engine)
	allmigrations.Register(nil)
	require.NoError(t, migrations.Run(db))
	return db
}

const rowsPerTable = 3

// fill puts rows in every table the migrations create.
func fill(t *testing.T, db *gorm.DB) {
	t.Helper()
	tables, err := layout()
	require.NoError(t, err)
	require.Greater(t, len(tables), 90)
	for name, columns := range tables {
		if name == ledgerTable {
			continue
		}
		types, err := db.Migrator().ColumnTypes(name)
		require.NoError(t, err)
		optional := map[string]bool{}
		for _, c := range types {
			null, _ := c.Nullable()
			key, _ := c.PrimaryKey()
			optional[c.Name()] = null && !key
		}
		for i := range rowsPerTable {
			row := map[string]any{}
			for n, c := range columns {
				row[c.name] = sample(c, i, n)
				if i == 2 && optional[c.name] && c.kind != kindInt {
					row[c.name] = nil
				}
			}
			require.NoError(t, db.Table(name).Create(row).Error, name)
		}
	}
}

func sample(c column, i, n int) any {
	// Two rows start from the first ids, one leaves a gap.
	id := []int{1, 2, 40}[i]
	switch c.kind {
	case kindInt:
		return id
	case kindBool:
		return (i+n)%2 == 0
	case kindFloat:
		return float64(id) + 0.5
	case kindBlob:
		return [][]byte{{0, 255, 10, 34}, bytes.Repeat([]byte{1, 2, 0}, 1000), []byte("text")}[i]
	case kindTime:
		if i == 1 && !strings.HasSuffix(c.name, "deleted_at") {
			return time.Time{} // how osctrl stores "never"
		}
		return time.Date(2026, 3, 29, 1, 30, n, 123000000, time.FixedZone("", 5*3600+1800))
	}
	return []string{"", "é\"\\", "<&>\n\t"}[i] + fmt.Sprint(id)
}

// dump reads every table as text, with the same instants for the same times.
func dump(t *testing.T, db *gorm.DB) map[string][]string {
	t.Helper()
	tables, err := layout()
	require.NoError(t, err)
	out := map[string][]string{}
	for name, columns := range tables {
		if name == ledgerTable {
			continue // its times are those of the restore for later migrations
		}
		rows, err := selectRows(db, name, columns)
		require.NoError(t, err, name)
		for rows.Next() {
			dest := destinations(columns)
			require.NoError(t, rows.Scan(dest...), name)
			var line []string
			for i, d := range dest {
				v, err := encode(columns[i].kind, d)
				require.NoError(t, err)
				if at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(v)); err == nil {
					v = at.UTC().Format(time.RFC3339Nano)
				}
				line = append(line, fmt.Sprintf("%s=%v", columns[i].name, v))
			}
			out[name] = append(out[name], strings.Join(line, "|"))
		}
		require.NoError(t, rows.Err())
		slices.Sort(out[name])
	}
	return out
}

func write(t *testing.T, db *gorm.DB, opts Options) ([]byte, *Manifest) {
	t.Helper()
	var buf bytes.Buffer
	m, err := Write(context.Background(), db, &buf, opts)
	require.NoError(t, err)
	return buf.Bytes(), m
}

func restore(db *gorm.DB, file []byte) error {
	_, err := Restore(context.Background(), db, bytes.NewReader(file), RestoreOptions{})
	return err
}

func count(t *testing.T, db *gorm.DB, table string) int64 {
	t.Helper()
	if !db.Migrator().HasTable(table) {
		return 0
	}
	var n int64
	require.NoError(t, db.Table(table).Count(&n).Error)
	return n
}

func TestRestoreGivesBackEveryTable(t *testing.T) {
	for _, from := range engines() {
		source := migratedDB(t, from)
		fill(t, source)
		file, manifest := write(t, source, Options{Version: "1.2.3"})
		require.Equal(t, "1.2.3", manifest.Version)
		require.Equal(t, from, manifest.Database)
		want := dump(t, source)
		for _, to := range engines() {
			t.Run(from+" to "+to, func(t *testing.T) {
				target := emptyDB(t, to)
				require.NoError(t, restore(target, file))
				got := dump(t, target)
				require.Len(t, got, len(want))
				for name := range want {
					require.Len(t, want[name], rowsPerTable, name)
					require.Equal(t, want[name], got[name], name)
				}
				// New rows get ids of their own.
				require.NoError(t, target.Create(&nodes.OsqueryNode{UUID: "NEW"}).Error)
				require.NoError(t, target.Create(&environments.TLSEnvironment{UUID: "new", Name: "new"}).Error)
				require.EqualValues(t, rowsPerTable+1, count(t, target, "osquery_nodes"))
				var env environments.TLSEnvironment
				require.NoError(t, target.Where("uuid = ?", "new").First(&env).Error)
				require.Greater(t, env.ID, uint(40))
				// The services find nothing left to migrate.
				require.EqualValues(t, len(migrations.Registered()), count(t, target, ledgerTable))
			})
		}
	}
}

// Text that is not UTF-8 can only be in SQLite.
func TestTextThatIsNotUTF8(t *testing.T) {
	source, target := migratedDB(t, "sqlite"), emptyDB(t, "sqlite")
	require.NoError(t, source.Create(&nodes.OsqueryNode{UUID: "A", Hostname: "caf\xe9"}).Error)
	file, _ := write(t, source, Options{})
	require.NoError(t, restore(target, file))
	var n nodes.OsqueryNode
	require.NoError(t, target.First(&n).Error)
	require.Equal(t, "caf\xe9", n.Hostname)
}

// A backup holds every change made before it started and none made after.
func TestBackupIsOfOneMoment(t *testing.T) {
	for _, engine := range engines() {
		if engine == backend.DBTypeSQLite {
			continue // writers wait for the backup
		}
		t.Run(engine, func(t *testing.T) {
			db := migratedDB(t, engine)
			fill(t, db)
			tables, err := layout()
			require.NoError(t, err)
			added := false
			_, manifest := write(t, db, Options{Progress: func(string, int64) {
				if added {
					return
				}
				added = true
				for name := range tables {
					if name == "osquery_nodes" || name == "vuln_kev" || name == "admin_tags" {
						require.NoError(t, db.Exec("DELETE FROM "+name).Error)
					}
				}
			}})
			require.True(t, added)
			for _, table := range manifest.Tables {
				if table.Name != ledgerTable {
					require.EqualValues(t, rowsPerTable, table.Rows, table.Name)
				}
			}
			require.Zero(t, count(t, db, "osquery_nodes"))
		})
	}
}

func TestManifest(t *testing.T) {
	db := migratedDB(t, "sqlite")
	require.NoError(t, db.Create(&environments.TLSEnvironment{UUID: "u1", Name: "dev", Secret: "enroll-secret"}).Error)
	require.NoError(t, db.Exec("INSERT INTO osquery_status_data (uuid) VALUES ('A')").Error)
	require.NoError(t, db.Exec("INSERT INTO carved_blocks (session_id, carver) VALUES ('s1','s3'),('s1','s3'),('s2','s3'),('s3','db')").Error)
	require.NoError(t, db.Exec("ALTER TABLE osquery_nodes ADD COLUMN from_long_ago text").Error)

	file, manifest := write(t, db, Options{SkipLogs: true})
	checked, err := Check(bytes.NewReader(file))
	require.NoError(t, err)
	require.Equal(t, manifest.Tables, checked.Tables)
	require.Equal(t, []Environment{{Name: "dev", UUID: "u1"}}, checked.Environments)
	require.Equal(t, []string{"osquery_query_data", "osquery_result_data", "osquery_status_data"}, checked.Skipped)
	require.WithinDuration(t, time.Now(), checked.CreatedAt, time.Minute)
	require.Len(t, checked.Warnings, 2)
	require.Contains(t, checked.Warnings[0], "osquery_nodes.from_long_ago")
	require.Contains(t, checked.Warnings[1], "2 carves")
	raw, err := json.Marshal(checked)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "enroll-secret")

	target := emptyDB(t, "sqlite")
	dry, err := Restore(context.Background(), target, bytes.NewReader(file), RestoreOptions{DryRun: true})
	require.NoError(t, err)
	require.Equal(t, checked, dry)
	require.False(t, target.Migrator().HasTable("tls_environments"))
	require.NoError(t, restore(target, file))
	require.Zero(t, count(t, target, "osquery_status_data"))
	require.EqualValues(t, 1, count(t, target, "tls_environments"))
}

func TestBackupNeedsAnOsctrlDatabase(t *testing.T) {
	_, err := Write(context.Background(), emptyDB(t, "sqlite"), io.Discard, Options{})
	require.ErrorContains(t, err, "no osctrl tables")
}

func TestRestoreLeavesADatabaseInUseAlone(t *testing.T) {
	source, target := migratedDB(t, "sqlite"), migratedDB(t, "sqlite")
	fill(t, source)
	require.NoError(t, target.Create(&environments.TLSEnvironment{UUID: "mine", Name: "mine"}).Error)
	file, _ := write(t, source, Options{})
	require.ErrorContains(t, restore(target, file), "tls_environments")
	_, err := Restore(context.Background(), target, bytes.NewReader(file), RestoreOptions{DryRun: true})
	require.ErrorContains(t, err, "tls_environments")
	require.EqualValues(t, 1, count(t, target, "tls_environments"))
	require.Zero(t, count(t, target, "osquery_nodes"))
}

// An older osctrl has fewer tables and columns.
func TestRestoreOfAnOlderBackup(t *testing.T) {
	source, target := migratedDB(t, "sqlite"), emptyDB(t, "sqlite")
	fill(t, source)
	require.NoError(t, source.Exec("ALTER TABLE tls_environments DROP COLUMN packs").Error)
	require.NoError(t, source.Exec("DROP TABLE node_views").Error)
	require.NoError(t, source.Exec("DELETE FROM schema_migrations WHERE name = 'node_views'").Error)
	file, _ := write(t, source, Options{})
	require.NoError(t, restore(target, file))
	require.EqualValues(t, rowsPerTable, count(t, target, "tls_environments"))
	require.True(t, target.Migrator().HasTable("node_views"))
	require.EqualValues(t, len(migrations.Registered()), count(t, target, ledgerTable))
}

func TestInterruptedRestoreCanRunAgain(t *testing.T) {
	source := migratedDB(t, "sqlite")
	fill(t, source)
	file, _ := write(t, source, Options{})
	for _, engine := range engines() {
		t.Run(engine, func(t *testing.T) {
			target := emptyDB(t, engine)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := 0
			_, err := Restore(ctx, target, bytes.NewReader(file), RestoreOptions{Progress: func(string, int64) {
				if done++; done == 40 { // of more than 90
					cancel()
				}
			}})
			require.ErrorIs(t, err, context.Canceled)
			require.NoError(t, checkTarget(target))
			require.NoError(t, restore(target, file))
			require.EqualValues(t, rowsPerTable, count(t, target, "osquery_nodes"))
		})
	}
}

type entry struct {
	name string
	data []byte
}

func unpack(t *testing.T, file []byte) []entry {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(file))
	require.NoError(t, err)
	var out []entry
	for r := tar.NewReader(gz); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		require.NoError(t, err)
		data, err := io.ReadAll(r)
		require.NoError(t, err)
		out = append(out, entry{h.Name, data})
	}
}

func pack(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	w := tar.NewWriter(gz)
	for _, e := range entries {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data))}))
		_, err := w.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestRestoreRefusesABadFile(t *testing.T) {
	source := migratedDB(t, "sqlite")
	fill(t, source)
	file, _ := write(t, source, Options{})
	entries := unpack(t, file)
	last := len(entries) - 1
	require.Equal(t, manifestName, entries[last].name)
	nodesAt := slices.IndexFunc(entries, func(e entry) bool { return strings.Contains(e.name, "/osquery_nodes/") })
	require.Positive(t, nodesAt)
	edit := func(change func(m *Manifest)) []byte {
		var m Manifest
		require.NoError(t, json.Unmarshal(entries[last].data, &m))
		change(&m)
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		return pack(t, append(slices.Clone(entries[:last]), entry{manifestName, raw}))
	}
	changed := slices.Clone(entries)
	changed[nodesAt].data = bytes.Replace(changed[nodesAt].data, []byte("40"), []byte("41"), 1)
	flipped := slices.Clone(file)
	flipped[len(flipped)/2] ^= 0xff

	for name, tc := range map[string]struct {
		file []byte
		want string
	}{
		"empty":           {nil, "not an osctrl backup"},
		"another file":    {[]byte("hello, this is not a backup"), "not an osctrl backup"},
		"cut short":       {file[:len(file)-100], "damaged"},
		"cut in half":     {file[:len(file)/2], "damaged"},
		"damaged":         {flipped, "damaged"},
		"no manifest":     {pack(t, entries[:last]), "incomplete"},
		"missing rows":    {pack(t, slices.Delete(slices.Clone(entries), nodesAt, nodesAt+1)), "osquery_nodes"},
		"changed rows":    {pack(t, changed), "osquery_nodes"},
		"extra rows":      {pack(t, append([]entry{{"tables/other/000001.jsonl", []byte("[1]\n")}}, entries...)), "other"},
		"after the end":   {pack(t, append(slices.Clone(entries), entries[nodesAt])), "damaged"},
		"newer format":    {edit(func(m *Manifest) { m.Format++ }), "newer"},
		"newer migration": {edit(func(m *Manifest) { m.Migrations = append(m.Migrations, 999999) }), "newer"},
		"newer column":    {edit(func(m *Manifest) { m.Tables[0].Columns[0] = "id) --" }), "newer"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Check(bytes.NewReader(tc.file))
			require.ErrorContains(t, err, tc.want)
			target := emptyDB(t, "sqlite")
			require.ErrorContains(t, restore(target, tc.file), tc.want)
			list, err := target.Migrator().GetTables()
			require.NoError(t, err)
			require.Empty(t, list, "nothing is written before the whole file is checked")
		})
	}
}
