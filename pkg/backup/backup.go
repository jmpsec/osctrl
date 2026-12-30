// Package backup copies the osctrl database to one file and back.
//
// The file is a gzipped tar of JSON lines, one array per row, then the blocks of
// carves that are in S3, and a manifest at the end. It does not depend on the
// database it came from, so a backup of one supported database can be restored
// into another.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	neturl "net/url"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/config"
)

const (
	// formatVersion changes when an older osctrl could not read the file.
	formatVersion = 1
	manifestName  = "manifest.json"
	// carvePrefix starts the names of the blocks of carves that were in S3.
	carvePrefix = "carves/"
	// chunkBytes is about how much of a table goes in one entry of the file,
	// and so in memory.
	chunkBytes = 4 << 20
)

// logTables hold what the hosts sent, usually most of the database.
var logTables = []string{"osquery_query_data", "osquery_result_data", "osquery_status_data"}

// Manifest describes a backup.
type Manifest struct {
	Format       int           `json:"format"`
	Version      string        `json:"osctrl_version"`
	CreatedAt    time.Time     `json:"created_at"`
	Database     string        `json:"database"`
	Environments []Environment `json:"environments"`
	Migrations   []int64       `json:"migrations"`
	Skipped      []string      `json:"skipped_tables"`
	Warnings     []string      `json:"warnings"`
	Tables       []Table       `json:"tables"`
	CarveFiles   *CarveFiles   `json:"carve_files,omitempty"`
}

// Environment is an environment in a backup.
type Environment struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
}

// Table is a table in a backup. SHA256 is of all its rows as they are in the file.
type Table struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Rows    int64    `json:"rows"`
	SHA256  string   `json:"sha256"`
}

// CarveFiles are the blocks of carves in S3 that a backup has. SHA256 is of
// their names and contents.
type CarveFiles struct {
	Files  int64  `json:"files"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Options of Write. Without Carves, the files of carves in S3 are left out.
// Progress, if set, is called after each table with rows.
type Options struct {
	Version  string
	SkipLogs bool
	Carves   *carves.CarverS3
	Progress func(table string, rows int64)
}

// Write copies the database to out, all as of one moment. The services can keep
// running, though on SQLite their writes wait for it.
func Write(ctx context.Context, db *gorm.DB, out io.Writer, opts Options) (*Manifest, error) {
	tables, err := layout()
	if err != nil {
		return nil, err
	}
	m := &Manifest{
		Format: formatVersion, Version: opts.Version, CreatedAt: time.Now().UTC(), Database: db.Name(),
		Environments: []Environment{}, Migrations: []int64{}, Skipped: []string{}, Warnings: []string{},
	}
	gz, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	w := tar.NewWriter(gz)

	tx := db.WithContext(ctx).Begin(&sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if tx.Error != nil {
		return nil, fmt.Errorf("start reading: %w", tx.Error)
	}
	defer tx.Rollback()
	exists, err := existing(tx, tables)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(exists, "tls_environments") {
		return nil, fmt.Errorf("no osctrl tables in this database")
	}
	if err := tx.Table("tls_environments").Where("deleted_at IS NULL").Select("name, uuid").Order("id").Scan(&m.Environments).Error; err != nil {
		return nil, fmt.Errorf("read environments: %w", err)
	}
	if slices.Contains(exists, ledgerTable) {
		if err := tx.Table(ledgerTable).Order("version").Pluck("version", &m.Migrations).Error; err != nil {
			return nil, fmt.Errorf("read migrations: %w", err)
		}
	}
	for _, name := range exists {
		if opts.SkipLogs && slices.Contains(logTables, name) {
			m.Skipped = append(m.Skipped, name)
			continue
		}
		columns, unknown, err := presentColumns(tx, name, tables[name])
		if err != nil {
			return nil, err
		}
		for _, c := range unknown {
			m.Warnings = append(m.Warnings, fmt.Sprintf("column %s.%s is not in the backup: this version of osctrl does not use it", name, c))
		}
		table, err := writeTable(tx, w, name, columns)
		if err != nil {
			return nil, fmt.Errorf("back up %s: %w", name, err)
		}
		m.Tables = append(m.Tables, table)
		if opts.Progress != nil && table.Rows > 0 {
			opts.Progress(name, table.Rows)
		}
	}
	if slices.Contains(exists, "carved_blocks") {
		if err := writeCarves(ctx, tx, w, m, opts); err != nil {
			return nil, err
		}
	}

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeEntry(w, manifestName, raw); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return m, gz.Close()
}

// writeCarves copies the blocks that are in S3. The files joined from them for
// download are left out, since osctrl makes them again.
func writeCarves(ctx context.Context, tx *gorm.DB, w *tar.Writer, m *Manifest, opts Options) error {
	blocks := tx.Table("carved_blocks").Where("carver = ?", config.CarverS3).Session(&gorm.Session{})
	if opts.Carves == nil {
		var inS3 int64
		if err := blocks.Distinct("session_id").Count(&inS3).Error; err != nil {
			return fmt.Errorf("count carves in S3: %w", err)
		}
		if inS3 > 0 {
			m.Warnings = append(m.Warnings, fmt.Sprintf("the files of %d carves are in S3 and not in the backup", inS3))
		}
		return nil
	}
	var urls []string
	if err := blocks.Distinct("data").Order("data").Pluck("data", &urls).Error; err != nil {
		return fmt.Errorf("list carves in S3: %w", err)
	}
	// Everything is read from the database: do not hold it while downloading.
	tx.Rollback()
	files := &CarveFiles{}
	sum := sha256.New()
	var missing []string
	// ponytail: one at a time; download several at once if it is ever too slow.
	for _, url := range urls {
		data, err := opts.Carves.ReadURL(ctx, url)
		if errors.Is(err, carves.ErrObjectNotFound) {
			missing = append(missing, url)
			continue
		}
		if err != nil {
			return fmt.Errorf("back up carves: %w", err)
		}
		_, key, _ := carves.SplitS3URL(url)
		name := carvePrefix + neturl.PathEscape(key)
		if err := writeEntry(w, name, data); err != nil {
			return err
		}
		files.Files++
		files.Bytes += int64(len(data))
		sum.Write([]byte(name))
		sum.Write(data)
	}
	files.SHA256 = hex.EncodeToString(sum.Sum(nil))
	m.CarveFiles = files
	if len(missing) > 0 {
		m.Warnings = append(m.Warnings, fmt.Sprintf("%d files of carves are missing in S3, the first is %s", len(missing), missing[0]))
	}
	if opts.Progress != nil && files.Files > 0 {
		opts.Progress("files of carves in S3", files.Files)
	}
	return nil
}

func writeEntry(w *tar.Writer, name string, data []byte) error {
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func writeTable(tx *gorm.DB, w *tar.Writer, name string, columns []column) (Table, error) {
	table := Table{Name: name, Columns: names(columns)}
	rows, err := selectRows(tx, name, columns)
	if err != nil {
		return table, err
	}
	defer rows.Close()
	sum := sha256.New()
	var chunk bytes.Buffer
	lines := json.NewEncoder(&chunk) // ends each with a newline
	entries := 0
	flush := func() error {
		if chunk.Len() == 0 {
			return nil
		}
		entries++
		sum.Write(chunk.Bytes())
		err := writeEntry(w, fmt.Sprintf("tables/%s/%06d.jsonl", name, entries), chunk.Bytes())
		chunk.Reset()
		return err
	}
	dest := destinations(columns)
	line := make([]any, len(columns))
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return table, err
		}
		for i, c := range columns {
			if line[i], err = encode(c.kind, dest[i]); err != nil {
				return table, fmt.Errorf("column %s: %w", c.name, err)
			}
		}
		if err := lines.Encode(line); err != nil {
			return table, err
		}
		table.Rows++
		if chunk.Len() >= chunkBytes {
			if err := flush(); err != nil {
				return table, err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return table, err
	}
	if err := flush(); err != nil {
		return table, err
	}
	table.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return table, nil
}

// Check reads a whole backup and says what is in it. It fails if anything is
// missing, damaged, or from an osctrl newer than this one.
func Check(r io.Reader) (*Manifest, error) {
	type found struct {
		rows int64
		sum  hash.Hash
	}
	tables := map[string]*found{}
	files, sum := CarveFiles{}, sha256.New()
	var m *Manifest
	err := readEntries(r, func(name string, data io.Reader) error {
		if m != nil {
			return fmt.Errorf("the backup is damaged: %s comes after its end", name)
		}
		if name == manifestName {
			m = &Manifest{}
			if err := json.NewDecoder(data).Decode(m); err != nil {
				return fmt.Errorf("the backup is damaged: read its manifest: %w", err)
			}
			return nil
		}
		if strings.HasPrefix(name, carvePrefix) {
			sum.Write([]byte(name))
			n, err := io.Copy(sum, data)
			if err != nil {
				return damaged(err)
			}
			files.Files++
			files.Bytes += n
			return nil
		}
		table := tableOf(name)
		if tables[table] == nil {
			tables[table] = &found{sum: sha256.New()}
		}
		lines := &lineCounter{}
		if _, err := io.Copy(io.MultiWriter(tables[table].sum, lines), data); err != nil {
			return damaged(err)
		}
		tables[table].rows += lines.n
		return nil
	})
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("the backup is incomplete: it has no manifest")
	}
	if err := supported(m); err != nil {
		return nil, err
	}
	for _, table := range m.Tables {
		got := tables[table.Name]
		if got == nil {
			got = &found{sum: sha256.New()}
		}
		if got.rows != table.Rows || hex.EncodeToString(got.sum.Sum(nil)) != table.SHA256 {
			return nil, fmt.Errorf("the backup is damaged: the rows of %s are not those it was made with", table.Name)
		}
		delete(tables, table.Name)
	}
	if len(tables) > 0 {
		return nil, fmt.Errorf("the backup is damaged: it has rows of tables missing from its manifest: %v", slices.Sorted(maps.Keys(tables)))
	}
	want := CarveFiles{SHA256: hex.EncodeToString(sha256.New().Sum(nil))}
	if m.CarveFiles != nil {
		want = *m.CarveFiles
	}
	files.SHA256 = hex.EncodeToString(sum.Sum(nil))
	if files != want {
		return nil, errors.New("the backup is damaged: the files of carves are not those it was made with")
	}
	return m, nil
}

type lineCounter struct{ n int64 }

func (c *lineCounter) Write(p []byte) (int, error) {
	c.n += int64(bytes.Count(p, []byte{'\n'}))
	return len(p), nil
}

func damaged(err error) error { return fmt.Errorf("the backup is damaged: %w", err) }

// readEntries calls fn for each entry of a backup.
func readEntries(r io.Reader, fn func(name string, data io.Reader) error) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("not an osctrl backup: %w", err)
	}
	entries := tar.NewReader(gz)
	for {
		h, err := entries.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return damaged(err)
		}
		if err := fn(h.Name, entries); err != nil {
			return err
		}
	}
	// The checksum of the compressed file comes after the last entry.
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return damaged(err)
	}
	return nil
}
