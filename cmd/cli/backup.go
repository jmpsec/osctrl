package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/jmpsec/osctrl/pkg/backup"
)

// backupDatabase writes the database to a file, or to stdout for "-". Everything
// else it says goes to stderr.
func backupDatabase(ctx context.Context, cmd *cli.Command) error {
	path, info := cmd.String("file"), cmd.Root().ErrWriter
	if path == "" {
		return errors.New("--file is required (- for standard output)")
	}
	opts := backup.Options{Version: buildVersion, SkipLogs: cmd.Bool("skip-logs"), Progress: showProgress(info)}
	if path == "-" {
		m, err := backup.Write(ctx, db.Conn, cmd.Root().Writer, opts)
		if err != nil {
			return err
		}
		describeBackup(info, m)
		return nil
	}
	// It has every secret of osctrl, so nobody else can read it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	m, err := backup.Write(ctx, db.Conn, f, opts)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	describeBackup(info, m)
	if !silentFlag {
		fmt.Fprintf(info, "✅ backup written to %s. It holds every secret of osctrl: keep it somewhere safe\n", path)
	}
	return nil
}

func restoreDatabase(ctx context.Context, cmd *cli.Command) error {
	out := cmd.Root().Writer
	if cmd.String("file") == "" {
		return errors.New("--file is required")
	}
	f, err := os.Open(cmd.String("file"))
	if err != nil {
		return err
	}
	defer f.Close()
	if cmd.Bool("dry-run") {
		m, err := backup.Check(f)
		if err != nil {
			return err
		}
		describeBackup(out, m)
		if err := backup.CheckTarget(db.Conn.WithContext(ctx)); err != nil {
			return err
		}
		fmt.Fprintln(out, "✅ the backup is complete and can be restored into this database. Nothing was changed")
		return nil
	}
	m, err := backup.Restore(ctx, db.Conn, f, showProgress(cmd.Root().ErrWriter))
	if err != nil {
		return err
	}
	describeBackup(out, m)
	if !silentFlag {
		fmt.Fprintln(out, "✅ database restored. The services can start now")
	}
	return nil
}

func showProgress(w io.Writer) func(string, int64) {
	return func(table string, rows int64) {
		if !silentFlag {
			fmt.Fprintf(w, "%s: %d rows\n", table, rows)
		}
	}
}

// describeBackup shows what is in a backup, always with its warnings.
func describeBackup(w io.Writer, m *backup.Manifest) {
	if !silentFlag {
		var rows int64
		for _, t := range m.Tables {
			rows += t.Rows
		}
		fmt.Fprintf(w, "Backup of %s (%s), osctrl %s: %d rows in %d tables\n",
			m.CreatedAt.Local().Format("2006-01-02 15:04:05 MST"), m.Database, m.Version, rows, len(m.Tables))
		for _, e := range m.Environments {
			fmt.Fprintf(w, "Environment %s (%s)\n", e.Name, e.UUID)
		}
		if len(m.Skipped) > 0 {
			fmt.Fprintf(w, "Without the rows of %s\n", strings.Join(m.Skipped, ", "))
		}
	}
	for _, warning := range m.Warnings {
		fmt.Fprintf(w, "⚠️  %s\n", warning)
	}
}
