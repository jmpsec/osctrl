package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/viper"
	"github.com/urfave/cli/v3"

	"github.com/jmpsec/osctrl/pkg/backup"
	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/config"
)

// backupDatabase writes the database to a file, or to stdout for "-". Everything
// else it says goes to stderr.
func backupDatabase(ctx context.Context, cmd *cli.Command) error {
	path, info := cmd.String("file"), cmd.Root().ErrWriter
	if path == "" {
		return errors.New("--file is required (- for standard output)")
	}
	s3, err := carvesFor(cmd)
	if err != nil {
		return err
	}
	opts := backup.Options{Carves: s3, Version: buildVersion, SkipLogs: cmd.Bool("skip-logs"), Progress: showProgress(info)}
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
	s3, err := carvesFor(cmd)
	if err != nil {
		return err
	}
	dryRun := cmd.Bool("dry-run")
	m, err := backup.Restore(ctx, db.Conn, f, backup.RestoreOptions{
		Carves: s3, SkipCarves: cmd.Bool("skip-carves"), DryRun: dryRun, Progress: showProgress(cmd.Root().ErrWriter),
	})
	if err != nil {
		return err
	}
	describeBackup(out, m)
	if dryRun {
		fmt.Fprintln(out, "✅ the backup is complete and can be restored into this database. Nothing was changed")
		return nil
	}
	if !silentFlag {
		fmt.Fprintln(out, "✅ database restored. The services can start now")
	}
	return nil
}

func carvesFor(cmd *cli.Command) (*carves.CarverS3, error) {
	if cmd.Bool("skip-carves") {
		return nil, nil
	}
	return s3Carver()
}

// s3Carver returns the S3 carver of the services, or nil if they use another:
// from the configuration file, or from their environment variables if the file
// has no carver section.
func s3Carver() (*carves.CarverS3, error) {
	cfg := config.YAMLConfigurationCarver{Type: os.Getenv("CARVER_TYPE"), S3: &config.S3Carver{
		Bucket: os.Getenv("CARVER_S3_BUCKET"), Region: os.Getenv("CARVER_S3_REGION"),
		AccessKey: os.Getenv("CARVER_S3_KEY_ID"), SecretAccessKey: os.Getenv("CARVER_S3_SECRET"),
	}}
	if dbConfigFile != "" {
		file := viper.New()
		file.SetConfigFile(dbConfigFile)
		file.SetConfigType(config.YAMLConfigType)
		if err := file.ReadInConfig(); err != nil {
			return nil, err
		}
		if section := file.Sub("carver"); section != nil {
			cfg = config.YAMLConfigurationCarver{}
			if err := section.Unmarshal(&cfg); err != nil {
				return nil, fmt.Errorf("read the carver configuration: %w", err)
			}
		}
	}
	return carves.S3FromConfig(&cfg)
}

func showProgress(w io.Writer) func(string, int64) {
	return func(table string, rows int64) {
		if !silentFlag {
			fmt.Fprintf(w, "%s: %d\n", table, rows)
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
		if m.CarveFiles != nil && m.CarveFiles.Files > 0 {
			fmt.Fprintf(w, "%d files of carves that were in S3, %.1f MB\n", m.CarveFiles.Files, float64(m.CarveFiles.Bytes)/1e6)
		}
		if len(m.Skipped) > 0 {
			fmt.Fprintf(w, "Without the rows of %s\n", strings.Join(m.Skipped, ", "))
		}
	}
	for _, warning := range m.Warnings {
		fmt.Fprintf(w, "⚠️  %s\n", warning)
	}
}
