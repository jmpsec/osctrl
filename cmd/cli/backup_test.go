package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"

	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/backup"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/migrations"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
)

// useSQLite makes db a database in a new file.
func useSQLite(t *testing.T) {
	t.Helper()
	old := db
	m, err := backend.CreateDBManager(&config.YAMLConfigurationDB{
		Type: backend.DBTypeSQLite, FilePath: filepath.Join(t.TempDir(), "osctrl.db"), MaxIdleConns: 2, MaxOpenConns: 2,
	})
	require.NoError(t, err)
	db = m
	quietDBLogger()
	t.Cleanup(func() {
		if conn, err := m.Conn.DB(); err == nil {
			_ = conn.Close()
		}
		db = old
	})
}

// runBackupCommand runs backup or restore and returns stdout and stderr.
func runBackupCommand(t *testing.T, action cli.ActionFunc, args ...string) (string, string, error) {
	t.Helper()
	var out, info bytes.Buffer
	cmd := &cli.Command{
		Name: "x", Writer: &out, ErrWriter: &info, Action: action,
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "file"}, &cli.BoolFlag{Name: "skip-logs"}, &cli.BoolFlag{Name: "dry-run"}, &cli.BoolFlag{Name: "skip-carves"},
		},
	}
	err := cmd.Run(context.Background(), append([]string{"x"}, args...))
	return out.String(), info.String(), err
}

func TestBackupAndRestoreCommands(t *testing.T) {
	useSQLite(t)
	allmigrations.Register(nil)
	require.NoError(t, migrations.Run(db.Conn))
	require.NoError(t, db.Conn.Create(&environments.TLSEnvironment{UUID: "u1", Name: "dev", Secret: "enroll-secret"}).Error)
	dir := t.TempDir()
	file := filepath.Join(dir, "osctrl.backup")

	out, info, err := runBackupCommand(t, backupDatabase, "--file", file)
	require.NoError(t, err)
	require.NotContains(t, out+info, "enroll-secret")
	stat, err := os.Stat(file)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), stat.Mode().Perm())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	// An existing file is never replaced.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mine"), []byte("mine"), 0o600))
	_, _, err = runBackupCommand(t, backupDatabase, "--file", filepath.Join(dir, "mine"))
	require.ErrorIs(t, err, os.ErrExist)
	kept, err := os.ReadFile(filepath.Join(dir, "mine"))
	require.NoError(t, err)
	require.Equal(t, "mine", string(kept))

	// To standard output goes the backup and nothing else.
	piped, _, err := runBackupCommand(t, backupDatabase, "--file", "-", "--skip-logs")
	require.NoError(t, err)
	m, err := backup.Check(bytes.NewReader([]byte(piped)))
	require.NoError(t, err)
	require.Len(t, m.Skipped, 3)

	_, _, err = runBackupCommand(t, restoreDatabase, "--file", file)
	require.ErrorContains(t, err, "already has osctrl data")

	useSQLite(t)
	out, _, err = runBackupCommand(t, restoreDatabase, "--file", file, "--dry-run")
	require.NoError(t, err)
	require.Contains(t, out, "Nothing was changed")
	require.Contains(t, out, "dev (u1)")
	require.False(t, db.Conn.Migrator().HasTable("tls_environments"))

	out, info, err = runBackupCommand(t, restoreDatabase, "--file", file)
	require.NoError(t, err)
	require.NotContains(t, out+info, "enroll-secret")
	require.Equal(t, 1, strings.Count(out, "dev (u1)"))
	var env environments.TLSEnvironment
	require.NoError(t, db.Conn.First(&env).Error)
	require.Equal(t, "enroll-secret", env.Secret)
}

func TestFailedBackupLeavesNoFile(t *testing.T) {
	useSQLite(t) // without tables
	dir := t.TempDir()
	_, _, err := runBackupCommand(t, backupDatabase, "--file", filepath.Join(dir, "osctrl.backup"))
	require.ErrorContains(t, err, "no osctrl tables")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)

	for _, action := range []cli.ActionFunc{backupDatabase, restoreDatabase} {
		_, _, err = runBackupCommand(t, action)
		require.ErrorContains(t, err, "--file is required")
	}
}

func TestS3CarverSettings(t *testing.T) {
	old := dbConfigFile
	t.Cleanup(func() { dbConfigFile = old })
	for _, name := range []string{"CARVER_TYPE", "CARVER_S3_BUCKET", "CARVER_S3_REGION", "CARVER_S3_KEY_ID", "CARVER_S3_SECRET"} {
		t.Setenv(name, "")
	}
	dbConfigFile = ""
	s3, err := s3Carver()
	require.NoError(t, err)
	require.Nil(t, s3)

	t.Setenv("CARVER_TYPE", "s3")
	_, err = s3Carver()
	require.ErrorContains(t, err, "bucket")
	t.Setenv("CARVER_S3_BUCKET", "from-env")
	t.Setenv("CARVER_S3_REGION", "eu-west-1")
	s3, err = s3Carver()
	require.NoError(t, err)
	require.Equal(t, "from-env", s3.S3Config.Bucket)

	file := func(text string) string {
		path := filepath.Join(t.TempDir(), "api.yml")
		require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
		return path
	}
	dbConfigFile = file("db:\n  type: sqlite\ncarver:\n  type: s3\n  s3:\n    bucket: from-file\n    region: us-east-1\n    accessKey: id\n    secretAccessKey: key\n")
	s3, err = s3Carver()
	require.NoError(t, err)
	require.Equal(t, config.S3Carver{Bucket: "from-file", Region: "us-east-1", AccessKey: "id", SecretAccessKey: "key"}, s3.S3Config)
	dbConfigFile = file("db:\n  type: sqlite\ncarver:\n  type: db\n")
	s3, err = s3Carver()
	require.NoError(t, err)
	require.Nil(t, s3)
	// A file with only the database, as for the CLI alone.
	dbConfigFile = file("db:\n  type: sqlite\n")
	s3, err = s3Carver()
	require.NoError(t, err)
	require.Equal(t, "from-env", s3.S3Config.Bucket)
}
