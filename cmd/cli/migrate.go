package main

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"

	"github.com/jmpsec/osctrl/pkg/migrations"
	allmigrations "github.com/jmpsec/osctrl/pkg/migrations/all"
)

// runMigrations applies every registered migration, including feature tables
// that are disabled in the current service configuration. It is intended for
// bootstrap and maintenance use with --db.
func runMigrations(_ context.Context, cmd *cli.Command) error {
	if db == nil || db.Conn == nil {
		return fmt.Errorf("database is not initialized")
	}
	allmigrations.Register(nil)
	if cmd.Bool("down") {
		migration, err := migrations.Down(db.Conn)
		if err != nil {
			return err
		}
		if migration == nil {
			fmt.Println("No applied migrations")
			return nil
		}
		fmt.Printf("Reverted %s (%d)\n", migration.Name, migration.Version)
		return nil
	}
	if err := migrations.Run(db.Conn); err != nil {
		return err
	}
	fmt.Println("Migrations applied")
	return nil
}
