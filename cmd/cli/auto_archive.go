package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/urfave/cli/v3"
)

func autoArchive(ctx context.Context, cmd *cli.Command) error {
	envName, days, preview := cmd.String("name"), cmd.Int64("days"), cmd.Bool("preview")
	if envName == "" {
		return errors.New("environment name is required")
	}
	if preview && !cmd.IsSet("days") {
		return errors.New("preview needs days")
	}
	save := cmd.IsSet("days") && !preview
	if err := settings.ValidateAutoArchiveDays(days); err != nil {
		return err
	}
	var status nodes.AutoArchive
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		if save {
			before, err := envs.SetAutoArchiveDays(e.ID, days)
			if err != nil {
				return err
			}
			auditlogsmgr.EnvAction(getShellUsername(), fmt.Sprintf("auto_archive_days: %d -> %d", before, days), "CLI", e.ID)
		} else if !preview {
			if days, err = settingsmgr.AutoArchiveDays(e.ID); err != nil {
				return err
			}
		}
		if status, err = nodesmgr.AutoArchiveStatus(e.ID, days, settingsmgr.InactiveHours(e.ID)); err != nil {
			return err
		}
	} else if apiFlag {
		var err error
		switch {
		case save:
			status, err = osctrlAPI.SetAutoArchive(envName, days)
		case preview:
			status, err = osctrlAPI.PreviewAutoArchive(envName, days)
		default:
			status, err = osctrlAPI.GetAutoArchive(envName)
		}
		if err != nil {
			return err
		}
	}
	if formatFlag == jsonFormat {
		out, err := json.Marshal(status)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		fmt.Println(string(out))
		return nil
	}
	if save {
		if silentFlag {
			return nil
		}
		fmt.Print("✅ ")
	}
	if status.Days == 0 {
		fmt.Printf("Auto-archiving is off in environment %s\n", envName)
		return nil
	}
	verb := "are"
	if preview {
		verb = "would be"
	}
	fmt.Printf("Nodes of environment %s %s archived after %d days without a check-in (%d now)\n", envName, verb, status.Days, status.StaleNodes)
	if status.Paused {
		fmt.Println("Paused: no node of the environment checked in during the last day")
	}
	return nil
}
