package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/olekukonko/tablewriter"
	"github.com/urfave/cli/v3"
)

func listConfigVersions(ctx context.Context, cmd *cli.Command) error {
	envName := cmd.String("name")
	if envName == "" {
		return errors.New("environment name is required")
	}
	versions := []environments.ConfigVersion{}
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		if versions, err = envs.ConfigVersions(e.ID); err != nil {
			return err
		}
	} else if apiFlag {
		var err error
		if versions, err = osctrlAPI.ConfigVersions(envName); err != nil {
			return err
		}
	}
	header := []string{"ID", "Recorded", "User", "Changed", "Restored from"}
	data := make([][]string, 0, len(versions))
	for _, v := range versions {
		restored := ""
		if v.RestoredFrom != 0 {
			restored = strconv.FormatUint(uint64(v.RestoredFrom), 10)
		}
		data = append(data, []string{strconv.FormatUint(uint64(v.ID), 10), v.CreatedAt.String(), v.Username, v.Changed, restored})
	}
	switch formatFlag {
	case jsonFormat:
		jsonRaw, err := json.Marshal(versions)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		fmt.Println(string(jsonRaw))
	case csvFormat:
		if err := csv.NewWriter(os.Stdout).WriteAll(append([][]string{header}, data...)); err != nil {
			return fmt.Errorf("error writing csv - %w", err)
		}
	case prettyFormat:
		if len(versions) == 0 {
			fmt.Println("No configuration changes recorded yet")
			return nil
		}
		table := tablewriter.NewWriter(os.Stdout)
		table.Header(stringSliceToAnySlice(header)...)
		if err := table.Bulk(data); err != nil {
			return fmt.Errorf("error bulk table - %w", err)
		}
		return table.Render()
	}
	return nil
}

// configVersionArgs reads the environment and version flags.
func configVersionArgs(cmd *cli.Command) (string, uint, error) {
	envName, id := cmd.String("name"), cmd.Uint("id")
	if envName == "" {
		return "", 0, errors.New("environment name is required")
	}
	if id == 0 {
		return "", 0, errors.New("id is required")
	}
	return envName, id, nil
}

func showConfigVersion(ctx context.Context, cmd *cli.Command) error {
	envName, id, err := configVersionArgs(cmd)
	if err != nil {
		return err
	}
	var version environments.ConfigVersion
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		if version, err = envs.ConfigVersion(e.ID, id); err != nil {
			return fmt.Errorf("configuration version %d: %w", id, err)
		}
	} else if apiFlag {
		if version, err = osctrlAPI.ConfigVersion(envName, id); err != nil {
			return err
		}
	}
	conf, err := version.OsqueryConfig()
	if err != nil {
		return fmt.Errorf("error serializing configuration - %w", err)
	}
	fmt.Println(conf)
	return nil
}

func restoreConfigVersion(ctx context.Context, cmd *cli.Command) error {
	envName, id, err := configVersionArgs(cmd)
	if err != nil {
		return err
	}
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		if err := envs.RestoreConfigVersion(e.UUID, getShellUsername(), id); err != nil {
			return err
		}
		auditlogsmgr.ConfAction(getShellUsername(), environments.RestoreAuditLine(id, e.Name), "CLI", e.ID)
	} else if apiFlag {
		if err := osctrlAPI.RestoreConfigVersion(envName, id); err != nil {
			return err
		}
	}
	if !silentFlag {
		fmt.Printf("✅ configuration version %d restored in environment %s\n", id, envName)
	}
	return nil
}
