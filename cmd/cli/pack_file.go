package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/urfave/cli/v3"
)

func importPack(ctx context.Context, cmd *cli.Command) error {
	envName, pName, file := cmd.String("name"), cmd.String("pack"), cmd.String("file")
	if envName == "" {
		return errors.New("environment name is required")
	}
	if file == "" {
		return errors.New("pack file is required")
	}
	if pName == "" {
		pName = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	content, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := editEnvConfigSection(envName, environments.SectionPacks, func(c string) (string, error) {
		return environments.ImportPack(c, pName, content, cmd.Bool("replace"))
	}); err != nil {
		return err
	}
	fmt.Printf("✅ pack %s was imported successfully\n", pName)
	return nil
}

func exportPack(ctx context.Context, cmd *cli.Command) error {
	envName, pName := cmd.String("name"), cmd.String("pack")
	if envName == "" {
		return errors.New("environment name is required")
	}
	if pName == "" {
		return errors.New("pack name is required")
	}
	var packs string
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		packs = e.Packs
	} else if apiFlag {
		cnf, err := osctrlAPI.GetEnvConfig(envName)
		if err != nil {
			return err
		}
		packs = cnf.Packs
	}
	out, err := environments.ExportPack(packs, pName)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}
