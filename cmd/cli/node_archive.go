package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/olekukonko/tablewriter"
	"github.com/urfave/cli/v3"
)

func archiveNodes(ctx context.Context, cmd *cli.Command) error {
	env, preview := cmd.String("env"), cmd.Bool("preview")
	if env == "" {
		return errors.New("environment is required")
	}
	uuids := cmd.StringSlice("uuid")
	if file := cmd.String("file"); file != "" {
		content, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("error reading nodes - %w", err)
		}
		for line := range strings.Lines(string(content)) {
			if line = strings.TrimSpace(line); !strings.HasPrefix(line, "#") {
				uuids = append(uuids, line)
			}
		}
	}
	// Repeated nodes would otherwise be not found the second time, when they
	// land in another request.
	var wanted []string
	seen := map[string]bool{"": true}
	for _, uuid := range uuids {
		if uuid = strings.ToUpper(strings.TrimSpace(uuid)); !seen[uuid] {
			seen[uuid] = true
			wanted = append(wanted, uuid)
		}
	}
	if len(wanted) == 0 {
		return errors.New("no nodes: use --uuid or --file")
	}
	results := []nodes.ArchiveResult{}
	var failure error
	for chunk := range slices.Chunk(wanted, nodes.MaxArchiveNodes) {
		var some []nodes.ArchiveResult
		if some, failure = archiveNodesChunk(env, chunk, preview); failure != nil {
			break
		}
		results = append(results, some...)
	}
	// Earlier chunks are done even when a later one fails, so always report.
	if err := printArchiveResults(results, preview); err != nil {
		return err
	}
	if failure != nil {
		return fmt.Errorf("stopped after %d of %d nodes - %w", len(results), len(wanted), failure)
	}
	missed := 0
	for _, r := range results {
		if r.Status != nodes.ArchiveDone {
			missed++
		}
	}
	if !preview && missed > 0 {
		return fmt.Errorf("%d of %d nodes were not archived", missed, len(results))
	}
	return nil
}

// archiveNodesChunk archives as many nodes as one request takes, in either mode.
func archiveNodesChunk(env string, uuids []string, preview bool) ([]nodes.ArchiveResult, error) {
	if dbFlag {
		e, err := envs.Get(env)
		if err != nil {
			return nil, fmt.Errorf("error env get - %w", err)
		}
		var archived []string
		defer func() { deleteNodeOverrides(archived...) }()
		return nodesmgr.ArchiveNodes(e.ID, uuids, settingsmgr.InactiveHours(e.ID), preview, func(node nodes.OsqueryNode) {
			archived = append(archived, node.UUID)
			auditlogsmgr.NodeAction(getShellUsername(), "deleted node "+node.UUID, "CLI", e.ID)
		})
	} else if apiFlag {
		return osctrlAPI.ArchiveNodes(env, uuids, preview)
	}
	return nil, nil
}

func printArchiveResults(results []nodes.ArchiveResult, preview bool) error {
	if formatFlag == jsonFormat {
		out, err := json.Marshal(results)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		fmt.Println(string(out))
		return nil
	}
	rows, done, active := [][]string{}, 0, 0
	for _, r := range results {
		seen := ""
		if !r.LastSeen.IsZero() {
			seen = r.LastSeen.UTC().Format(time.RFC3339)
		}
		rows = append(rows, []string{r.UUID, r.Hostname, seen, r.Status})
		if r.Status == nodes.ArchiveDone || r.Status == nodes.ArchiveReady {
			done++
			if r.Active {
				active++
			}
		}
	}
	if silentFlag {
		return nil
	}
	table := tablewriter.NewWriter(os.Stdout)
	table.Header("UUID", "Hostname", "Last seen", "Status")
	if err := table.Bulk(rows); err != nil {
		return fmt.Errorf("error adding table rows - %w", err)
	}
	if err := table.Render(); err != nil {
		return fmt.Errorf("error rendering table - %w", err)
	}
	if preview {
		fmt.Printf("Would be archived: %d", done)
	} else {
		fmt.Printf("Archived: %d", done)
	}
	if active > 0 {
		fmt.Printf(" (still active: %d)", active)
	}
	fmt.Println()
	return nil
}
