package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/olekukonko/tablewriter"
	"github.com/urfave/cli/v3"
)

// baseline.go — actions behind the `baseline` command group. API mode only:
// the CLI cannot tell from the database whether --baseline-enabled is on, and
// the API enforces who may read (query or carve access) and write (admin).

const baselineDefaultMaxAge = 1440

var baselineEnvFlag = &cli.StringFlag{Name: "environment", Aliases: []string{"e"}, Usage: "Environment name or UUID"}
var baselineIDFlag = &cli.UintFlag{Name: "id", Aliases: []string{"i"}, Usage: "Baseline ID"}

// baselineFieldFlags are the fields create and update both take.
func baselineFieldFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Baseline name"},
		&cli.StringFlag{Name: "category", Aliases: []string{"c"}, Usage: "Category: nodes run the scheduled snapshot query osctrl:baseline:<category>"},
		&cli.StringFlag{Name: "tag", Usage: "Only nodes with this tag (empty = every node in the environment)"},
		&cli.StringFlag{Name: "expected", Usage: `Expected values as JSON, {"column": ["value", "prefix*"]}, or @file to read it`},
		&cli.IntFlag{Name: "max-age", Value: baselineDefaultMaxAge, Usage: "Minutes after which a node's result is stale (unknown)"},
	}
}

func baselineCommand() *cli.Command {
	return &cli.Command{
		Name:    "baseline",
		Aliases: []string{"bl"},
		Usage:   "Commands for baseline drift detection (needs --baseline-enabled on osctrl-api)",
		Commands: []*cli.Command{
			{Name: "list", Usage: "List the baselines of an environment with node counts",
				Flags: []cli.Flag{baselineEnvFlag}, Action: cliWrapperAPI(baselineList)},
			{Name: "show", Usage: "Show one baseline as JSON",
				Flags: []cli.Flag{baselineEnvFlag, baselineIDFlag}, Action: cliWrapperAPI(baselineShow)},
			{Name: "nodes", Usage: "List a baseline's nodes and their status",
				Flags: []cli.Flag{baselineEnvFlag, baselineIDFlag,
					&cli.StringFlag{Name: "status", Aliases: []string{"s"}, Usage: "Only nodes with this status: baseline | drifted | unknown"},
					&cli.IntFlag{Name: "page", Value: 1, Usage: "Page number"},
					&cli.IntFlag{Name: "page-size", Value: 50, Usage: "Nodes per page"}},
				Action: cliWrapperAPI(baselineNodes)},
			{Name: "drift", Usage: "Whether a node matches its baselines; only status baseline means it matches",
				Flags:  []cli.Flag{baselineEnvFlag, &cli.StringFlag{Name: "uuid", Aliases: []string{"u"}, Usage: "Node UUID"}},
				Action: cliWrapperAPI(baselineDrift)},
			{Name: "evidence", Usage: "Show a node's latest stored result for a category as JSON",
				Flags: []cli.Flag{baselineEnvFlag, &cli.StringFlag{Name: "uuid", Aliases: []string{"u"}, Usage: "Node UUID"},
					&cli.StringFlag{Name: "category", Aliases: []string{"c"}, Usage: "Baseline category"}},
				Action: cliWrapperAPI(baselineEvidence)},
			{Name: "create", Usage: "Create a baseline (environment admin)",
				Flags:  append([]cli.Flag{baselineEnvFlag, &cli.BoolFlag{Name: "disabled", Usage: "Create it disabled"}}, baselineFieldFlags()...),
				Action: cliWrapperAPI(baselineCreate)},
			{Name: "update", Usage: "Change a baseline; fields not given keep their value (environment admin)",
				Flags: append([]cli.Flag{baselineEnvFlag, baselineIDFlag,
					&cli.BoolFlag{Name: "enabled", Usage: "Enable (--enabled) or disable (--enabled=false)"}}, baselineFieldFlags()...),
				Action: cliWrapperAPI(baselineUpdate)},
			{Name: "delete", Usage: "Delete a baseline and its node statuses (environment admin)",
				Flags: []cli.Flag{baselineEnvFlag, baselineIDFlag}, Action: cliWrapperAPI(baselineDelete)},
		},
	}
}

// required returns the string flags' values, or an error naming the first
// one missing.
func required(cmd *cli.Command, names ...string) ([]string, error) {
	vals := make([]string, len(names))
	for i, n := range names {
		vals[i] = strings.TrimSpace(cmd.String(n))
		if vals[i] == "" {
			return nil, fmt.Errorf("--%s is required", n)
		}
	}
	return vals, nil
}

func baselineID(cmd *cli.Command) (uint, error) {
	if !cmd.IsSet("id") || cmd.Uint("id") == 0 {
		return 0, errors.New("--id is required")
	}
	return cmd.Uint("id"), nil
}

// parseExpected reads --expected: a JSON object of string arrays, or @file.
func parseExpected(v string) (map[string][]string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, errors.New("--expected is required")
	}
	if path, ok := strings.CutPrefix(v, "@"); ok {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--expected: %w", err)
		}
		v = string(raw)
	}
	var exp map[string][]string
	if err := json.Unmarshal([]byte(v), &exp); err != nil {
		return nil, fmt.Errorf(`--expected must be a JSON object of string lists, {"column": ["value"]} - %w`, err)
	}
	return exp, nil
}

// baselineTagID resolves --tag in env; empty is 0, every node.
func baselineTagID(env, name string) (uint, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, nil
	}
	list, err := osctrlAPI.GetTags(env)
	if err != nil {
		return 0, err
	}
	for _, t := range list {
		if t.Name == name {
			return t.ID, nil
		}
	}
	return 0, fmt.Errorf("tag %q not found in environment %s", name, env)
}

// emitBaselineRows prints rows as a table or CSV, or v as JSON.
func emitBaselineRows(header []string, rows [][]string, v any, empty string) error {
	switch formatFlag {
	case jsonFormat:
		return printJSON(v)
	case csvFormat:
		w := csv.NewWriter(os.Stdout)
		if err := w.WriteAll(append([][]string{header}, rows...)); err != nil {
			return fmt.Errorf("error writing csv - %w", err)
		}
		return nil
	}
	if len(rows) == 0 {
		fmt.Println(empty)
		return nil
	}
	table := tablewriter.NewWriter(os.Stdout)
	table.Header(stringSliceToAnySlice(header)...)
	for _, r := range rows {
		if err := table.Append(r); err != nil {
			return fmt.Errorf("error appending row - %w", err)
		}
	}
	if err := table.Render(); err != nil {
		return fmt.Errorf("error rendering table - %w", err)
	}
	return nil
}

func printJSON(v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("error marshaling - %w", err)
	}
	fmt.Println(string(raw))
	return nil
}

func baselineList(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment")
	if err != nil {
		return err
	}
	list, err := osctrlAPI.GetBaselines(vals[0])
	if err != nil {
		return err
	}
	rows := make([][]string, 0, len(list))
	for _, b := range list {
		rows = append(rows, []string{strconv.FormatUint(uint64(b.ID), 10), b.Name, strconv.FormatUint(uint64(b.TagID), 10),
			b.Category, strconv.FormatBool(b.Enabled), b.Collection, strconv.FormatInt(b.Counts.Baseline, 10),
			strconv.FormatInt(b.Counts.Drifted, 10), strconv.FormatInt(b.Counts.Unknown, 10)})
	}
	return emitBaselineRows([]string{"ID", "Name", "Tag ID", "Category", "Enabled", "Collection", "Matches", "Drifted", "Unknown"},
		rows, list, "No baselines")
}

func baselineShow(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment")
	if err != nil {
		return err
	}
	id, err := baselineID(cmd)
	if err != nil {
		return err
	}
	v, err := osctrlAPI.GetBaseline(vals[0], id)
	if err != nil {
		return err
	}
	return printJSON(v)
}

// statusDetails is a node status's differences, or why it is unknown.
func statusDetails(s baselines.NodeStatus) string {
	if len(s.Differences) == 0 {
		return s.Reason
	}
	parts := make([]string, 0, len(s.Differences))
	for _, d := range s.Differences {
		parts = append(parts, fmt.Sprintf("%s %s (expected %s)", d.Column, d.Found, strings.Join(d.Expected, ", ")))
	}
	return strings.Join(parts, "; ")
}

func formatSince(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func baselineNodes(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment")
	if err != nil {
		return err
	}
	id, err := baselineID(cmd)
	if err != nil {
		return err
	}
	res, err := osctrlAPI.GetBaselineNodes(vals[0], id, strings.TrimSpace(cmd.String("status")), int(cmd.Int("page")), int(cmd.Int("page-size")))
	if err != nil {
		return err
	}
	rows := make([][]string, 0, len(res.Items))
	for _, n := range res.Items {
		rows = append(rows, []string{n.UUID, n.Hostname, n.Status, statusDetails(n), formatSince(n.DriftedSince)})
	}
	if formatFlag != jsonFormat && formatFlag != csvFormat {
		fmt.Printf("Page %d of %d, %d nodes\n", res.Page, res.TotalPages, res.TotalItems)
	}
	return emitBaselineRows([]string{"UUID", "Hostname", "Status", "Details", "Drifted since"}, rows, res, "No nodes")
}

func baselineDrift(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment", "uuid")
	if err != nil {
		return err
	}
	res, err := osctrlAPI.GetNodeDrift(vals[0], vals[1])
	if err != nil {
		return err
	}
	rows := make([][]string, 0, len(res.Baselines))
	for _, b := range res.Baselines {
		rows = append(rows, []string{strconv.FormatUint(uint64(b.BaselineID), 10), b.BaselineName, b.Status, statusDetails(b), formatSince(b.DriftedSince)})
	}
	if formatFlag != jsonFormat && formatFlag != csvFormat {
		fmt.Printf("Node %s: %s\n", vals[1], res.Status)
	}
	return emitBaselineRows([]string{"Baseline ID", "Baseline", "Status", "Details", "Drifted since"}, rows, res, "No baseline applies to this node")
}

func baselineEvidence(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment", "uuid", "category")
	if err != nil {
		return err
	}
	ev, err := osctrlAPI.GetNodeBaselineEvidence(vals[0], vals[1], vals[2])
	if err != nil {
		return err
	}
	return printJSON(ev)
}

func baselineCreate(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment", "name", "category")
	if err != nil {
		return err
	}
	exp, err := parseExpected(cmd.String("expected"))
	if err != nil {
		return err
	}
	tagID, err := baselineTagID(vals[0], cmd.String("tag"))
	if err != nil {
		return err
	}
	req := baselines.Request{Name: vals[1], TagID: tagID, Category: vals[2], Expected: exp, MaxAgeMinutes: int(cmd.Int("max-age"))}
	if cmd.Bool("disabled") {
		off := false
		req.Enabled = &off
	}
	v, err := osctrlAPI.CreateBaseline(vals[0], req)
	if err != nil {
		return err
	}
	if !silentFlag {
		fmt.Printf("Baseline %s created (id %d)\n", v.Name, v.ID)
	}
	return nil
}

// baselineUpdate overlays the flags given on the current baseline: the API
// replaces every field on update.
func baselineUpdate(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment")
	if err != nil {
		return err
	}
	env := vals[0]
	id, err := baselineID(cmd)
	if err != nil {
		return err
	}
	cur, err := osctrlAPI.GetBaseline(env, id)
	if err != nil {
		return err
	}
	req := baselines.Request{Name: cur.Name, TagID: cur.TagID, Category: cur.Category, Expected: cur.Expected, MaxAgeMinutes: cur.MaxAgeMinutes}
	if cmd.IsSet("name") {
		req.Name = strings.TrimSpace(cmd.String("name"))
	}
	if cmd.IsSet("category") {
		req.Category = strings.TrimSpace(cmd.String("category"))
	}
	if cmd.IsSet("tag") {
		if req.TagID, err = baselineTagID(env, cmd.String("tag")); err != nil {
			return err
		}
	}
	if cmd.IsSet("expected") {
		if req.Expected, err = parseExpected(cmd.String("expected")); err != nil {
			return err
		}
	}
	if cmd.IsSet("max-age") {
		req.MaxAgeMinutes = int(cmd.Int("max-age"))
	}
	if cmd.IsSet("enabled") {
		on := cmd.Bool("enabled")
		req.Enabled = &on
	}
	v, err := osctrlAPI.UpdateBaseline(env, id, req)
	if err != nil {
		return err
	}
	if !silentFlag {
		fmt.Printf("Baseline %s updated\n", v.Name)
	}
	return nil
}

func baselineDelete(ctx context.Context, cmd *cli.Command) error {
	vals, err := required(cmd, "environment")
	if err != nil {
		return err
	}
	id, err := baselineID(cmd)
	if err != nil {
		return err
	}
	if err := osctrlAPI.DeleteBaseline(vals[0], id); err != nil {
		return err
	}
	if !silentFlag {
		fmt.Printf("Baseline %d deleted\n", id)
	}
	return nil
}
