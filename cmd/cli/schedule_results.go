package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/olekukonko/tablewriter"
	"github.com/urfave/cli/v3"
)

func scheduleResults(ctx context.Context, cmd *cli.Command) error {
	envName, pack, query := cmd.String("name"), cmd.String("pack"), cmd.String("query")
	hours, limit := cmd.Int("hours"), cmd.Int("limit")
	if envName == "" {
		return errors.New("environment name is required")
	}
	if query == "" {
		return errors.New("query is required")
	}
	if hours < 1 || hours > 168 {
		return errors.New("hours must be between 1 and 168")
	}
	if limit < 1 || limit > 100 {
		return errors.New("limit must be between 1 and 100")
	}
	var page types.ScheduleResults
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		if page, err = logging.ScheduleResults(db.Conn.WithContext(ctx), e, pack, query, time.Now().Add(-time.Duration(hours)*time.Hour), 0, limit); err != nil {
			return err
		}
	} else if apiFlag {
		var err error
		if page, err = osctrlAPI.ScheduleResults(envName, pack, query, hours, limit); err != nil {
			return err
		}
	}
	header := []string{"Received", "Host", "UUID", "Change", "Row"}
	data := [][]string{}
	for _, r := range page.Items {
		add := func(row string) {
			data = append(data, []string{r.CreatedAt.Local().Format(time.DateTime), r.Hostname, r.UUID, r.Action, row})
		}
		for _, row := range r.Rows {
			add(string(row))
		}
		if len(r.Rows) == 0 {
			add("(no rows)")
		} else if more := r.TotalRows - len(r.Rows); more > 0 {
			add(fmt.Sprintf("(%d more rows)", more))
		}
	}
	switch formatFlag {
	case jsonFormat:
		jsonRaw, err := json.Marshal(page)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		fmt.Println(string(jsonRaw))
	case csvFormat:
		if err := csv.NewWriter(os.Stdout).WriteAll(append([][]string{header}, data...)); err != nil {
			return fmt.Errorf("error writing csv - %w", err)
		}
	case prettyFormat:
		if len(data) == 0 {
			fmt.Printf("The database has no results of this query from the last %d hours\n", hours)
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
