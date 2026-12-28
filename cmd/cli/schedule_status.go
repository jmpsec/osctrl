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

	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/olekukonko/tablewriter"
	"github.com/urfave/cli/v3"
)

func scheduleStatus(ctx context.Context, cmd *cli.Command) error {
	envName, hours := cmd.String("name"), cmd.Int("hours")
	if envName == "" {
		return errors.New("environment name is required")
	}
	if hours < 1 || hours > 168 {
		return errors.New("hours must be between 1 and 168")
	}
	var status types.ScheduleStatus
	if dbFlag {
		e, err := envs.Get(envName)
		if err != nil {
			return fmt.Errorf("error env get - %w", err)
		}
		if status, err = logging.ScheduleStatus(db.Conn.WithContext(ctx), e, time.Now().Add(-time.Duration(hours)*time.Hour)); err != nil {
			return err
		}
	} else if apiFlag {
		var err error
		if status, err = osctrlAPI.ScheduleStatus(envName, hours); err != nil {
			return err
		}
	}
	header := []string{"Pack", "Query", "Interval", "Tags", "Hosts", "Share", "Reporting", "Last result", "Failing", "Last error"}
	data := make([][]string, 0, len(status.Queries))
	when := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Local().Format(time.DateTime)
	}
	for _, q := range status.Queries {
		share := ""
		if q.Shard > 0 {
			share = fmt.Sprintf("%d%%", q.Shard)
		}
		data = append(data, []string{q.Pack, q.Query, strconv.FormatInt(q.Interval, 10), strings.Join(q.Tags, ", "), strconv.FormatInt(q.Hosts, 10), share,
			strconv.FormatInt(q.Reporting, 10), when(q.LastResult), strconv.FormatInt(q.Failing, 10), q.LastError})
	}
	switch formatFlag {
	case jsonFormat:
		jsonRaw, err := json.Marshal(status)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		fmt.Println(string(jsonRaw))
	case csvFormat:
		if err := csv.NewWriter(os.Stdout).WriteAll(append([][]string{header}, data...)); err != nil {
			return fmt.Errorf("error writing csv - %w", err)
		}
	case prettyFormat:
		if !status.HasLogs {
			fmt.Printf("The database has no logs of this environment's hosts from the last %d hours. They may go to another destination.\n", hours)
			return nil
		}
		if len(data) == 0 {
			fmt.Println("No scheduled queries")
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
