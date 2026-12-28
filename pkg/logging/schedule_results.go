package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
	"gorm.io/gorm"
)

// maxResultRows bounds the rows returned of one result: a snapshot can hold
// thousands. The logs of the node have them all.
const maxResultRows = 20

// ErrNotScheduled means the configuration has no such scheduled query.
var ErrNotScheduled = errors.New("no such scheduled query")

// ScheduleResults returns up to limit results the hosts of env sent after since
// for a scheduled query, or for a query of a pack, newest first. before is the
// Next of the page before, 0 for the first. Like ScheduleStatus, it reads the
// logs in the database and is for callers who may see every host of env.
func ScheduleResults(db *gorm.DB, env environments.TLSEnvironment, pack, query string, since time.Time, before uint, limit int) (types.ScheduleResults, error) {
	page := types.ScheduleResults{Items: []types.ScheduledQueryResult{}}
	queries, err := scheduledQueries(env)
	if err != nil {
		return page, err
	}
	i := slices.IndexFunc(queries, func(q *scheduledQuery) bool { return q.Pack == pack && q.Query == query })
	if i < 0 {
		return page, ErrNotScheduled
	}
	// Ordered by time and not by id, so the index on environment and time keeps
	// the read within the period.
	logs := db.Where("environment = ? AND created_at > ? AND name = ?", env.Name, since, queries[i].loggedAs)
	if before > 0 {
		at := db.Model(&OsqueryResultData{}).Select("created_at").Where("id = ?", before)
		logs = logs.Where("created_at <= (?) AND (created_at < (?) OR id < ?)", at, at, before)
	}
	var rows []OsqueryResultData
	if err := logs.Order("created_at DESC, id DESC").Limit(limit + 1).Find(&rows).Error; err != nil {
		return page, fmt.Errorf("read results: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		page.Next = rows[limit-1].ID
	}
	uuids := make([]string, 0, len(rows))
	for _, r := range rows {
		uuids = append(uuids, string(r.UUID))
	}
	var hosts []nodes.OsqueryNode
	if err := db.Select("uuid", "hostname").Where("environment_id = ? AND uuid IN ?", env.ID, uuids).Find(&hosts).Error; err != nil {
		return page, fmt.Errorf("read hosts: %w", err)
	}
	hostnames := map[string]string{}
	for _, h := range hosts {
		hostnames[h.UUID] = h.Hostname
	}
	for _, r := range rows {
		item := types.ScheduledQueryResult{ID: r.ID, CreatedAt: r.CreatedAt, UUID: string(r.UUID), Hostname: hostnames[string(r.UUID)], Action: r.Action}
		all := resultRows(r.Columns)
		item.TotalRows, item.Rows = len(all), all[:min(len(all), maxResultRows)]
		page.Items = append(page.Items, item)
	}
	return page, nil
}

// resultRows splits stored columns: a snapshot is a list of rows, and any other
// result is one row.
func resultRows(columns string) []json.RawMessage {
	raw := bytes.TrimSpace([]byte(columns))
	rows := []json.RawMessage{}
	if !json.Valid(raw) {
		return rows
	}
	if raw[0] == '{' {
		return append(rows, raw)
	}
	_ = json.Unmarshal(raw, &rows) // anything but a list leaves no rows
	if rows == nil {               // null
		rows = []json.RawMessage{}
	}
	return rows
}
