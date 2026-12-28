package logging

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/osqueryversions"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"gorm.io/gorm"
)

const (
	// scheduledQueryError starts the status log osquery writes when a scheduled
	// query fails, followed by its name, ": " and the error.
	scheduledQueryError = "Error executing scheduled query "
	// maxScheduleErrors bounds the errors read for one status, newest first.
	// ponytail: past it, failing hosts are undercounted; count them per query in
	// SQL if fleets with this many failures turn up.
	maxScheduleErrors = 10000
)

// scheduledQuery is a query of an environment with the conditions, its own and
// those of its pack, a host has to meet to run it.
type scheduledQuery struct {
	types.ScheduledQueryStatus
	loggedAs  string
	platforms []string
	versions  []string
}

// ScheduleStatus says how the scheduled and pack queries of env did on its hosts
// seen after since. It reads the result and status logs in the database, so it
// goes back no further than their retention. It covers every host of env, so it is
// for callers who may see them all.
func ScheduleStatus(db *gorm.DB, env environments.TLSEnvironment, since time.Time) (types.ScheduleStatus, error) {
	status := types.ScheduleStatus{Since: since, Queries: []types.ScheduledQueryStatus{}}
	queries, err := scheduledQueries(env)
	if err != nil {
		return status, err
	}
	// Check-ins are stored in batches, so a host that just enrolled has none yet.
	hosts := db.Model(&nodes.OsqueryNode{}).
		Where("environment_id = ? AND (last_seen > ? OR created_at > ?)", env.ID, since, since).
		Session(&gorm.Session{})
	logs := func(model any) *gorm.DB {
		return db.Model(model).
			Where("environment = ? AND created_at > ?", env.Name, since).
			Where("uuid IN (?)", hosts.Select("uuid"))
	}
	for _, model := range []any{&OsqueryResultData{}, &OsqueryStatusData{}} {
		var found []uint
		if err := logs(model).Limit(1).Pluck("id", &found).Error; err != nil {
			return status, fmt.Errorf("find logs: %w", err)
		}
		status.HasLogs = status.HasLogs || len(found) > 0
	}
	if len(queries) == 0 {
		return status, nil
	}
	if err := countHosts(db, env.ID, hosts, queries); err != nil {
		return status, err
	}
	if err := addResults(db, logs(&OsqueryResultData{}), queries); err != nil {
		return status, err
	}
	if err := addErrors(db, logs(&OsqueryStatusData{}), queries); err != nil {
		return status, err
	}
	for _, q := range queries {
		status.Queries = append(status.Queries, q.ScheduledQueryStatus)
	}
	return status, nil
}

// scheduledQueries lists the scheduled queries of env, then those of its packs,
// by name. Packs that are files on the hosts are left out, and so are entries
// osquery would skip because they are not objects.
func scheduledQueries(env environments.TLSEnvironment) ([]*scheduledQuery, error) {
	var options struct {
		PackDelimiter *string `json:"pack_delimiter"`
	}
	var schedule, packs map[string]json.RawMessage
	for _, section := range []struct {
		text string
		into any
	}{{env.Options, &options}, {env.Schedule, &schedule}, {env.Packs, &packs}} {
		if strings.TrimSpace(section.text) == "" {
			continue
		}
		if err := json.Unmarshal([]byte(section.text), section.into); err != nil {
			return nil, fmt.Errorf("parse configuration: %w", err)
		}
	}
	// ponytail: a delimiter set in the flagfile instead of the options is not
	// seen; read env.Flags too if someone sets it there.
	delimiter := "_"
	if options.PackDelimiter != nil {
		delimiter = *options.PackDelimiter
	}
	var queries []*scheduledQuery
	add := func(pack string, conf environments.PackEntry, name string, q environments.ScheduleQuery) {
		s := &scheduledQuery{loggedAs: name, platforms: []string{conf.Platform, q.Platform}, versions: []string{conf.Version, q.Version}}
		if pack != "" {
			s.loggedAs = "pack" + delimiter + pack + delimiter + name
		}
		s.Pack, s.Query, s.Snapshot = pack, name, q.Snapshot
		s.Interval, _ = q.Interval.Int64()
		s.Tags = q.Tags
		if pack != "" {
			s.Tags = conf.Tags
		}
		// Both percentages compare with the same number of the host, so the
		// lower one decides.
		s.Shard, _ = q.Shard.Int64()
		if packShard, _ := conf.Shard.Int64(); packShard > 0 && (s.Shard <= 0 || packShard < s.Shard) {
			s.Shard = packShard
		}
		queries = append(queries, s)
	}
	for _, name := range slices.Sorted(maps.Keys(schedule)) {
		var q environments.ScheduleQuery
		if json.Unmarshal(schedule[name], &q) == nil {
			add("", environments.PackEntry{}, name, q)
		}
	}
	for _, pack := range slices.Sorted(maps.Keys(packs)) {
		var conf environments.PackEntry
		if json.Unmarshal(packs[pack], &conf) != nil {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(conf.Queries)) {
			add(pack, conf, name, conf.Queries[name])
		}
	}
	return queries, nil
}

// countHosts counts the hosts that get and can run each query.
func countHosts(db *gorm.DB, envID uint, hosts *gorm.DB, queries []*scheduledQuery) error {
	type kind struct {
		Platform       string
		OsqueryVersion string
		Hosts          int64
	}
	var envTags []tags.AdminTag
	if slices.ContainsFunc(queries, func(q *scheduledQuery) bool { return len(q.Tags) > 0 }) {
		if err := db.Where("environment_id = ?", envID).Find(&envTags).Error; err != nil {
			return fmt.Errorf("read tags: %w", err)
		}
	}
	kindsOf := map[string][]kind{} // by the tags of the hosts
	for _, q := range queries {
		target := strings.Join(q.Tags, "\x00")
		kinds, counted := kindsOf[target]
		if !counted {
			targeted := hosts
			if len(q.Tags) > 0 {
				// Compared here because MySQL compares names without case.
				ids := []uint{}
				for _, t := range envTags {
					if slices.Contains(q.Tags, t.Name) {
						ids = append(ids, t.ID)
					}
				}
				targeted = hosts.Where("id IN (?)", db.Model(&tags.TaggedNode{}).Select("node_id").Where("admin_tag_id IN ?", ids))
			}
			if err := targeted.Select("platform, osquery_version, COUNT(*) AS hosts").Group("platform, osquery_version").Scan(&kinds).Error; err != nil {
				return fmt.Errorf("count hosts: %w", err)
			}
			kindsOf[target] = kinds
		}
		for _, k := range kinds {
			if q.runsOn(k.Platform, k.OsqueryVersion) {
				q.Hosts += k.Hosts
			}
		}
	}
	return nil
}

func (q *scheduledQuery) runsOn(platform, version string) bool {
	for _, p := range q.platforms {
		if !runsOnPlatform(p, platform) {
			return false
		}
	}
	for _, least := range q.versions {
		// A version that cannot be compared rules nothing out.
		if c, err := osqueryversions.Compare(version, least); err == nil && c < 0 {
			return false
		}
	}
	return true
}

// runsOnPlatform is osquery's checkPlatform for a node's platform, which on
// Linux is the name of the distribution.
func runsOnPlatform(query, node string) bool {
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return strings.Contains(query, name) })
	}
	if query == "" || query == "null" || has("any", "all") {
		return true
	}
	switch family := nodes.NormalizePlatformBucket(node); family {
	case "linux":
		return has("linux", "ubuntu", "centos", "posix")
	case "windows":
		return has("windows")
	case "darwin":
		return has("darwin", "posix")
	}
	return has(node, "posix")
}

// addResults adds how many hosts sent results of each query, and when the
// latest one came. Rows are stamped as they are stored, so the highest id is the
// latest.
func addResults(db, logs *gorm.DB, queries []*scheduledQuery) error {
	byName := map[string]*scheduledQuery{}
	for _, q := range queries {
		byName[q.loggedAs] = q
	}
	var sent []struct {
		Name   string
		Hosts  int64
		LastID uint
	}
	// Grouping by host first is several times faster than COUNT(DISTINCT uuid).
	perHost := logs.Where("name IN ?", slices.Collect(maps.Keys(byName))).
		Select("name, MAX(id) AS last_id").Group("name, uuid")
	if err := db.Table("(?) AS per_host", perHost).
		Select("name, COUNT(*) AS hosts, MAX(last_id) AS last_id").Group("name").Scan(&sent).Error; err != nil {
		return fmt.Errorf("count results: %w", err)
	}
	ids := make([]uint, 0, len(sent))
	for _, s := range sent {
		ids = append(ids, s.LastID)
	}
	at, err := loggedAt(db, &OsqueryResultData{}, ids)
	if err != nil {
		return err
	}
	for _, s := range sent {
		// MySQL compares names without case, so it can return others.
		if q := byName[s.Name]; q != nil {
			q.Reporting, q.LastResult = s.Hosts, at[s.LastID]
		}
	}
	return nil
}

// addErrors adds how many hosts failed to run each query, and the latest error.
func addErrors(db, logs *gorm.DB, queries []*scheduledQuery) error {
	const message = "SUBSTR(message, 1, 1000)"
	var failures []struct {
		UUID    string
		Message string
		LastID  uint
	}
	if err := logs.Where("severity = ? AND message LIKE ?", "2", scheduledQueryError+"%").
		Select("uuid, " + message + " AS message, MAX(id) AS last_id").Group("uuid, " + message).
		Order("last_id DESC").Limit(maxScheduleErrors).Scan(&failures).Error; err != nil {
		return fmt.Errorf("read errors: %w", err)
	}
	// A name can hold ": " and start with another name: the longest one wins.
	byLength := slices.Clone(queries)
	slices.SortFunc(byLength, func(a, b *scheduledQuery) int { return len(b.loggedAs) - len(a.loggedAs) })
	seen := map[*scheduledQuery]map[string]bool{}
	last := map[*scheduledQuery]uint{}
	var ids []uint
	for _, f := range failures {
		logged := strings.TrimPrefix(f.Message, scheduledQueryError)
		for _, q := range byLength {
			reason, ok := strings.CutPrefix(logged, q.loggedAs+": ")
			if !ok {
				continue
			}
			if seen[q] == nil { // failures come newest first
				seen[q], last[q], q.LastError = map[string]bool{}, f.LastID, reason
				ids = append(ids, f.LastID)
			}
			seen[q][f.UUID] = true
			break
		}
	}
	at, err := loggedAt(db, &OsqueryStatusData{}, ids)
	if err != nil {
		return err
	}
	for q, hosts := range seen {
		q.Failing, q.LastErrorAt = int64(len(hosts)), at[last[q]]
	}
	return nil
}

// loggedAt returns when the log rows with the given ids were stored.
func loggedAt(db *gorm.DB, model any, ids []uint) (map[uint]*time.Time, error) {
	at := map[uint]*time.Time{}
	if len(ids) == 0 {
		return at, nil
	}
	var rows []struct {
		ID        uint
		CreatedAt time.Time
	}
	if err := db.Model(model).Select("id, created_at").Where("id IN ?", ids).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read log times: %w", err)
	}
	for _, r := range rows {
		at[r.ID] = &r.CreatedAt
	}
	return at, nil
}
