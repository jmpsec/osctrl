package logging

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jmpsec/osctrl/pkg/backend"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func TestScheduleStatus(t *testing.T) {
	testScheduleStatus(t, newTestLoggerDB(t).Database.Conn)
}

func TestScheduleResults(t *testing.T) {
	testScheduleResults(t, newTestLoggerDB(t).Database.Conn)
}

func TestScheduleExternalBackend(t *testing.T) {
	for _, engine := range []string{"POSTGRES", "MYSQL"} {
		t.Run(engine+"/status", func(t *testing.T) { testScheduleStatus(t, externalDB(t, engine)) })
		t.Run(engine+"/results", func(t *testing.T) { testScheduleResults(t, externalDB(t, engine)) })
	}
}

// externalDB opens the server at OSCTRL_TEST_<engine>_DSN with tables of its own.
func externalDB(t *testing.T, engine string) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("OSCTRL_TEST_" + engine + "_DSN")
	if dsn == "" {
		t.Skip("set OSCTRL_TEST_" + engine + "_DSN to test this engine")
	}
	dialect := postgres.Open(dsn)
	if engine == "MYSQL" {
		cfg, err := mysqldriver.ParseDSN(dsn)
		require.NoError(t, err)
		// The sql_mode osctrl-api and osctrl-tls connect with.
		cfg.Params = map[string]string{"sql_mode": "'" + backend.MySQLSQLMode + "'"}
		cfg.ParseTime = true
		dialect = mysql.Open(cfg.FormatDSN())
	}
	db, err := gorm.Open(dialect, &gorm.Config{NamingStrategy: schema.NamingStrategy{
		TablePrefix: fmt.Sprintf("schedule_%d_", time.Now().UnixNano()),
	}})
	require.NoError(t, err)
	models := []any{&OsqueryStatusData{}, &OsqueryResultData{}, &nodes.OsqueryNode{}, &tags.AdminTag{}, &tags.TaggedNode{}}
	t.Cleanup(func() { require.NoError(t, db.Migrator().DropTable(models...)) })
	require.NoError(t, db.AutoMigrate(models...))
	return db
}

func testScheduleStatus(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.AutoMigrate(&nodes.OsqueryNode{}))
	now := time.Now().UTC().Truncate(time.Second)
	since := now.Add(-24 * time.Hour)
	env := environments.TLSEnvironment{
		Name:    "dev",
		Options: `{"pack_delimiter":"/"}`,
		Schedule: `{
			"uptime":{"query":"select 1","interval":60,"snapshot":true},
			"uptime: long":{"query":"select 1","interval":"3600","platform":"linux","shard":50},
			"new":{"query":"select 1","interval":60,"version":"5.20.0"},
			"broken":7}`,
		Packs: `{
			"ir":{"platform":"darwin","shard":20,"queries":{"cron":{"query":"select 1","interval":60,"shard":40},"win":{"query":"select 1","interval":60,"platform":"windows"}}},
			"file":"/etc/osquery/pack.conf"}`,
	}
	env.ID = 1
	enrolled := now.Add(-72 * time.Hour)
	node := func(uuid, platform, version string, envID uint, seen time.Time) {
		require.NoError(t, db.Create(&nodes.OsqueryNode{CreatedAt: enrolled, UUID: uuid, Platform: platform, OsqueryVersion: version, EnvironmentID: envID, LastSeen: seen}).Error)
	}
	node("LINUX", "ubuntu", "5.19.0", 1, now)
	node("MAC", "darwin", "5.24.1", 1, now)
	node("OLD", "ubuntu", "5.24.1", 1, now.Add(-48*time.Hour))
	node("GONE", "ubuntu", "5.24.1", 1, now)
	require.NoError(t, db.Where("uuid = ?", "GONE").Delete(&nodes.OsqueryNode{}).Error)
	node("OTHER", "ubuntu", "5.24.1", 2, now)

	result := func(uuid, name, environment string, at time.Time) {
		require.NoError(t, db.Create(&OsqueryResultData{Model: gorm.Model{CreatedAt: at}, UUID: NodeLogUUID(uuid), Environment: environment, Name: name}).Error)
	}
	failed := func(uuid, severity, message string, at time.Time) {
		require.NoError(t, db.Create(&OsqueryStatusData{Model: gorm.Model{CreatedAt: at}, UUID: NodeLogUUID(uuid), Environment: "dev", Severity: severity, Message: message}).Error)
	}
	status := func() types.ScheduleStatus {
		t.Helper()
		s, err := ScheduleStatus(db, env, since)
		require.NoError(t, err)
		return s
	}

	s := status()
	require.False(t, s.HasLogs)
	require.Equal(t, since, s.Since)
	failed("MAC", "0", "osqueryd started", now)
	require.True(t, status().HasLogs, "any log shows that the database receives them")

	result("MAC", "uptime", "dev", now.Add(-30*time.Hour))
	result("MAC", "uptime", "dev", now.Add(-3*time.Hour))
	result("LINUX", "uptime", "dev", now.Add(-2*time.Hour))
	result("LINUX", "uptime", "dev", now.Add(-time.Hour))
	result("GONE", "uptime", "dev", now)
	result("OTHER", "uptime", "other", now)
	result("MAC", "pack/ir/cron", "dev", now.Add(-time.Minute))
	result("MAC", "removed_query", "dev", now)
	const prefix = "Error executing scheduled query "
	failed("MAC", "2", prefix+"new: no such table: old", now.Add(-30*time.Hour))
	failed("MAC", "2", prefix+"uptime: long: no such table: a", now.Add(-3*time.Hour))
	failed("LINUX", "2", prefix+"uptime: long: no such table: a", now.Add(-2*time.Hour))
	failed("LINUX", "2", prefix+"uptime: long: no such table: b", now.Add(-time.Hour))
	failed("MAC", "2", prefix+"removed_query: no such table: a", now)
	failed("GONE", "2", prefix+"new: no such table: gone", now)
	failed("MAC", "2", "Something else failed", now)

	at := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	s = status()
	for i := range s.Queries { // one zone for the comparison
		for _, p := range []**time.Time{&s.Queries[i].LastResult, &s.Queries[i].LastErrorAt} {
			if *p != nil {
				v := (*p).UTC()
				*p = &v
			}
		}
	}
	require.Equal(t, []types.ScheduledQueryStatus{
		{Query: "new", Interval: 60, Hosts: 1},
		{Query: "uptime", Interval: 60, Snapshot: true, Hosts: 2, Reporting: 2, LastResult: at(time.Hour)},
		{Query: "uptime: long", Interval: 3600, Shard: 50, Hosts: 1, Failing: 2, LastError: "no such table: b", LastErrorAt: at(time.Hour)},
		{Pack: "ir", Query: "cron", Interval: 60, Shard: 20, Hosts: 1, Reporting: 1, LastResult: at(time.Minute)},
		{Pack: "ir", Query: "win", Interval: 60, Shard: 20, Hosts: 0},
	}, s.Queries)

	// Check-ins are stored in batches, so a host that just enrolled has none.
	enrolled = now
	node("FRESH", "ubuntu", "5.24.1", 1, time.Time{})
	require.EqualValues(t, 3, status().Queries[1].Hosts)

	require.NoError(t, db.AutoMigrate(&tags.AdminTag{}, &tags.TaggedNode{}))
	// Stored directly: on MySQL, TagNode takes "web" and "WEB" for the same tag.
	for _, tag := range []struct {
		name  string
		envID uint
		uuids []string
	}{{"web", 1, []string{"MAC", "OLD"}}, {"WEB", 1, []string{"FRESH"}}, {"db", 1, []string{"MAC", "LINUX"}}, {"web", 2, []string{"OTHER"}}} {
		row := tags.AdminTag{Name: tag.name, EnvironmentID: tag.envID}
		require.NoError(t, db.Create(&row).Error)
		for _, uuid := range tag.uuids {
			var n nodes.OsqueryNode
			require.NoError(t, db.Where("uuid = ?", uuid).First(&n).Error)
			require.NoError(t, db.Create(&tags.TaggedNode{Tag: tag.name, AdminTagID: row.ID, NodeID: n.ID}).Error)
		}
	}
	env.Schedule = `{"a":{"query":"select 1","osctrl_tags":["web"]},"b":{"query":"select 1","osctrl_tags":["web","db"]},"c":{"query":"select 1","osctrl_tags":["none"]},"d":{"query":"select 1","osctrl_tags":[]}}`
	env.Packs = `{"p":{"osctrl_tags":["db"],"platform":"linux","queries":{"e":{"query":"select 1"}}}}`
	targeted := map[string]int64{}
	for _, q := range status().Queries {
		targeted[q.Query] = q.Hosts
	}
	require.Equal(t, map[string]int64{"a": 1, "b": 2, "c": 0, "d": 3, "e": 1}, targeted)
	require.Equal(t, []string{"web", "db"}, status().Queries[1].Tags)
	require.Equal(t, []string{"db"}, status().Queries[4].Tags)

	env.Schedule, env.Packs, env.Options = "", "", ""
	require.Equal(t, []types.ScheduledQueryStatus{}, status().Queries)
	env.Schedule = "not json"
	_, err := ScheduleStatus(db, env, since)
	require.Error(t, err)
}

func TestRunsOnPlatform(t *testing.T) {
	for _, tc := range []struct {
		query, node string
		want        bool
	}{
		{"", "ubuntu", true}, {"null", "ubuntu", true}, {"all", "windows", true}, {"any", "darwin", true},
		{"linux", "rocky", true}, {"ubuntu", "debian", true}, {"linux,darwin", "darwin", true},
		{"posix", "arch", true}, {"posix", "freebsd", true}, {"posix", "windows", false},
		{"windows", "ubuntu", false}, {"darwin", "ubuntu", false}, {"freebsd", "freebsd", true},
	} {
		require.Equal(t, tc.want, runsOnPlatform(tc.query, tc.node), "%q on %q", tc.query, tc.node)
	}
}

func testScheduleResults(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.AutoMigrate(&nodes.OsqueryNode{}))
	now := time.Now().UTC().Truncate(time.Second)
	since := now.Add(-24 * time.Hour)
	env := environments.TLSEnvironment{
		Name:     "dev",
		Schedule: `{"up":{"query":"select 1","interval":60}}`,
		Packs:    `{"ir":{"queries":{"up":{"query":"select 1","interval":60}}}}`,
	}
	env.ID = 1
	require.NoError(t, db.Create(&nodes.OsqueryNode{UUID: "ONE", Hostname: "host-one", EnvironmentID: 1}).Error)
	require.NoError(t, db.Create(&nodes.OsqueryNode{UUID: "ONE", Hostname: "other-env", EnvironmentID: 2}).Error)
	add := func(uuid, environment, name, action, columns string, at time.Time) uint {
		row := OsqueryResultData{Model: gorm.Model{CreatedAt: at}, UUID: NodeLogUUID(uuid), Environment: environment, Name: name, Action: action, Columns: columns}
		require.NoError(t, db.Create(&row).Error)
		return row.ID
	}
	long := "[" + strings.Repeat(`{"a":"1"},`, 24) + `{"a":"1"}]`
	add("ONE", "dev", "up", "added", `{"a":"old"}`, now.Add(-25*time.Hour))
	oldest := add("ONE", "dev", "up", "added", `{"b":"2","a":"1"}`, now.Add(-3*time.Hour))
	// Two replicas can store rows out of id order, and rows can share a time.
	late := add("GONE", "dev", "up", "snapshot", long, now.Add(-time.Hour))
	early := add("ONE", "dev", "up", "removed", `{"a":"1"}`, now.Add(-2*time.Hour))
	twin := add("ONE", "dev", "up", "snapshot", `[]`, now.Add(-2*time.Hour))
	add("ONE", "dev", "other", "added", `{"a":"1"}`, now)
	add("ONE", "prod", "up", "added", `{"a":"1"}`, now)
	packed := add("ONE", "dev", "pack_ir_up", "added", `not json`, now)

	page, err := ScheduleResults(db, env, "", "up", since, 0, 10)
	require.NoError(t, err)
	require.Zero(t, page.Next)
	var ids []uint
	for _, r := range page.Items {
		ids = append(ids, r.ID)
	}
	require.Equal(t, []uint{late, twin, early, oldest}, ids)
	require.Equal(t, "GONE", page.Items[0].UUID)
	require.Empty(t, page.Items[0].Hostname)
	require.Len(t, page.Items[0].Rows, maxResultRows)
	require.Equal(t, 25, page.Items[0].TotalRows)
	require.Equal(t, []json.RawMessage{}, page.Items[1].Rows)
	require.Equal(t, "host-one", page.Items[3].Hostname)
	require.Equal(t, "added", page.Items[3].Action)
	require.Equal(t, 1, page.Items[3].TotalRows)
	require.Equal(t, `{"b":"2","a":"1"}`, string(page.Items[3].Rows[0]))
	require.WithinDuration(t, now.Add(-3*time.Hour), page.Items[3].CreatedAt, time.Second)

	// Pages of one meet every result once.
	var paged []uint
	for before := uint(0); ; {
		page, err := ScheduleResults(db, env, "", "up", since, before, 1)
		require.NoError(t, err)
		require.Len(t, page.Items, 1)
		paged = append(paged, page.Items[0].ID)
		if before = page.Next; before == 0 {
			break
		}
	}
	require.Equal(t, ids, paged)

	page, err = ScheduleResults(db, env, "ir", "up", since, 0, 10)
	require.NoError(t, err)
	require.Len(t, page.Items, 1)
	require.Equal(t, packed, page.Items[0].ID)
	require.Zero(t, page.Items[0].TotalRows)

	// The row a page starts from can be gone, and so is everything older.
	page, err = ScheduleResults(db, env, "", "up", since, 9999, 10)
	require.NoError(t, err)
	require.Equal(t, []types.ScheduledQueryResult{}, page.Items)

	_, err = ScheduleResults(db, env, "", "other", since, 0, 10)
	require.ErrorIs(t, err, ErrNotScheduled)
}
