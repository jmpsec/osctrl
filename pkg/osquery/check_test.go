package osquery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/jmpsec/osctrl/pkg/vulns"
	"github.com/stretchr/testify/require"
)

func shippedTables(tb testing.TB) []types.OsqueryTable {
	tb.Helper()
	tables, err := LoadTables("../../deploy/osquery/data/" + version.OsqueryVersion + ".json")
	require.NoError(tb, err)
	return tables
}

// scheduleOf is a schedule section with one query named q.
func scheduleOf(tb testing.TB, query string) string {
	tb.Helper()
	b, err := json.Marshal(map[string]any{"q": map[string]any{"query": query, "interval": 60}})
	require.NoError(tb, err)
	return string(b)
}

func TestCheckQueriesProblem(t *testing.T) {
	tables := shippedTables(t)
	for _, tc := range []struct{ name, query, problem string }{
		{"valid", "SELECT u.username, p.name FROM users u JOIN processes p USING (uid);", ""},
		{"hidden column", "SELECT pid_with_namespace FROM apt_sources", ""},
		{"syntax", "SELEC 1", `near "SELEC": syntax error`},
		{"incomplete", "select * from users where", "incomplete input"},
		{"unknown column", "select nme from users", "no such column: nme"},
		{"unknown table", "select * from userz", `table "userz" is not in osquery's table list; ignore this if an extension provides it`},
		{"empty", " ; ", "the query is empty"},
		{"osquery function", "select split(path, '/', 1) from file where path = '/a'", ""},
		{"osquery collation", "select version from os_version order by version collate VERSION", ""},
		{"json function", "select value from osquery_info, json_each('[1]')", ""},
		{"text in double quotes", `select * from users where username = "root"`, ""},
		{"syntax before tables", "select * from userz where", "incomplete input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckQueries(tables, scheduleOf(t, tc.query), "{}", "{}")
			require.NoError(t, err)
			if tc.problem == "" {
				require.Empty(t, got)
				return
			}
			require.Equal(t, []types.QueryWarning{{Section: "schedule", Query: "q", Problem: tc.problem}}, got)
		})
	}
}

func TestCheckQueriesPacks(t *testing.T) {
	got, err := CheckQueries(shippedTables(t), `{"z":{"query":"x"},"a":{"query":"x"}}`, `{
		"local": "/etc/osquery/p.conf",
		"odd": ["x"],
		"p": {
			"queries": {"ok": {"query": "select 1", "snapshot": "true"}, "bad": {"query": "select nme from users"}},
			"discovery": ["select 1", "select 1 from userz"]
		}
	}`, "{}")
	require.NoError(t, err)
	syntax := `near "x": syntax error`
	require.Equal(t, []types.QueryWarning{
		{Section: "schedule", Query: "a", Problem: syntax},
		{Section: "schedule", Query: "z", Problem: syntax},
		{Section: "packs", Pack: "odd", Problem: "the pack is neither a file path nor an object with queries"},
		{Section: "packs", Pack: "p", Query: "bad", Problem: "no such column: nme"},
		{Section: "packs", Pack: "p", Query: "discovery query 2", Problem: `table "userz" is not in osquery's table list; ignore this if an extension provides it`},
	}, got)
}

func TestCheckQueriesKnowsATCTables(t *testing.T) {
	atc := `{"quarantine":{"path":"/x.db","query":"select a from b","columns":["agent", "agent", 1]},"users":{"columns":["x"]},"odd":7}`
	check := func(query string) []types.QueryWarning {
		got, err := CheckQueries(shippedTables(t), scheduleOf(t, query), "", atc)
		require.NoError(t, err)
		return got
	}
	require.Empty(t, check("select agent, path from quarantine"))
	require.Len(t, check("select nope from quarantine"), 1)
	require.Empty(t, check("select username from users"))
}

// Without a table list only the SQL itself can be checked.
func TestCheckQueriesWithoutTables(t *testing.T) {
	got, err := CheckQueries(nil, `{"a":{"query":"select x from users"},"b":{"query":"selec 1"}}`, "{}", "{}")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "b", got[0].Query)
}

func TestCheckQueriesEmptySections(t *testing.T) {
	for _, s := range []string{"", "{}", "null"} {
		got, err := CheckQueries(shippedTables(t), s, s, s)
		require.NoError(t, err)
		require.Empty(t, got)
	}
	_, err := CheckQueries(nil, "[]", "{}", "{}")
	require.Error(t, err)
}

// The queries come from configuration, so checking one must never run it.
func TestCheckQueriesRunsNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "made.db")
	for _, query := range []string{
		"ATTACH DATABASE '" + file + "' AS x",
		"select 1; ATTACH DATABASE '" + file + "' AS x; CREATE TABLE x.t(a)",
		"VACUUM INTO '" + file + "'",
		"PRAGMA temp_store_directory = '" + t.TempDir() + "'",
		"DROP TABLE users",
	} {
		b, err := json.Marshal(map[string]any{"a": map[string]string{"query": query}, "b": map[string]string{"query": "select uid from users"}})
		require.NoError(t, err)
		got, err := CheckQueries(shippedTables(t), string(b), "{}", "{}")
		require.NoError(t, err)
		require.Empty(t, got, query)
		_, err = os.Stat(file)
		require.ErrorIs(t, err, os.ErrNotExist, query)
	}
}

// osctrl's own queries must not be reported.
func TestCheckQueriesAcceptsBundledQueries(t *testing.T) {
	schedule := map[string]posture.ProfileQuery{}
	for _, profile := range append(posture.AllProfiles(), vulns.Profiles()...) {
		for name, q := range profile.Queries {
			schedule[profile.ID+" "+name] = q
		}
	}
	require.NotEmpty(t, schedule)
	b, err := json.Marshal(schedule)
	require.NoError(t, err)
	got, err := CheckQueries(shippedTables(t), string(b), "{}", "{}")
	require.NoError(t, err)
	require.Empty(t, got)
}

func BenchmarkCheckQueries(b *testing.B) {
	tables := shippedTables(b)
	queries := map[string]any{}
	for _, t := range tables {
		for _, e := range t.Examples {
			queries[e] = map[string]string{"query": e}
		}
	}
	schedule, err := json.Marshal(queries)
	require.NoError(b, err)
	for b.Loop() {
		if _, err := CheckQueries(tables, string(schedule), "{}", "{}"); err != nil {
			b.Fatal(err)
		}
	}
}
