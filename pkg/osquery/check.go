package osquery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jmpsec/osctrl/pkg/types"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// CheckQueries looks for scheduled and pack queries osquery may not be able to
// run: SQL that does not parse, and tables or columns osquery does not have. It
// takes the stored schedule, packs and atc sections of an environment.
//
// osquery's SQL is SQLite's, so each query is compiled, never run, against an
// empty in-memory database with osquery's tables. These are warnings and not
// errors, because the table list has gaps and knows nothing of the tables that
// extensions add. Without tables, only the SQL itself is checked.
func CheckQueries(tables []types.OsqueryTable, schedule, packs, atc string) ([]types.QueryWarning, error) {
	type query struct {
		types.QueryWarning
		sql string
	}
	type entries map[string]struct {
		Query string `json:"query"`
	}
	var queries []query
	add := func(section, pack string, from entries) {
		for _, name := range slices.Sorted(maps.Keys(from)) {
			queries = append(queries, query{types.QueryWarning{Section: section, Pack: pack, Query: name}, from[name].Query})
		}
	}

	var scheduled entries
	if err := unmarshalSection(schedule, &scheduled); err != nil {
		return nil, fmt.Errorf("error structuring schedule %w", err)
	}
	add("schedule", "", scheduled)

	var packed map[string]json.RawMessage
	if err := unmarshalSection(packs, &packed); err != nil {
		return nil, fmt.Errorf("error structuring packs %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(packed)) {
		var path string
		if json.Unmarshal(packed[name], &path) == nil {
			continue // a pack file on the node
		}
		var pack struct {
			Queries   entries  `json:"queries"`
			Discovery []string `json:"discovery"`
		}
		if err := json.Unmarshal(packed[name], &pack); err != nil {
			queries = append(queries, query{types.QueryWarning{Section: "packs", Pack: name,
				Problem: "the pack is neither a file path nor an object with queries"}, ""})
			continue
		}
		add("packs", name, pack.Queries)
		for i, q := range pack.Discovery {
			queries = append(queries, query{types.QueryWarning{Section: "packs", Pack: name, Query: fmt.Sprintf("discovery query %d", i+1)}, q})
		}
	}
	if len(queries) == 0 {
		return nil, nil
	}

	var custom map[string]json.RawMessage
	if err := unmarshalSection(atc, &custom); err != nil {
		return nil, fmt.Errorf("error structuring atc %w", err)
	}
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := createTables(ctx, conn, tables, custom); err != nil {
		return nil, err
	}
	if err := conn.Raw(func(c any) error {
		return c.(sqlite.AuthorizerRegisterer).RegisterAuthorizer(onlyReads)
	}); err != nil {
		return nil, err
	}
	var warnings []types.QueryWarning
	for _, q := range queries {
		if q.Problem == "" {
			q.Problem = queryProblem(ctx, conn, q.sql, len(tables) > 0)
		}
		if q.Problem != "" {
			warnings = append(warnings, q.QueryWarning)
		}
	}
	return warnings, nil
}

// unmarshalSection decodes a stored section. An empty one is left as it is.
func unmarshalSection(section string, v any) error {
	if strings.TrimSpace(section) == "" {
		return nil
	}
	return json.Unmarshal([]byte(section), v)
}

// createTables creates osquery's tables and those of the atc section. A custom
// table SQLite refuses is left out.
func createTables(ctx context.Context, conn *sql.Conn, tables []types.OsqueryTable, custom map[string]json.RawMessage) error {
	var script strings.Builder
	for _, t := range tables {
		columns := make([]string, 0, len(t.Columns))
		for _, c := range t.Columns {
			columns = append(columns, c.Name)
		}
		script.WriteString(createTable(t.Name, columns))
	}
	if _, err := conn.ExecContext(ctx, script.String()); err != nil {
		return fmt.Errorf("error creating osquery tables %w", err)
	}
	for name, raw := range custom {
		var table struct {
			Columns []any `json:"columns"`
		}
		if json.Unmarshal(raw, &table) != nil {
			continue
		}
		columns := []string{"path"} // osquery adds this one
		for _, c := range table.Columns {
			if s, ok := c.(string); ok {
				columns = append(columns, s)
			}
		}
		_, _ = conn.ExecContext(ctx, createTable(name, columns))
	}
	return nil
}

func createTable(name string, columns []string) string {
	quote := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
	seen := map[string]bool{}
	var quoted []string
	for _, c := range columns {
		if key := strings.ToLower(c); !seen[key] {
			seen[key] = true
			quoted = append(quoted, quote(c))
		}
	}
	return "CREATE TABLE IF NOT EXISTS " + quote(name) + " (" + strings.Join(quoted, ",") + ");\n"
}

// onlyReads refuses everything but reading. Compiling is all a check does, but
// SQLite applies some PRAGMAs while it compiles them.
func onlyReads(action sqlite.AuthorizerActionCode, _, _, _, _ string) sqlite.AuthorizerReturnCode {
	switch action {
	case sqlite.AuthSelect, sqlite.AuthRead, sqlite.AuthFunction, sqlite.AuthRecursive:
		return sqlite.AuthorizerOK
	}
	return sqlite.AuthorizerDeny
}

// queryProblem says what is wrong with a query, or nothing.
// ponytail: only the first statement of a query is compiled; split the rest off
// if multi-statement scheduled queries turn up.
func queryProblem(ctx context.Context, conn *sql.Conn, query string, knowsTables bool) string {
	if strings.Trim(query, "; \t\r\n") == "" {
		return "the query is empty"
	}
	stmt, err := conn.PrepareContext(ctx, query)
	if err == nil {
		_ = stmt.Close()
		return ""
	}
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return err.Error()
	}
	if sqliteErr.Code() == sqlite3.SQLITE_AUTH {
		return ""
	}
	// "SQL logic error: no such column: x (1)"
	problem := strings.TrimPrefix(err.Error(), "SQL logic error: ")
	problem = strings.TrimSuffix(problem, fmt.Sprintf(" (%d)", sqliteErr.Code()))
	// osquery adds functions and collations of its own to SQLite.
	if strings.HasPrefix(problem, "no such function: ") || strings.HasPrefix(problem, "no such collation sequence: ") {
		return ""
	}
	if table, ok := strings.CutPrefix(problem, "no such table: "); ok {
		if !knowsTables {
			return ""
		}
		return fmt.Sprintf("table %q is not in osquery's table list; ignore this if an extension provides it", table)
	}
	return problem
}
