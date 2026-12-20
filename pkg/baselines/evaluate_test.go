package baselines

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func rows(t *testing.T, raw string) []map[string]json.RawMessage {
	t.Helper()
	var out []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	return out
}

func TestEvaluate(t *testing.T) {
	gpu := Expected{"driver": {"560.35.*"}, "cuda": {"12.6"}}
	many := make([]string, 15)
	for i := range many {
		many[i] = fmt.Sprintf(`{"driver":"550.%d","cuda":"12.6"}`, i)
	}
	for _, tc := range []struct {
		name    string
		exp     Expected
		rows    string
		status  string
		reason  string
		ndiff   int
		diffCol string
		found   string
	}{
		{name: "exact", exp: Expected{"cuda": {"12.6"}}, rows: `[{"cuda":"12.6"}]`, status: StatusBaseline},
		{name: "prefix", exp: gpu, rows: `[{"driver":"560.35.03","cuda":"12.6"}]`, status: StatusBaseline},
		{name: "star elsewhere is literal", exp: Expected{"v": {"5*0"}}, rows: `[{"v":"560"}]`, status: StatusDrifted, ndiff: 1},
		{name: "one bad row of two", exp: gpu, rows: `[{"driver":"560.35.03","cuda":"12.6"},{"driver":"550.54","cuda":"12.6"}]`, status: StatusDrifted, ndiff: 1, diffCol: "driver", found: "550.54"},
		{name: "no rows", exp: gpu, rows: `[]`, status: StatusDrifted, reason: "no rows"},
		{name: "missing column", exp: gpu, rows: `[{"driver":"560.35.03"}]`, status: StatusUnknown, reason: `column "cuda" missing`},
		{name: "missing column and mismatch", exp: gpu, rows: `[{"driver":"550.54"}]`, status: StatusDrifted, ndiff: 1},
		{name: "differences capped", exp: gpu, rows: "[" + strings.Join(many, ",") + "]", status: StatusDrifted, ndiff: 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Evaluate(tc.exp, rows(t, tc.rows))
			require.Equal(t, tc.status, res.Status)
			if tc.reason != "" {
				require.Equal(t, tc.reason, res.Reason)
			}
			require.Len(t, res.Differences, tc.ndiff)
			if tc.diffCol != "" {
				require.Equal(t, tc.diffCol, res.Differences[0].Column)
				require.Equal(t, tc.found, res.Differences[0].Found)
				require.Equal(t, []string{"560.35.*"}, res.Differences[0].Expected)
			}
		})
	}
}

func TestEvaluateCutsLongValues(t *testing.T) {
	res := Evaluate(Expected{"v": {"x"}}, rows(t, `[{"v":"`+strings.Repeat("a", 300)+`"}]`))
	require.Len(t, res.Differences[0].Found, 256)
}

func TestEvaluateNumericValues(t *testing.T) {
	res := Evaluate(Expected{"cuda": {"12.6"}}, rows(t, `[{"cuda":12.6}]`))
	require.Equal(t, StatusBaseline, res.Status)
}

func TestParseExpected(t *testing.T) {
	ok, err := ParseExpected(`{"driver":["560.35.*"]}`)
	require.NoError(t, err)
	require.Equal(t, Expected{"driver": {"560.35.*"}}, ok)

	values := make([]string, 51)
	for i := range values {
		values[i] = fmt.Sprint(i)
	}
	cols := map[string][]string{}
	for i := 0; i < 21; i++ {
		cols[fmt.Sprintf("c%d", i)] = []string{"x"}
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for name, raw := range map[string]string{
		"empty object":   `{}`,
		"not json":       `nope`,
		"51 values":      enc(map[string][]string{"c": values}),
		"long value":     enc(map[string][]string{"c": {strings.Repeat("a", 257)}}),
		"21 columns":     enc(cols),
		"only empty":     `{"c":[""]}`,
		"no values":      `{"c":[]}`,
		"empty col name": `{"":["x"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseExpected(raw)
			require.Error(t, err)
		})
	}
}

func TestUsable(t *testing.T) {
	now := newClock().now()
	collected := now.Add(-10 * time.Minute)
	enrolled := now.Add(-24 * time.Hour)
	fresh := Evidence{EnvironmentID: 1, CollectedAt: &collected, ReceivedAt: now.Add(-9 * time.Minute)}
	ok, reason := Usable(fresh, time.Hour, 1, enrolled, now)
	require.True(t, ok, reason)

	old := now.Add(-2 * time.Hour)
	for name, tc := range map[string]struct {
		ev     Evidence
		reason string
	}{
		"oversized": {func() Evidence { e := fresh; e.Oversized = true; return e }(), "result over 256 KiB"},
		"no time":   {func() Evidence { e := fresh; e.CollectedAt = nil; return e }(), "no collection time"},
		"stale":     {func() Evidence { e := fresh; e.CollectedAt = &old; return e }(), "stale"},
		"other env": {func() Evidence { e := fresh; e.EnvironmentID = 2; return e }(), "other environment"},
	} {
		t.Run(name, func(t *testing.T) {
			ok, reason := Usable(tc.ev, time.Hour, 1, enrolled, now)
			require.False(t, ok)
			require.Equal(t, tc.reason, reason)
		})
	}
}

func TestUsableRejectsEvidenceBeforeReenroll(t *testing.T) {
	now := newClock().now()
	collected := now.Add(-5 * time.Minute)
	ev := Evidence{EnvironmentID: 1, CollectedAt: &collected, ReceivedAt: now.Add(-4 * time.Minute)}
	ok, reason := Usable(ev, time.Hour, 1, ev.ReceivedAt.Add(time.Minute), now)
	require.False(t, ok)
	require.Equal(t, "collected before enrollment", reason)
}
