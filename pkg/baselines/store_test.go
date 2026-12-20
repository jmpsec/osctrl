package baselines

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newTestStore(t *testing.T) (*Store, *fixedClock, *gorm.DB) {
	t.Helper()
	db := newTestDB(t)
	clk := newClock()
	s := NewStore(db)
	s.now = clk.now
	return s, clk, db
}

func snap(name string, unix int64, rows string) types.LogResultData {
	return types.LogResultData{Name: name, Action: "snapshot", UnixTime: types.StringInt(unix), Columns: json.RawMessage(rows)}
}

func evidence(t *testing.T, db *gorm.DB) []Evidence {
	t.Helper()
	var out []Evidence
	require.NoError(t, db.Order("id").Find(&out).Error)
	return out
}

func TestIngestNewestSnapshotWins(t *testing.T) {
	s, clk, db := newTestStore(t)
	newer := clk.now().Add(-time.Minute).Unix()
	s.Ingest(7, 1, []types.LogResultData{
		snap(QueryPrefix+"gpu", newer, `[{"driver":"560.35"}]`),
		snap(QueryPrefix+"gpu", newer-3600, `[{"driver":"550.54"}]`),
	})
	ev := evidence(t, db)
	require.Len(t, ev, 1)
	require.JSONEq(t, `[{"driver":"560.35"}]`, ev[0].Rows)
	require.Equal(t, newer, ev[0].CollectedAt.Unix())
	require.Equal(t, uint(7), ev[0].NodeID)
	require.Equal(t, uint(1), ev[0].EnvironmentID)
	require.Equal(t, "gpu", ev[0].Category)
	require.True(t, ev[0].ReceivedAt.Equal(clk.now()))
}

func TestIngestTieKeepsLater(t *testing.T) {
	s, clk, db := newTestStore(t)
	at := clk.now().Unix()
	s.Ingest(7, 1, []types.LogResultData{
		snap(QueryPrefix+"gpu", at, `[{"driver":"first"}]`),
		snap(QueryPrefix+"gpu", at, `[{"driver":"second"}]`),
	})
	require.JSONEq(t, `[{"driver":"second"}]`, evidence(t, db)[0].Rows)
}

func TestIngestUsesSnapshotFieldWhenColumnsEmpty(t *testing.T) {
	s, clk, db := newTestStore(t)
	r := types.LogResultData{Name: QueryPrefix + "gpu", Action: "snapshot", UnixTime: types.StringInt(clk.now().Unix()), Snapshot: json.RawMessage(`[{"a":"b"}]`)}
	s.Ingest(7, 1, []types.LogResultData{r})
	require.JSONEq(t, `[{"a":"b"}]`, evidence(t, db)[0].Rows)
}

func TestIngestIgnoresDifferential(t *testing.T) {
	s, clk, db := newTestStore(t)
	r := snap(QueryPrefix+"gpu", clk.now().Unix(), `{"driver":"x"}`)
	r.Action = "added"
	s.Ingest(7, 1, []types.LogResultData{r})
	require.Empty(t, evidence(t, db))
}

func TestIngestIgnoresOtherPrefixesAndBadCategory(t *testing.T) {
	s, clk, db := newTestStore(t)
	now := clk.now().Unix()
	s.Ingest(7, 1, []types.LogResultData{
		snap("osctrl:posture:users", now, `[]`),
		snap(QueryPrefix+"Bad!", now, `[]`),
		snap(QueryPrefix, now, `[]`),
		snap(QueryPrefix+strings.Repeat("a", 65), now, `[]`),
	})
	require.Empty(t, evidence(t, db))
}

func TestIngestRejectsNonArrayRows(t *testing.T) {
	s, clk, db := newTestStore(t)
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", clk.now().Unix(), `{"driver":"x"}`)})
	require.Empty(t, evidence(t, db))
}

func TestIngestOversized(t *testing.T) {
	s, clk, db := newTestStore(t)
	big := `[{"v":"` + strings.Repeat("a", 300*1024) + `"}]`
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", clk.now().Unix(), big)})
	ev := evidence(t, db)
	require.Len(t, ev, 1)
	require.True(t, ev[0].Oversized)
	require.Empty(t, ev[0].Rows)
}

func TestIngestCapsFutureCollectedAt(t *testing.T) {
	s, clk, db := newTestStore(t)
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", clk.now().Add(time.Hour).Unix(), `[]`)})
	require.True(t, evidence(t, db)[0].CollectedAt.Equal(clk.now()))
}

func TestIngestZeroUnixTime(t *testing.T) {
	s, _, db := newTestStore(t)
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", 0, `[]`)})
	require.Nil(t, evidence(t, db)[0].CollectedAt)
}

func TestIngestUpsertsOneRow(t *testing.T) {
	s, clk, db := newTestStore(t)
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", clk.now().Unix(), `[{"v":"1"}]`)})
	clk.advance(time.Minute)
	s.Ingest(7, 2, []types.LogResultData{snap(QueryPrefix+"gpu", clk.now().Unix(), `[{"v":"2"}]`)})
	ev := evidence(t, db)
	require.Len(t, ev, 1)
	require.JSONEq(t, `[{"v":"2"}]`, ev[0].Rows)
	require.Equal(t, uint(2), ev[0].EnvironmentID)
	require.True(t, ev[0].ReceivedAt.Equal(clk.now()))
}

func TestIngestNilStoreIsNoop(t *testing.T) {
	var s *Store
	require.NotPanics(t, func() { s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", 1, `[]`)}) })
}

// A slow request finishing after a newer one must not put older rows back.
func TestIngestLateOlderSnapshotIgnored(t *testing.T) {
	s, clk, db := newTestStore(t)
	newer := clk.now().Unix()
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", newer, `[{"v":"new"}]`)})
	received := evidence(t, db)[0].ReceivedAt
	clk.advance(time.Minute)
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", newer-600, `[{"v":"old"}]`)})
	ev := evidence(t, db)
	require.Len(t, ev, 1)
	require.JSONEq(t, `[{"v":"new"}]`, ev[0].Rows)
	require.True(t, ev[0].ReceivedAt.Equal(received), "an ignored result does not count as new evidence")
	clk.advance(time.Minute)
	s.Ingest(7, 1, []types.LogResultData{snap(QueryPrefix+"gpu", newer, `[{"v":"same time"}]`)})
	require.JSONEq(t, `[{"v":"same time"}]`, evidence(t, db)[0].Rows, "equal time replaces")
}
