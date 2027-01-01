package baselines

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const gpuExpected = `{"driver":["560.35.*"]}`

// sweep runs one sweep and returns the transitions it reported.
func (f *fixture) sweep() []Transition {
	f.t.Helper()
	var got []Transition
	s := &Sweeper{DB: f.db, now: f.clk.now, OnDrift: func(tr []Transition) { got = append(got, tr...) }}
	require.NoError(f.t, s.Sweep(context.Background()))
	return got
}

func TestSweepEvaluatesAndRecordsTransition(t *testing.T) {
	f := newFixture(t)
	good, bad := f.node("GOOD"), f.node("BAD")
	f.evidence(good, "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	f.evidence(bad, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)

	tr := f.sweep()
	require.Len(t, tr, 1)
	require.Equal(t, Transition{BaselineID: b.ID, BaselineName: "drivers", EnvironmentID: f.env.ID, Environment: "env", NodeID: bad.ID, NodeUUID: "BAD",
		Differences: []Difference{{Column: "driver", Found: "550.54", Expected: []string{"560.35.*"}}}}, tr[0])
	require.Equal(t, StatusBaseline, f.status(b, good).Status)
	st := f.status(b, bad)
	require.Equal(t, StatusDrifted, st.Status)
	require.NotNil(t, st.DriftedSince)
	require.Equal(t, 1, st.BaselineRevision)
	require.Contains(t, st.Differences, "550.54")
}

func TestSweepNodeWithoutDataIsUnknown(t *testing.T) {
	f := newFixture(t)
	n := f.node("N")
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	require.Empty(t, f.sweep())
	st := f.status(b, n)
	require.Equal(t, StatusUnknown, st.Status)
	require.Equal(t, "no data", st.Reason)
}

func TestSweepNoRepeatTransition(t *testing.T) {
	f := newFixture(t)
	f.evidence(f.node("BAD"), "gpu", `[{"driver":"550.54"}]`, time.Minute)
	f.baseline("drivers", "gpu", gpuExpected, 0)
	require.Len(t, f.sweep(), 1)
	f.clk.advance(time.Minute)
	require.Empty(t, f.sweep())
}

func TestSweepDriftUnknownDriftIsOneEvent(t *testing.T) {
	f := newFixture(t)
	n := f.node("BAD")
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	require.Len(t, f.sweep(), 1)
	since := f.status(b, n).DriftedSince

	f.clk.advance(2 * time.Hour) // evidence now older than max age
	require.Empty(t, f.sweep())
	st := f.status(b, n)
	require.Equal(t, StatusUnknown, st.Status)
	require.Equal(t, "stale", st.Reason)
	require.NotNil(t, st.DriftedSince, "unknown keeps drifted_since")

	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	require.Empty(t, f.sweep())
	require.True(t, f.status(b, n).DriftedSince.Equal(*since))

	f.evidence(n, "gpu", `[{"driver":"560.35.03"}]`, 0)
	require.Empty(t, f.sweep())
	require.Nil(t, f.status(b, n).DriftedSince, "baseline clears drifted_since")
	f.clk.advance(time.Second)
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, 0)
	require.Len(t, f.sweep(), 1, "a new drift after matching is a new event")
}

func TestSweepStaleAtCreationDoesNotAlert(t *testing.T) {
	f := newFixture(t)
	n := f.node("OLD")
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, 90*24*time.Hour)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	require.Empty(t, f.sweep())
	st := f.status(b, n)
	require.Equal(t, StatusUnknown, st.Status)
	require.Nil(t, st.DriftedSince)
}

func TestSweepRevisionChangeReevaluates(t *testing.T) {
	f := newFixture(t)
	n := f.node("N")
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	require.Len(t, f.sweep(), 1)
	require.NoError(t, f.db.Model(&b).Updates(map[string]any{"expected": `{"driver":["550.*"]}`, "revision": 2}).Error)
	require.Empty(t, f.sweep())
	st := f.status(b, n)
	require.Equal(t, StatusBaseline, st.Status)
	require.Equal(t, 2, st.BaselineRevision)
}

func TestSweepReenrollTurnsUnknown(t *testing.T) {
	f := newFixture(t)
	n := f.node("N")
	f.evidence(n, "gpu", `[{"driver":"560.35.03"}]`, 10*time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	require.Equal(t, StatusBaseline, f.status(b, n).Status)

	arch := nodes.ArchiveOsqueryNode{NodeID: n.ID, UUID: n.UUID, Trigger: "exists"}
	arch.CreatedAt = f.clk.now().Add(-time.Minute)
	require.NoError(t, f.db.Create(&arch).Error)
	f.sweep()
	st := f.status(b, n)
	require.Equal(t, StatusUnknown, st.Status)
	require.Equal(t, "collected before enrollment", st.Reason)
}

func TestSweepTagScope(t *testing.T) {
	f := newFixture(t)
	in, out := f.node("IN"), f.node("OUT")
	tag := tags.AdminTag{Name: "training", EnvironmentID: f.env.ID}
	require.NoError(t, f.db.Create(&tag).Error)
	tn := tags.TaggedNode{AdminTagID: tag.ID, NodeID: in.ID}
	require.NoError(t, f.db.Create(&tn).Error)
	f.evidence(in, "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	f.evidence(out, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, tag.ID)

	require.Empty(t, f.sweep())
	require.NotNil(t, f.status(b, in))
	require.Nil(t, f.status(b, out))

	require.NoError(t, f.db.Delete(&tn).Error) // untag (soft delete)
	f.sweep()
	require.Nil(t, f.status(b, in), "removed from scope")

	require.NoError(t, f.db.Create(&tags.TaggedNode{AdminTagID: tag.ID, NodeID: in.ID}).Error)
	f.sweep()
	require.NotNil(t, f.status(b, in))
	require.NoError(t, f.db.Delete(&tag).Error) // deleted tag matches nothing
	f.sweep()
	require.Nil(t, f.status(b, in))
}

func TestSweepCleansDeletedNodes(t *testing.T) {
	f := newFixture(t)
	n := f.node("N")
	f.evidence(n, "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	require.NoError(t, f.db.Unscoped().Delete(&n).Error)
	f.sweep()
	require.Nil(t, f.status(b, n))
	var count int64
	require.NoError(t, f.db.Model(&Evidence{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestSweepSkipsDisabledAndOrphaned(t *testing.T) {
	f := newFixture(t)
	n := f.node("N")
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	require.NoError(t, f.db.Model(&b).Update("enabled", false).Error)
	f.sweep()
	require.Nil(t, f.status(b, n), "disabled baseline keeps no status")

	orphan := Baseline{Name: "orphan", EnvironmentID: 999, Category: "gpu", Expected: gpuExpected, MaxAgeMinutes: 60, Enabled: true, Revision: 1}
	require.NoError(t, f.db.Create(&orphan).Error)
	require.Empty(t, f.sweep())
	var count int64
	require.NoError(t, f.db.Model(&Status{}).Where("baseline_id = ?", orphan.ID).Count(&count).Error)
	require.Zero(t, count)
}

func TestSweepSkipsWhenLockHeld(t *testing.T) {
	f := newFixture(t)
	f.evidence(f.node("BAD"), "gpu", `[{"driver":"550.54"}]`, time.Minute)
	f.baseline("drivers", "gpu", gpuExpected, 0)
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}), "")
	other := NewRedisLocker(client)
	require.True(t, other.Acquire(context.Background()))
	called := false
	s := &Sweeper{DB: f.db, Lock: NewRedisLocker(client), now: f.clk.now, OnDrift: func([]Transition) { called = true }}
	require.NoError(t, s.Sweep(context.Background()))
	require.False(t, called)
	var count int64
	require.NoError(t, f.db.Model(&Status{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestRedisLockerExclusive(t *testing.T) {
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}), "")
	ctx := context.Background()
	a, b := NewRedisLocker(client), NewRedisLocker(client)
	require.True(t, a.Acquire(ctx))
	require.False(t, b.Acquire(ctx))
	b.Release(ctx) // not the holder: must not free a's lock
	require.False(t, b.Acquire(ctx))
	a.Release(ctx)
	require.True(t, b.Acquire(ctx))
}

func TestEnrolledAt(t *testing.T) {
	f := newFixture(t)
	n := f.node("N")
	got, err := EnrolledAt(f.db, []uint{n.ID})
	require.NoError(t, err)
	require.True(t, got[n.ID].Equal(n.CreatedAt))
	for _, trig := range []string{"exists", "delete"} {
		a := nodes.ArchiveOsqueryNode{NodeID: n.ID, Trigger: trig}
		a.CreatedAt = f.clk.now()
		require.NoError(t, f.db.Create(&a).Error)
		f.clk.advance(time.Hour)
	}
	got, err = EnrolledAt(f.db, []uint{n.ID})
	require.NoError(t, err)
	require.True(t, got[n.ID].Equal(newClock().now()), "latest 'exists' archive, not 'delete'")
}

// An unchanged node is not re-read: the sweep loads result rows only for
// nodes it evaluates.
func TestSweepSkipsRowsOfUnchangedNodes(t *testing.T) {
	f := newFixture(t)
	f.evidence(f.node("N"), "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	var loads int
	require.NoError(t, f.db.Callback().Query().After("gorm:query").Register("count_rows", func(db *gorm.DB) {
		if db.Statement.Table == "baseline_evidence" && (strings.Contains(db.Statement.SQL.String(), "*") || strings.Contains(db.Statement.SQL.String(), "rows")) {
			loads++
		}
	}))
	f.sweep()
	require.Zero(t, loads)
}

func TestSweepTransitionCarriesNodeAndEnvironment(t *testing.T) {
	f := newFixture(t)
	n := nodes.OsqueryNode{UUID: "GPU29", Hostname: "gpu-node-29", EnvironmentID: f.env.ID, Environment: f.env.Name}
	n.CreatedAt = f.clk.now().Add(-30 * 24 * time.Hour)
	require.NoError(t, f.db.Create(&n).Error)
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	f.baseline("drivers", "gpu", gpuExpected, 0)

	tr := f.sweep()
	require.Len(t, tr, 1)
	require.Equal(t, "gpu-node-29", tr[0].Hostname)
	require.Equal(t, "env", tr[0].Environment)
	require.Equal(t, "GPU29", tr[0].NodeUUID)
	require.Len(t, tr[0].Differences, 1)
}

func TestSweepTransitionNoRowsHasReason(t *testing.T) {
	f := newFixture(t)
	n := f.node("EMPTY")
	f.evidence(n, "gpu", `[]`, time.Minute)
	f.baseline("drivers", "gpu", gpuExpected, 0)

	tr := f.sweep()
	require.Len(t, tr, 1)
	require.Equal(t, "no rows", tr[0].Reason)
	require.Empty(t, tr[0].Differences)
}

// Status rows are stored node by node, so a transition stored before a
// later error must still be reported, and only once.
func TestSweepReportsStoredTransitionsWhenItFails(t *testing.T) {
	f := newFixture(t)
	n := f.node("BAD")
	f.evidence(n, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	first := f.baseline("first", "gpu", gpuExpected, 0)
	second := f.baseline("second", "gpu", gpuExpected, 0)
	fail := true
	require.NoError(t, f.db.Callback().Create().Before("gorm:create").Register("fail_second", func(tx *gorm.DB) {
		if st, ok := tx.Statement.Dest.(*Status); ok && fail && st.BaselineID == second.ID {
			_ = tx.AddError(errors.New("injected"))
		}
	}))

	var got []Transition
	s := &Sweeper{DB: f.db, now: f.clk.now, OnDrift: func(tr []Transition) { got = append(got, tr...) }}
	require.Error(t, s.Sweep(context.Background()))
	require.Len(t, got, 1)
	require.Equal(t, first.ID, got[0].BaselineID)

	fail, got = false, nil
	require.NoError(t, s.Sweep(context.Background()))
	require.Len(t, got, 1)
	require.Equal(t, second.ID, got[0].BaselineID)
}
