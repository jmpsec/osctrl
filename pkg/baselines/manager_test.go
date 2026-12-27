package baselines

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func (f *fixture) manager() *Manager {
	m := NewManager(f.db)
	m.now = f.clk.now
	return m
}

func gpuInput(name string) Input {
	return Input{Name: name, Category: "gpu", Expected: Expected{"driver": {"560.35.*"}}}
}

func noScope(db *gorm.DB) *gorm.DB { return db }

func TestCreateValidates(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	b, err := m.Create(f.env.ID, gpuInput("drivers"), "alice")
	require.NoError(t, err)
	require.True(t, b.Enabled)
	require.Equal(t, 1, b.Revision)
	require.Equal(t, DefaultMaxAgeMins, b.MaxAgeMinutes)
	require.Equal(t, "alice", b.CreatedBy)
	require.JSONEq(t, `{"driver":["560.35.*"]}`, b.Expected)

	_, err = m.Create(f.env.ID, gpuInput("drivers"), "alice")
	require.ErrorIs(t, err, ErrExists)

	otherEnvTag := tags.AdminTag{Name: "x", EnvironmentID: f.env.ID + 100}
	require.NoError(t, f.db.Create(&otherEnvTag).Error)
	for name, in := range map[string]Input{
		"empty name":   {Name: " ", Category: "gpu", Expected: Expected{"a": {"b"}}},
		"long name":    {Name: string(make([]byte, 129)), Category: "gpu", Expected: Expected{"a": {"b"}}},
		"bad category": {Name: "n", Category: "Bad!", Expected: Expected{"a": {"b"}}},
		"no expected":  {Name: "n", Category: "gpu"},
		"negative age": {Name: "n", Category: "gpu", Expected: Expected{"a": {"b"}}, MaxAgeMinutes: -1},
		"foreign tag":  {Name: "n", Category: "gpu", Expected: Expected{"a": {"b"}}, TagID: otherEnvTag.ID},
		"missing tag":  {Name: "n", Category: "gpu", Expected: Expected{"a": {"b"}}, TagID: 4242},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := m.Create(f.env.ID, in, "alice")
			require.ErrorIs(t, err, ErrInvalid)
		})
	}

	for i := 1; i < MaxBaselinesPerEnv; i++ {
		_, err := m.Create(f.env.ID, gpuInput(fmt.Sprintf("b%d", i)), "alice")
		require.NoError(t, err)
	}
	_, err = m.Create(f.env.ID, gpuInput("one-too-many"), "alice")
	require.ErrorIs(t, err, ErrInvalid)
}

func TestUpdateBumpsRevision(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	b, err := m.Create(f.env.ID, gpuInput("drivers"), "alice")
	require.NoError(t, err)
	off := false
	in := gpuInput("renamed")
	in.Enabled = &off
	in.MaxAgeMinutes = 30
	up, err := m.Update(f.env.ID, b.ID, in)
	require.NoError(t, err)
	require.Equal(t, 2, up.Revision)
	require.Equal(t, "renamed", up.Name)
	require.False(t, up.Enabled)
	require.Equal(t, 30, up.MaxAgeMinutes)
	require.Equal(t, "alice", up.CreatedBy)

	other, err := m.Create(f.env.ID, gpuInput("other"), "alice")
	require.NoError(t, err)
	_, err = m.Update(f.env.ID, other.ID, gpuInput("renamed"))
	require.ErrorIs(t, err, ErrExists)
}

func TestGetOtherEnvNotFound(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	b, err := m.Create(f.env.ID, gpuInput("drivers"), "alice")
	require.NoError(t, err)
	_, err = m.Get(f.env.ID+1, b.ID)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = m.Update(f.env.ID+1, b.ID, gpuInput("x"))
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, m.Delete(f.env.ID+1, b.ID), ErrNotFound)
	got, err := m.Get(f.env.ID, b.ID)
	require.NoError(t, err)
	require.Equal(t, b.ID, got.ID)
}

func TestDeleteRemovesStatus(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	b, err := m.Create(f.env.ID, gpuInput("drivers"), "alice")
	require.NoError(t, err)
	f.node("N")
	f.sweep()
	require.NoError(t, m.Delete(f.env.ID, b.ID))
	var n int64
	require.NoError(t, f.db.Model(&Status{}).Count(&n).Error)
	require.Zero(t, n)
	list, err := m.List(f.env.ID)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestCollection(t *testing.T) {
	sched := environments.ScheduleConf{
		QueryPrefix + "gpu":     {Query: "SELECT 1", Snapshot: true},
		QueryPrefix + "diff":    {Query: "SELECT 1"},
		QueryPrefix + "removed": {Query: "SELECT 1", Snapshot: true, Removed: new(true)},
	}
	require.Equal(t, CollectionOK, Collection(sched, "gpu"))
	require.Equal(t, CollectionNotSnapshot, Collection(sched, "diff"))
	require.Equal(t, CollectionMissing, Collection(sched, "removed"))
	require.Equal(t, CollectionMissing, Collection(sched, "absent"))
	require.Equal(t, CollectionMissing, Collection(nil, "gpu"))
}

func TestNodesEffectiveStatus(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	good, bad, stale, none := f.node("GOOD"), f.node("BAD"), f.node("STALE"), f.node("NONE")
	f.evidence(good, "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	f.evidence(bad, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	f.evidence(stale, "gpu", `[{"driver":"560.35.03"}]`, 50*time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	f.clk.advance(20 * time.Minute) // STALE is now past its 60 minutes; no sweep ran

	items, total, err := m.Nodes(b, noScope, "", 1, 50)
	require.NoError(t, err)
	require.EqualValues(t, 4, total)
	got := map[string]NodeStatus{}
	for _, it := range items {
		got[it.UUID] = it
	}
	require.Equal(t, StatusBaseline, got["GOOD"].Status)
	require.Equal(t, StatusDrifted, got["BAD"].Status)
	require.Equal(t, "550.54", got["BAD"].Differences[0].Found)
	require.NotNil(t, got["BAD"].DriftedSince)
	require.Equal(t, StatusUnknown, got["STALE"].Status)
	require.Equal(t, "stale", got["STALE"].Reason)
	require.Equal(t, StatusUnknown, got["NONE"].Status)
	_ = none

	drifted, total, err := m.Nodes(b, noScope, StatusDrifted, 1, 50)
	require.NoError(t, err)
	require.EqualValues(t, 1, total)
	require.Equal(t, "BAD", drifted[0].UUID)

	page2, total, err := m.Nodes(b, noScope, "", 2, 3)
	require.NoError(t, err)
	require.EqualValues(t, 4, total)
	require.Len(t, page2, 1)

	counts, err := m.Counts(b, noScope)
	require.NoError(t, err)
	require.Equal(t, Counts{Baseline: 1, Drifted: 1, Unknown: 2}, counts)

	// A changed baseline is unknown until the sweep re-evaluates it.
	require.NoError(t, f.db.Model(&b).Update("revision", 2).Error)
	b.Revision = 2
	counts, err = m.Counts(b, noScope)
	require.NoError(t, err)
	require.Equal(t, Counts{Unknown: 4}, counts)

	// The caller's scope narrows lists and counts.
	onlyGood := func(db *gorm.DB) *gorm.DB { return db.Where("osquery_nodes.id = ?", good.ID) }
	f.sweep()
	counts, err = m.Counts(b, onlyGood)
	require.NoError(t, err)
	require.Equal(t, Counts{Baseline: 1}, counts)
}

func TestDriftedFilter(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	good, bad := f.node("GOOD"), f.node("BAD")
	f.evidence(good, "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	f.evidence(bad, "gpu", `[{"driver":"550.54"}]`, time.Minute)
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	ids := func() []uint {
		var out []uint
		filter, err := m.DriftedFilter(f.env.ID)
		require.NoError(t, err)
		require.NoError(t, filter(f.db.Model(&Status{}).Table("osquery_nodes")).Pluck("osquery_nodes.id", &out).Error)
		return out
	}
	require.Equal(t, []uint{bad.ID}, ids())
	require.NoError(t, f.db.Model(&b).Update("enabled", false).Error)
	require.Empty(t, ids())
}

func TestNodeDriftOverall(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	n := f.node("N")
	overall, per, err := m.NodeDrift(n)
	require.NoError(t, err)
	require.Equal(t, StatusNone, overall)
	require.Empty(t, per)

	f.baseline("drivers", "gpu", gpuExpected, 0)
	overall, per, err = m.NodeDrift(n)
	require.NoError(t, err)
	require.Equal(t, StatusUnknown, overall)
	require.Equal(t, "no data", per[0].Reason)
	require.Equal(t, "drivers", per[0].BaselineName)

	f.evidence(n, "gpu", `[{"driver":"560.35.03"}]`, time.Minute)
	overall, _, err = m.NodeDrift(n)
	require.NoError(t, err)
	require.Equal(t, StatusBaseline, overall)

	f.baseline("cuda", "cuda", `{"cuda":["12.6"]}`, 0)
	f.evidence(n, "cuda", `[{"cuda":"12.4"}]`, time.Minute)
	overall, per, err = m.NodeDrift(n)
	require.NoError(t, err)
	require.Equal(t, StatusDrifted, overall)
	require.Len(t, per, 2)

	tag := tags.AdminTag{Name: "other", EnvironmentID: f.env.ID}
	require.NoError(t, f.db.Create(&tag).Error)
	f.baseline("tagged", "gpu", `{"driver":["1"]}`, tag.ID)
	_, per, err = m.NodeDrift(n)
	require.NoError(t, err)
	require.Len(t, per, 2, "a baseline for a tag the node lacks does not apply")
}

func TestErrorsAreDistinct(t *testing.T) {
	require.False(t, errors.Is(ErrInvalid, ErrExists))
}

// Reads compare stored UTC times; a server clock east of UTC must not make
// fresh evidence look stale.
func TestCountsWithNonUTCClock(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	m.now = func() time.Time { return f.clk.now().In(time.FixedZone("UTC+2", 2*3600)) }
	n := f.node("N")
	s := NewStore(f.db)
	s.now = f.clk.now
	s.Ingest(n.ID, f.env.ID, []types.LogResultData{snap(QueryPrefix+"gpu", f.clk.now().Add(-time.Minute).Unix(), `[{"driver":"550.54"}]`)})
	b := f.baseline("drivers", "gpu", gpuExpected, 0)
	f.sweep()
	counts, err := m.Counts(b, noScope)
	require.NoError(t, err)
	require.Equal(t, Counts{Drifted: 1}, counts)
	filter, err := m.DriftedFilter(f.env.ID)
	require.NoError(t, err)
	var ids []uint
	require.NoError(t, filter(f.db.Table("osquery_nodes")).Pluck("osquery_nodes.id", &ids).Error)
	require.Equal(t, []uint{n.ID}, ids)
}

func TestEvidenceOtherEnvironmentNotFound(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	n := f.node("N")
	f.evidence(n, "gpu", `[]`, time.Minute)
	_, err := m.Evidence(n.ID, f.env.ID, "gpu")
	require.NoError(t, err)
	_, err = m.Evidence(n.ID, f.env.ID+1, "gpu")
	require.ErrorIs(t, err, ErrNotFound)
}
