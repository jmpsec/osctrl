package alerts

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// newDigestState builds a Redis-backed state on miniredis with a fixed clock.
func newDigestState(t *testing.T, now time.Time) *State {
	t.Helper()
	server := miniredis.RunT(t)
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: server.Addr()}), "")
	t.Cleanup(func() { _ = client.Close() })
	state := NewState(client)
	state.now = func() time.Time { return now }
	return state
}

// TestClaimGroupsByDimension proves GroupBy narrows the cooldown key: a wider
// group collapses hits that the default detail dimension sends separately.
func TestClaimGroupsByDimension(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	t.Run("detail keeps different details apart", func(t *testing.T) {
		state := newDigestState(t, now)
		h := Hit{RuleID: 1, Entity: "E", Detail: "one"}
		ok, err := state.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok)
		h.Detail = "two"
		ok, err = state.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok, "different details must alert separately by default")
	})

	t.Run("entity collapses different details", func(t *testing.T) {
		state := newDigestState(t, now)
		h := Hit{RuleID: 2, Entity: "E", Detail: "one", GroupBy: GroupByEntity}
		ok, err := state.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok)
		h.Detail = "two"
		ok, err = state.Claim(ctx, h)
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("node collapses entities on one node", func(t *testing.T) {
		state := newDigestState(t, now)
		h := Hit{RuleID: 3, NodeUUID: "N1", Entity: "E1", Detail: "one", GroupBy: GroupByNode}
		ok, err := state.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok)
		h.Entity = "E2"
		h.Detail = "two"
		ok, err = state.Claim(ctx, h)
		require.NoError(t, err)
		require.False(t, ok)
		h.NodeUUID = "N2"
		ok, err = state.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok, "a different node must alert separately")
	})

	t.Run("rule collapses the whole fleet", func(t *testing.T) {
		state := newDigestState(t, now)
		h := Hit{RuleID: 4, NodeUUID: "N1", Entity: "E1", Detail: "one", GroupBy: GroupByRule}
		ok, err := state.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok)
		h.NodeUUID = "N2"
		h.Entity = "E2"
		h.Detail = "two"
		ok, err = state.Claim(ctx, h)
		require.NoError(t, err)
		require.False(t, ok)
	})
}

func TestDigestBuffersAndFlushesOneSummary(t *testing.T) {
	m := newTestManager(t)
	now := time.Unix(1_700_000_000, 0)
	state := newDigestState(t, now)
	sink := &recordingSink{}
	w := NewSyncWorker(NewStore(), state, m, sink)
	w.now = func() time.Time { return now }

	first := Hit{
		RuleID: 11, RuleName: "noisy", EnvironmentID: 3, Environment: "prod",
		NodeUUID: "N1", Entity: "N1:q", Detail: "first match",
		GroupBy: GroupByEntity, DigestMinutes: 15,
	}
	second := first
	second.Detail = "second match"
	w.Enqueue([]Hit{first, second})

	require.Equal(t, 0, sink.count(), "digest hits must not notify immediately")
	require.EqualValues(t, 2, w.metrics.Digested.Load())
	require.EqualValues(t, 0, w.metrics.Dispatched.Load())

	w.now = func() time.Time { return now.Add(10 * time.Minute) }
	require.Equal(t, 0, w.FlushDigests(context.Background()), "window is not due yet")

	w.now = func() time.Time { return now.Add(16 * time.Minute) }
	require.Equal(t, 1, w.FlushDigests(context.Background()))
	require.Equal(t, 1, sink.count())
	require.EqualValues(t, 1, w.metrics.DigestsSent.Load())
	require.EqualValues(t, 0, w.metrics.DigestFailed.Load())

	sent := sink.hits[0]
	require.Equal(t, 2, sent.DigestCount)
	require.Equal(t, 15, sent.DigestMinutes)
	require.Contains(t, sent.Detail, "2 matches")
	require.Contains(t, sent.Detail, "first match")

	// The window was claimed and removed: a second pass sends nothing.
	require.Equal(t, 0, w.FlushDigests(context.Background()))

	rows, err := m.RecentHistory(10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, 2, rows[0].DigestCount)
	require.Equal(t, 15, rows[0].DigestMinutes)
}

func TestDigestFailureRequeuesAndRetries(t *testing.T) {
	m := newTestManager(t)
	now := time.Unix(1_700_000_000, 0)
	state := newDigestState(t, now)
	sink := &recordingSink{err: errors.New("relay down")}
	w := NewSyncWorker(NewStore(), state, m, sink)
	w.now = func() time.Time { return now }

	h := Hit{RuleID: 12, RuleName: "noisy", Environment: "prod", Entity: "E", Detail: "d", DigestMinutes: 5}
	w.Enqueue([]Hit{h})
	w.now = func() time.Time { return now.Add(6 * time.Minute) }
	require.Equal(t, 1, w.FlushDigests(context.Background()))
	require.EqualValues(t, 1, w.metrics.DigestFailed.Load())
	require.EqualValues(t, 0, w.metrics.DigestsSent.Load())

	// The requeued window is retried after the retry delay and delivers the
	// original count.
	sink.err = nil
	w.now = func() time.Time { return now.Add(7 * time.Minute) }
	require.Equal(t, 1, w.FlushDigests(context.Background()))
	require.Equal(t, 1, sink.hits[0].DigestCount)
	require.EqualValues(t, 1, w.metrics.DigestsSent.Load())
}

func TestDigestRequeuedMergesWithReopenedWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	state := newDigestState(t, now)
	ctx := context.Background()

	base := Hit{RuleID: 13, Entity: "E", Detail: "d", GroupBy: GroupByEntity, DigestMinutes: 5}
	_, err := state.AddDigest(ctx, base)
	require.NoError(t, err)
	_, err = state.AddDigest(ctx, base)
	require.NoError(t, err)

	hits, err := state.ClaimDueDigests(ctx, now.Add(6*time.Minute), 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, 2, hits[0].DigestCount)

	// A hit opens a new window for the same key while the claim is in flight.
	_, err = state.AddDigest(ctx, base)
	require.NoError(t, err)

	require.NoError(t, state.RequeueDigest(ctx, hits[0]))
	hits, err = state.ClaimDueDigests(ctx, now.Add(7*time.Minute), 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, 3, hits[0].DigestCount, "the failed digest's count merges into the reopened window")
}

func TestDigestSuppressedAtFlushIsAudited(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	state := newDigestState(t, now)
	sink := &recordingSink{}
	w := NewSyncWorker(NewStore(), state, m, sink)
	w.now = func() time.Time { return now }

	h := Hit{
		RuleID: 14, RuleName: "noisy", EnvironmentID: 10, Environment: "prod",
		NodeUUID: "N1", Entity: "E", Detail: "d", DigestMinutes: 5,
	}
	w.Enqueue([]Hit{h})
	require.EqualValues(t, 1, w.metrics.Digested.Load())

	startsAt, endsAt := futureWindow(now, time.Hour)
	_, err := m.CreateSilence(AlertSilence{
		EnvironmentID: 10, RuleID: 14, Owner: "on-call", Reason: "window",
		StartsAt: startsAt, EndsAt: endsAt,
	})
	require.NoError(t, err)

	w.now = func() time.Time { return now.Add(6 * time.Minute) }
	w.FlushDigests(context.Background())
	require.Equal(t, 0, sink.count(), "a silence created after buffering still mutes the digest")
	require.EqualValues(t, 1, w.metrics.Silenced.Load())

	rows, err := m.RecentHistory(10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, HistoryOutcomeSilenced, rows[0].Outcome)
	require.Equal(t, 1, rows[0].DigestCount)
}

func TestDigestSkipsActionHitsAndDisabledWindows(t *testing.T) {
	m := newTestManager(t)
	now := time.Unix(1_700_000_000, 0)
	state := newDigestState(t, now)
	sink := &recordingSink{}
	w := NewSyncWorker(NewStore(), state, m, sink)
	w.now = func() time.Time { return now }

	// A rule with no digest window notifies immediately.
	w.Enqueue([]Hit{{RuleID: 15, Entity: "E", Detail: "d"}})
	require.Equal(t, 1, sink.count())

	// A hit with buttons must stay individual: a digest would drop them.
	w.Enqueue([]Hit{{
		RuleID: 16, Entity: "E", Detail: "d", DigestMinutes: 15,
		Actions: []HitAction{{ID: "approve", Label: "Approve"}},
	}})
	require.Equal(t, 2, sink.count())
	require.EqualValues(t, 0, w.metrics.Digested.Load())
}

func TestRuleGroupingAndDigestValidation(t *testing.T) {
	m := newTestManager(t)

	rule := AlertRule{
		Name: "node-state", Source: SourceNodeInactive, GroupBy: "", DigestMinutes: 30, Enabled: true,
	}
	created, err := m.CreateRule(rule)
	require.NoError(t, err)
	require.Equal(t, GroupByDetail, created.GroupBy, "empty grouping stores the default")

	created.GroupBy = GroupByRule
	created.DigestMinutes = 60
	updated, err := m.UpdateRule(created.ID, created)
	require.NoError(t, err)
	require.Equal(t, GroupByRule, updated.GroupBy)
	require.Equal(t, 60, updated.DigestMinutes)

	bad := rule
	bad.Name = "bad-group"
	bad.GroupBy = "hostname"
	_, err = m.CreateRule(bad)
	require.ErrorIs(t, err, ErrInvalidRule)
	require.Contains(t, err.Error(), "group_by")

	bad = rule
	bad.Name = "bad-digest"
	bad.DigestMinutes = MaxDigestMinutes + 1
	_, err = m.CreateRule(bad)
	require.ErrorIs(t, err, ErrInvalidRule)
	require.Contains(t, err.Error(), "digest_minutes")

	bad.GroupBy = ""
	bad.DigestMinutes = -1
	_, err = m.CreateRule(bad)
	require.ErrorIs(t, err, ErrInvalidRule)
	require.Contains(t, err.Error(), "digest_minutes")
}
