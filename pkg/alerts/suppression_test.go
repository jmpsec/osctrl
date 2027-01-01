package alerts

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func futureWindow(now time.Time, d time.Duration) (time.Time, time.Time) {
	return now.Add(-time.Minute), now.Add(d)
}

func TestSilenceValidation(t *testing.T) {
	now := time.Now().UTC()
	valid := AlertSilence{
		Owner: "on-call", Reason: "maintenance",
		StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour),
	}
	require.NoError(t, ValidateSilence(valid, now))

	cases := map[string]func(*AlertSilence){
		"owner":  func(s *AlertSilence) { s.Owner = " " },
		"reason": func(s *AlertSilence) { s.Reason = "" },
		"end":    func(s *AlertSilence) { s.EndsAt = s.StartsAt },
		"past": func(s *AlertSilence) {
			s.StartsAt = now.Add(-2 * time.Hour)
			s.EndsAt = now.Add(-time.Hour)
		},
	}
	for name, mutate := range cases {
		s := valid
		mutate(&s)
		require.ErrorIs(t, ValidateSilence(s, now), ErrInvalidSilence, name)
	}
	require.ErrorIs(t, ValidateSilence(AlertSilence{Owner: "x", Reason: "y", EndsAt: now.Add(time.Hour)}, now), ErrInvalidSilence, "missing start")
}

func TestAcknowledgementValidation(t *testing.T) {
	now := time.Now().UTC()
	valid := AlertAcknowledgement{RuleID: 7, Owner: "alice", ExpiresAt: now.Add(time.Hour)}
	require.NoError(t, ValidateAcknowledgement(valid, now))

	cases := map[string]func(*AlertAcknowledgement){
		"owner":  func(a *AlertAcknowledgement) { a.Owner = "" },
		"rule":   func(a *AlertAcknowledgement) { a.RuleID = 0 },
		"expiry": func(a *AlertAcknowledgement) { a.ExpiresAt = now.Add(-time.Minute) },
	}
	for name, mutate := range cases {
		a := valid
		mutate(&a)
		require.ErrorIs(t, ValidateAcknowledgement(a, now), ErrInvalidAcknowledgement, name)
	}
}

func TestSilenceMatchesByScopeAndWindow(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)

	sil, err := m.CreateSilence(AlertSilence{
		EnvironmentID: 10, RuleID: 7, NodeUUID: "NODE-A", Entity: "NODE-A:q",
		Owner: "on-call", Reason: "upgrade", StartsAt: startsAt, EndsAt: endsAt,
	})
	require.NoError(t, err)
	require.Equal(t, "on-call", sil.Owner)

	hit := Hit{RuleID: 7, EnvironmentID: 10, NodeUUID: "NODE-A", Entity: "NODE-A:q"}
	sup, err := m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.NotNil(t, sup)
	require.Equal(t, HistoryOutcomeSilenced, sup.Kind)
	require.Equal(t, sil.ID, sup.ID)

	for name, h := range map[string]Hit{
		"other env":  {RuleID: 7, EnvironmentID: 11, NodeUUID: "NODE-A", Entity: "NODE-A:q"},
		"other rule": {RuleID: 8, EnvironmentID: 10, NodeUUID: "NODE-A", Entity: "NODE-A:q"},
		"other node": {RuleID: 7, EnvironmentID: 10, NodeUUID: "NODE-B", Entity: "NODE-A:q"},
		"other ent":  {RuleID: 7, EnvironmentID: 10, NodeUUID: "NODE-A", Entity: "NODE-A:z"},
	} {
		sup, err := m.ActiveSuppression(h, now)
		require.NoError(t, err)
		require.Nil(t, sup, name)
	}

	// The window is half-open: it is active before ends_at and inactive at it.
	sup, err = m.ActiveSuppression(hit, endsAt.Add(-time.Second))
	require.NoError(t, err)
	require.NotNil(t, sup)
	sup, err = m.ActiveSuppression(hit, endsAt)
	require.NoError(t, err)
	require.Nil(t, sup)
}

func TestMaintenanceWindowNotActiveUntilStart(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	sil, err := m.CreateSilence(AlertSilence{
		Owner: "on-call", Reason: "scheduled maintenance",
		StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour),
	})
	require.NoError(t, err)

	hit := Hit{RuleID: 1, EnvironmentID: 2, Entity: "n:q"}
	sup, err := m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.Nil(t, sup, "future window must not silence yet")

	sup, err = m.ActiveSuppression(hit, sil.StartsAt)
	require.NoError(t, err)
	require.NotNil(t, sup)
}

func TestAcknowledgementMatchesAndExpires(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	ack, err := m.CreateAcknowledgement(AlertAcknowledgement{
		EnvironmentID: 10, RuleID: 7, NodeUUID: "NODE-A", Entity: "NODE-A:q",
		Owner: "alice", Note: "investigating", ExpiresAt: now.Add(time.Hour),
	})
	require.NoError(t, err)

	hit := Hit{RuleID: 7, EnvironmentID: 10, NodeUUID: "NODE-A", Entity: "NODE-A:q"}
	sup, err := m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.NotNil(t, sup)
	require.Equal(t, HistoryOutcomeAcknowledged, sup.Kind)
	require.Equal(t, ack.ID, sup.ID)

	sup, err = m.ActiveSuppression(hit, ack.ExpiresAt)
	require.NoError(t, err)
	require.Nil(t, sup, "expired acknowledgement must not suppress")

	// An acknowledgement is rule-specific.
	sup, err = m.ActiveSuppression(Hit{RuleID: 8, EnvironmentID: 10, Entity: "NODE-A:q"}, now)
	require.NoError(t, err)
	require.Nil(t, sup)
}

func TestAcknowledgementWinsOverSilence(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	_, err := m.CreateSilence(AlertSilence{
		RuleID: 7, Owner: "on-call", Reason: "window", StartsAt: startsAt, EndsAt: endsAt,
	})
	require.NoError(t, err)
	ack, err := m.CreateAcknowledgement(AlertAcknowledgement{
		RuleID: 7, Owner: "alice", ExpiresAt: now.Add(time.Hour),
	})
	require.NoError(t, err)

	sup, err := m.ActiveSuppression(Hit{RuleID: 7}, now)
	require.NoError(t, err)
	require.NotNil(t, sup)
	require.Equal(t, HistoryOutcomeAcknowledged, sup.Kind)
	require.Equal(t, ack.ID, sup.ID)
}

func TestDeleteSuppressionRevokes(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	sil, err := m.CreateSilence(AlertSilence{RuleID: 7, Owner: "on-call", Reason: "window", StartsAt: startsAt, EndsAt: endsAt})
	require.NoError(t, err)
	ack, err := m.CreateAcknowledgement(AlertAcknowledgement{RuleID: 7, Owner: "alice", ExpiresAt: now.Add(time.Hour)})
	require.NoError(t, err)

	hit := Hit{RuleID: 7}
	require.NoError(t, m.DeleteSilence(sil.ID))
	sup, err := m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.Equal(t, HistoryOutcomeAcknowledged, sup.Kind, "silence deletion must leave the acknowledgement")

	require.NoError(t, m.DeleteAcknowledgement(ack.ID))
	sup, err = m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.Nil(t, sup)

	require.ErrorIs(t, m.DeleteSilence(sil.ID), ErrSilenceNotFound)
	require.ErrorIs(t, m.DeleteAcknowledgement(ack.ID), ErrAcknowledgementNotFound)
}

func TestWorkerSuppressesSilencedHitAndRecordsHistory(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	_, err := m.CreateSilence(AlertSilence{
		EnvironmentID: 10, RuleID: 7, Owner: "on-call", Reason: "window",
		StartsAt: startsAt, EndsAt: endsAt,
	})
	require.NoError(t, err)

	sink := &recordingSink{}
	w := NewSyncWorker(NewStore(), nil, m, sink)
	w.now = func() time.Time { return now }
	w.Enqueue([]Hit{{
		RuleID: 7, RuleName: "sudoers", EnvironmentID: 10, Environment: "prod",
		NodeUUID: "NODE-A", Entity: "NODE-A:q", Detail: "changed",
	}})

	require.Equal(t, 0, sink.count(), "silenced hit must not reach a channel")
	require.EqualValues(t, 1, w.metrics.Silenced.Load())
	require.EqualValues(t, 0, w.metrics.Dispatched.Load())

	rows, err := m.RecentHistory(10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, HistoryOutcomeSilenced, rows[0].Outcome)
	require.Equal(t, "on-call", rows[0].SuppressedBy)
}

func TestWorkerSuppressesAcknowledgedHit(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	_, err := m.CreateAcknowledgement(AlertAcknowledgement{
		EnvironmentID: 10, RuleID: 7, Owner: "alice", Note: "investigating",
		ExpiresAt: now.Add(time.Hour),
	})
	require.NoError(t, err)

	sink := &recordingSink{}
	w := NewSyncWorker(NewStore(), nil, m, sink)
	w.now = func() time.Time { return now }
	w.Enqueue([]Hit{{
		RuleID: 7, RuleName: "sudoers", EnvironmentID: 10, Environment: "prod",
		NodeUUID: "NODE-A", Entity: "NODE-A:q", Detail: "changed",
	}})
	require.Equal(t, 0, sink.count())
	require.EqualValues(t, 1, w.metrics.Acknowledged.Load())

	rows, err := m.RecentHistory(10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, HistoryOutcomeAcknowledged, rows[0].Outcome)
	require.Equal(t, "alice", rows[0].SuppressedBy)
}

func TestSilencedHitDoesNotConsumeCooldown(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	sil, err := m.CreateSilence(AlertSilence{
		EnvironmentID: 10, RuleID: 7, Owner: "on-call", Reason: "window",
		StartsAt: startsAt, EndsAt: endsAt,
	})
	require.NoError(t, err)

	gate := &countingGate{allowed: map[string]bool{}}
	sink := &recordingSink{}
	w := NewSyncWorker(NewStore(), gate, m, sink)
	w.now = func() time.Time { return now }
	hit := Hit{
		RuleID: 7, RuleName: "sudoers", EnvironmentID: 10, Environment: "prod",
		NodeUUID: "NODE-A", Entity: "NODE-A:q", Detail: "changed",
	}
	w.Enqueue([]Hit{hit})
	require.Equal(t, 0, sink.count())
	require.EqualValues(t, 0, w.metrics.Collapsed.Load(), "a silenced hit must not consume the claim")

	// Revoking the silence must let the same hit dispatch: the muted one left
	// the cooldown window untouched.
	require.NoError(t, m.DeleteSilence(sil.ID))
	w.Enqueue([]Hit{hit})
	require.Equal(t, 1, sink.count())
	require.EqualValues(t, 1, w.metrics.Dispatched.Load())
}

func TestSuppressionAuditClaimIsRateLimited(t *testing.T) {
	server := miniredis.RunT(t)
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: server.Addr()}), "")
	t.Cleanup(func() { _ = client.Close() })
	state := NewState(client)
	state.now = func() time.Time { return time.Unix(1_700_000_000, 0) }

	hit := Hit{RuleID: 7, Entity: "NODE-A:q"}
	ok, err := state.ClaimSuppressionAudit(t.Context(), hit, 42)
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = state.ClaimSuppressionAudit(t.Context(), hit, 42)
	require.NoError(t, err)
	require.False(t, ok, "second suppressed hit inside the window must not write history")

	// A different detail on the same rule+entity still collapses: the audit
	// key deliberately omits the detail hash.
	other := hit
	other.Detail = "different"
	ok, err = state.ClaimSuppressionAudit(t.Context(), other, 42)
	require.NoError(t, err)
	require.False(t, ok)
}
