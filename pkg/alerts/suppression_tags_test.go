package alerts

import (
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/stretchr/testify/require"
)

// seedTagScope creates two tags in environment 10, "patching" and "retired",
// and two nodes: NODE-A carries both, NODE-B carries only "retired".
func seedTagScope(t *testing.T, m *Manager) (patching, retired tags.AdminTag, nodeA, nodeB nodes.OsqueryNode) {
	t.Helper()
	patching = tags.AdminTag{Name: "patching", EnvironmentID: 10}
	retired = tags.AdminTag{Name: "retired", EnvironmentID: 10}
	require.NoError(t, m.DB.Create(&patching).Error)
	require.NoError(t, m.DB.Create(&retired).Error)
	nodeA = nodes.OsqueryNode{UUID: "NODE-A", EnvironmentID: 10, Environment: "prod"}
	nodeB = nodes.OsqueryNode{UUID: "NODE-B", EnvironmentID: 10, Environment: "prod"}
	require.NoError(t, m.DB.Create(&nodeA).Error)
	require.NoError(t, m.DB.Create(&nodeB).Error)
	for _, tn := range []tags.TaggedNode{
		{Tag: patching.Name, AdminTagID: patching.ID, NodeID: nodeA.ID},
		{Tag: retired.Name, AdminTagID: retired.ID, NodeID: nodeA.ID},
		{Tag: retired.Name, AdminTagID: retired.ID, NodeID: nodeB.ID},
	} {
		require.NoError(t, m.DB.Create(&tn).Error)
	}
	return patching, retired, nodeA, nodeB
}

func TestSilenceMatchesNodesCarryingTheTag(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	patching, retired, _, _ := seedTagScope(t, m)

	// An unscoped silence with a tag: every rule, every environment, only
	// the nodes that carry the tag.
	sil, err := m.CreateSilence(AlertSilence{TagID: patching.ID, Owner: "on-call", Reason: "patch window", StartsAt: startsAt, EndsAt: endsAt})
	require.NoError(t, err)
	require.Equal(t, patching.ID, sil.TagID)

	for name, tc := range map[string]struct {
		hit   Hit
		muted bool
	}{
		"tagged node":        {Hit{RuleID: 1, EnvironmentID: 10, NodeUUID: "NODE-A"}, true},
		"untagged node":      {Hit{RuleID: 1, EnvironmentID: 10, NodeUUID: "NODE-B"}, false},
		"unknown node":       {Hit{RuleID: 1, EnvironmentID: 10, NodeUUID: "NODE-Z"}, false},
		"hit without a node": {Hit{RuleID: 1, EnvironmentID: 10}, false},
	} {
		sup, err := m.ActiveSuppression(tc.hit, now)
		require.NoError(t, err, name)
		if tc.muted {
			require.NotNil(t, sup, name)
			require.Equal(t, sil.ID, sup.ID, name)
		} else {
			require.Nil(t, sup, name)
		}
	}
	// The tag narrows; it does not widen. Every other scope column still
	// has to match on its own. (This silence uses the other tag and the
	// node that carries only it, so the unscoped one above cannot match.)
	narrow, err := m.CreateSilence(AlertSilence{TagID: retired.ID, RuleID: 7, Owner: "on-call", Reason: "one rule", StartsAt: startsAt, EndsAt: endsAt})
	require.NoError(t, err)
	sup, err := m.ActiveSuppression(Hit{RuleID: 8, EnvironmentID: 10, NodeUUID: "NODE-B"}, now)
	require.NoError(t, err)
	require.Nil(t, sup)
	sup, err = m.ActiveSuppression(Hit{RuleID: 7, EnvironmentID: 10, NodeUUID: "NODE-B"}, now)
	require.NoError(t, err)
	require.NotNil(t, sup)
	require.Equal(t, narrow.ID, sup.ID)
}

func TestSilenceTagMustExist(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)

	_, err := m.CreateSilence(AlertSilence{TagID: 999, Owner: "on-call", Reason: "x", StartsAt: startsAt, EndsAt: endsAt})
	require.ErrorIs(t, err, ErrInvalidSilence)
	require.ErrorContains(t, err, "tag 999 does not exist")
	// Tag 0 is "no tag scope", not a missing tag.
	_, err = m.CreateSilence(AlertSilence{Owner: "on-call", Reason: "x", StartsAt: startsAt, EndsAt: endsAt})
	require.NoError(t, err)
}

// Deleting a tag removes its admin_tags row but leaves tagged_nodes rows
// behind. A silence that named the tag must stop matching at once rather
// than keep muting the nodes that carried it.
func TestDeletedTagStopsMatching(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	_, retired, _, _ := seedTagScope(t, m)

	sil, err := m.CreateSilence(AlertSilence{TagID: retired.ID, Owner: "on-call", Reason: "retired boxes", StartsAt: startsAt, EndsAt: endsAt})
	require.NoError(t, err)
	hit := Hit{RuleID: 1, EnvironmentID: 10, NodeUUID: "NODE-B"}
	sup, err := m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.NotNil(t, sup)
	require.Equal(t, sil.ID, sup.ID)

	// TagManager.Delete is a hard delete of the tag row.
	require.NoError(t, m.DB.Unscoped().Delete(&retired).Error)
	var taggedLeft int64
	require.NoError(t, m.DB.Model(&tags.TaggedNode{}).Where("admin_tag_id = ?", retired.ID).Count(&taggedLeft).Error)
	require.Positive(t, taggedLeft, "the join rows outlive the tag; this test depends on it")

	sup, err = m.ActiveSuppression(hit, now)
	require.NoError(t, err)
	require.Nil(t, sup, "a silence for a deleted tag must not match")
}

func TestTagNames(t *testing.T) {
	m := newTestManager(t)
	patching, retired, _, _ := seedTagScope(t, m)

	names, err := m.TagNames([]uint{patching.ID, retired.ID, 999})
	require.NoError(t, err)
	require.Equal(t, map[uint]string{patching.ID: "patching", retired.ID: "retired"}, names)

	require.NoError(t, m.DB.Unscoped().Delete(&retired).Error)
	names, err = m.TagNames([]uint{patching.ID, retired.ID})
	require.NoError(t, err)
	require.Equal(t, map[uint]string{patching.ID: "patching"}, names)

	names, err = m.TagNames(nil)
	require.NoError(t, err)
	require.Empty(t, names)
}

// Silences without a tag keep matching exactly as before the column
// existed: the tag clause is true for tag_id 0 whatever the hit.
func TestUntaggedSilencesUnaffectedByTagClause(t *testing.T) {
	m := newTestManager(t)
	now := time.Now().UTC()
	startsAt, endsAt := futureWindow(now, time.Hour)
	_, err := m.CreateSilence(AlertSilence{EnvironmentID: 10, Owner: "on-call", Reason: "everything", StartsAt: startsAt, EndsAt: endsAt})
	require.NoError(t, err)
	for name, hit := range map[string]Hit{
		"node":    {RuleID: 1, EnvironmentID: 10, NodeUUID: "NODE-A"},
		"no node": {RuleID: 1, EnvironmentID: 10},
	} {
		sup, err := m.ActiveSuppression(hit, now)
		require.NoError(t, err, name)
		require.NotNil(t, sup, name)
	}
	var stored AlertSilence
	require.NoError(t, m.DB.First(&stored, "reason = ?", "everything").Error)
	require.Zero(t, stored.TagID)
}
