package nodes

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const day = 24 * time.Hour

func setupArchive(t *testing.T) (*gorm.DB, *NodeManager) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "nodes.db")), &gorm.Config{})
	require.NoError(t, err)
	mgr := CreateNodes(db)
	t.Cleanup(mgr.Cache.Close)
	return db, mgr
}

// seedNode creates a node of environment envID last seen, and last updated,
// that long ago.
func seedNode(t *testing.T, db *gorm.DB, uuid string, envID uint, seen, updated time.Duration) OsqueryNode {
	t.Helper()
	node := OsqueryNode{UUID: uuid, NodeKey: "key-" + uuid, Hostname: "host-" + uuid, EnvironmentID: envID, LastSeen: time.Now().Add(-seen)}
	if seen < 0 {
		node.LastSeen = time.Time{}
	}
	require.NoError(t, db.Create(&node).Error)
	require.NoError(t, db.Model(&node).UpdateColumn("updated_at", time.Now().Add(-updated)).Error)
	return node
}

func nodeUUIDs(t *testing.T, db *gorm.DB) (uuids []string) {
	t.Helper()
	require.NoError(t, db.Model(&OsqueryNode{}).Order("uuid").Pluck("uuid", &uuids).Error)
	return uuids
}

func TestArchiveStaleNodes(t *testing.T) {
	db, mgr := setupArchive(t)
	seedNode(t, db, "A-RECENT", 1, time.Hour, 90*day)
	seedNode(t, db, "B-ALMOST", 1, 29*day, 90*day)
	seedNode(t, db, "C-STALE", 1, 31*day, 31*day)
	seedNode(t, db, "D-REENROLLED", 1, 90*day, time.Minute) // enrolling again leaves last_seen alone
	seedNode(t, db, "E-NEVERSEEN", 1, -1, 31*day)
	seedNode(t, db, "F-JUSTENROLLED", 1, -1, time.Minute)
	seedNode(t, db, "G-OTHERENV", 2, 90*day, 90*day)

	status, err := mgr.AutoArchiveStatus(1, 30, 72)
	require.NoError(t, err)
	require.Equal(t, AutoArchive{Days: 30, StaleNodes: 2}, status)

	var archived []string
	count, err := mgr.ArchiveStaleNodes(1, 30, 72, func(n OsqueryNode) { archived = append(archived, n.UUID) })
	require.NoError(t, err)
	require.Equal(t, 2, count)
	require.Equal(t, []string{"C-STALE", "E-NEVERSEEN"}, archived)
	require.Equal(t, []string{"A-RECENT", "B-ALMOST", "D-REENROLLED", "F-JUSTENROLLED", "G-OTHERENV"}, nodeUUIDs(t, db))
	var copies []ArchiveOsqueryNode
	require.NoError(t, db.Order("uuid").Find(&copies).Error)
	require.Len(t, copies, 2)
	require.Equal(t, "inactive", copies[0].Trigger)
	require.Equal(t, "host-C-STALE", copies[0].Hostname)

	count, err = mgr.ArchiveStaleNodes(1, 30, 72, nil)
	require.NoError(t, err)
	require.Zero(t, count)
}

// When osctrl was down every node looks stale. That must not empty an environment.
func TestArchiveStaleNodesPausesWhenNoNodeChecksIn(t *testing.T) {
	db, mgr := setupArchive(t)
	seedNode(t, db, "A", 1, 31*day, 31*day)
	seedNode(t, db, "B", 1, 25*time.Hour, 31*day)
	seedNode(t, db, "C", 2, time.Minute, 31*day)

	status, err := mgr.AutoArchiveStatus(1, 30, 72)
	require.NoError(t, err)
	require.Equal(t, AutoArchive{Days: 30, StaleNodes: 1, Paused: true}, status)
	count, err := mgr.ArchiveStaleNodes(1, 30, 72, nil)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, []string{"A", "B", "C"}, nodeUUIDs(t, db))
}

func TestArchiveStaleNodesNeedsAPolicy(t *testing.T) {
	db, mgr := setupArchive(t)
	seedNode(t, db, "A", 1, 900*day, 900*day)
	seedNode(t, db, "B", 1, time.Minute, 900*day)
	for _, days := range []int64{0, -1} {
		status, err := mgr.AutoArchiveStatus(1, days, 72)
		require.NoError(t, err)
		require.Equal(t, AutoArchive{}, status)
		count, err := mgr.ArchiveStaleNodes(1, days, 72, nil)
		require.NoError(t, err)
		require.Zero(t, count)
	}
}

// A node the environment still counts as active is never archived.
func TestArchiveStaleNodesKeepsActiveNodes(t *testing.T) {
	db, mgr := setupArchive(t)
	seedNode(t, db, "A", 1, 20*day, 60*day)
	seedNode(t, db, "B", 1, time.Minute, 60*day)
	count, err := mgr.ArchiveStaleNodes(1, 7, 30*24, nil)
	require.NoError(t, err)
	require.Zero(t, count)
	count, err = mgr.ArchiveStaleNodes(1, 7, 24, nil)
	require.NoError(t, err)
	require.Equal(t, 1, count)
}

// A node that checks in after the sweep listed it stays.
func TestArchiveStaleNodesRechecksEachNode(t *testing.T) {
	db, mgr := setupArchive(t)
	seedNode(t, db, "A", 1, 60*day, 60*day)
	b := seedNode(t, db, "B", 1, 60*day, 60*day)
	seedNode(t, db, "C", 1, time.Minute, 60*day)
	count, err := mgr.ArchiveStaleNodes(1, 30, 72, func(OsqueryNode) {
		require.NoError(t, mgr.UpdateLastSeen(b.ID, time.Now()))
	})
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, []string{"B", "C"}, nodeUUIDs(t, db))
	var copies int64
	require.NoError(t, db.Model(&ArchiveOsqueryNode{}).Count(&copies).Error)
	require.EqualValues(t, 1, copies)
}

// A sweep goes through more than one batch.
func TestArchiveStaleNodesBatches(t *testing.T) {
	db, mgr := setupArchive(t)
	old := time.Now().Add(-60 * day)
	stale := make([]OsqueryNode, archiveBatch+1)
	for i := range stale {
		stale[i] = OsqueryNode{EnvironmentID: 1, LastSeen: old, UpdatedAt: old}
	}
	require.NoError(t, db.CreateInBatches(&stale, 100).Error)
	seedNode(t, db, "LIVE", 1, time.Minute, 60*day)
	count, err := mgr.ArchiveStaleNodes(1, 30, 72, nil)
	require.NoError(t, err)
	require.Equal(t, archiveBatch+1, count)
	require.Equal(t, []string{"LIVE"}, nodeUUIDs(t, db))
}
