package nodes

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestArchiveNodes(t *testing.T) {
	db, mgr := setupArchive(t)
	seedNode(t, db, "A", 1, time.Minute, 0)
	seedNode(t, db, "B", 1, 90*day, 0)
	seedNode(t, db, "C", 1, 90*day, 0)
	seedNode(t, db, "OTHER", 2, 90*day, 0)
	brief := func(results []ArchiveResult) (out []string) {
		for _, r := range results {
			line := r.UUID + " " + r.Hostname + " " + r.Status
			if r.Active {
				line += " active"
			}
			out = append(out, line)
		}
		return
	}
	asked := []string{"b", " A ", "OTHER", "B", "nope", ""}

	preview, err := mgr.ArchiveNodes(1, asked, 72, true, func(OsqueryNode) { t.Fatal("a preview archives nothing") })
	require.NoError(t, err)
	require.Equal(t, []string{"B host-B ready", "A host-A ready active", "OTHER  not_found", "NOPE  not_found"}, brief(preview))
	require.Equal(t, []string{"A", "B", "C", "OTHER"}, nodeUUIDs(t, db))

	var archived []string
	results, err := mgr.ArchiveNodes(1, asked, 72, false, func(n OsqueryNode) { archived = append(archived, n.UUID) })
	require.NoError(t, err)
	require.Equal(t, []string{"B host-B archived", "A host-A archived active", "OTHER  not_found", "NOPE  not_found"}, brief(results))
	require.Equal(t, []string{"B", "A"}, archived)
	require.Equal(t, []string{"C", "OTHER"}, nodeUUIDs(t, db))
	var copies []ArchiveOsqueryNode
	require.NoError(t, db.Order("id").Find(&copies).Error)
	require.Len(t, copies, 2)
	require.Equal(t, "delete", copies[0].Trigger)
	require.Equal(t, "host-B", copies[0].Hostname)
}

// One node that cannot be archived does not stop the others.
func TestArchiveNodesReportsFailures(t *testing.T) {
	db, mgr := setupArchive(t)
	for _, uuid := range []string{"A", "B", "C"} {
		seedNode(t, db, uuid, 1, 90*day, 0)
	}
	require.NoError(t, db.Exec(`CREATE TRIGGER no_b BEFORE INSERT ON archive_osquery_nodes WHEN NEW.uuid = 'B' BEGIN SELECT RAISE(ABORT, 'disk full'); END`).Error)
	results, err := mgr.ArchiveNodes(1, []string{"A", "B", "C"}, 72, false, nil)
	require.NoError(t, err)
	require.Equal(t, []string{ArchiveDone, ArchiveFailed, ArchiveDone}, []string{results[0].Status, results[1].Status, results[2].Status})
	require.Equal(t, []string{"B"}, nodeUUIDs(t, db), "a node without an archive copy is not deleted")
}

func TestArchiveNodesLimit(t *testing.T) {
	_, mgr := setupArchive(t)
	_, err := mgr.ArchiveNodes(1, make([]string, MaxArchiveNodes+1), 72, true, nil)
	require.ErrorIs(t, err, ErrArchiveRequest)
	_, err = mgr.ArchiveNodes(1, []string{" "}, 72, true, nil)
	require.ErrorIs(t, err, ErrArchiveRequest)
}

// Two people deleting the same node leave one archive copy.
func TestArchiveDeleteTwice(t *testing.T) {
	db, mgr := setupArchive(t)
	node := seedNode(t, db, "A", 1, time.Minute, 0)
	require.NoError(t, mgr.ArchiveDelete(node))
	require.ErrorIs(t, mgr.ArchiveDelete(node), gorm.ErrRecordNotFound)
	var copies int64
	require.NoError(t, db.Model(&ArchiveOsqueryNode{}).Count(&copies).Error)
	require.EqualValues(t, 1, copies)
}
