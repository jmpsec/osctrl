package nodes

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// MaxArchiveNodes is how many nodes one ArchiveNodes call takes.
const MaxArchiveNodes = 500

// What became of a node in ArchiveNodes.
const (
	ArchiveReady    = "ready" // preview only: it would be archived
	ArchiveDone     = "archived"
	ArchiveNotFound = "not_found"
	ArchiveFailed   = "failed"
)

// ErrArchiveRequest is a list of nodes that ArchiveNodes does not take.
var ErrArchiveRequest = errors.New("invalid list of nodes")

// ArchiveResult is what became of one of the nodes to archive.
type ArchiveResult struct {
	UUID     string    `json:"uuid"`
	Hostname string    `json:"hostname"`
	LastSeen time.Time `json:"last_seen"`
	// Active is set when the node still checks in, so it will enroll again.
	Active bool   `json:"active"`
	Status string `json:"status" enums:"ready,archived,not_found,failed"`
}

// archiveDelete replaces a node with an archived copy and revokes its key. It
// reports false when the row is gone, or no longer matches the conditions.
func (n *NodeManager) archiveDelete(node OsqueryNode, trigger string, conditions ...func(*gorm.DB) *gorm.DB) (bool, error) {
	var deleted int64
	if err := n.DB.Transaction(func(tx *gorm.DB) error {
		res := tx.Unscoped().Scopes(conditions...).Where("id = ?", node.ID).Delete(&OsqueryNode{})
		if deleted = res.RowsAffected; res.Error != nil || deleted == 0 {
			return res.Error
		}
		copied := nodeArchiveFromNode(node, trigger)
		return tx.Create(&copied).Error
	}); err != nil {
		return false, err
	}
	if deleted == 0 {
		return false, nil
	}
	n.revokeKey(node.NodeKey)
	return true, nil
}

// ArchivedID returns the ID a host had in the environment before it was
// archived, or 0. Tags, queries, and sessions refer to that ID, so a host that
// enrolls again with it is the same node. An ID that is in use, or that the
// database gave to another host too, is not returned.
func (n *NodeManager) ArchivedID(uuid string, envID uint) (uint, error) {
	var ids []uint
	err := n.DB.Model(&ArchiveOsqueryNode{}).
		Where("uuid = ? AND environment_id = ? AND node_id > 0", strings.ToUpper(uuid), envID).
		Where("NOT EXISTS (SELECT 1 FROM osquery_nodes n WHERE n.id = archive_osquery_nodes.node_id)").
		Where("NOT EXISTS (SELECT 1 FROM archive_osquery_nodes o WHERE o.node_id = archive_osquery_nodes.node_id AND o.uuid <> archive_osquery_nodes.uuid)").
		Order("id DESC").Limit(1).Pluck("node_id", &ids).Error
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	return ids[0], nil
}

// ArchiveNodes archives and deletes nodes of an environment by UUID, and
// returns what became of each. One that fails does not stop the others. A
// preview changes nothing. It calls archived, if set, for each archived node.
func (n *NodeManager) ArchiveNodes(envID uint, uuids []string, inactiveHours int64, preview bool, archived func(OsqueryNode)) ([]ArchiveResult, error) {
	if len(uuids) > MaxArchiveNodes {
		return nil, fmt.Errorf("%w: more than %d nodes", ErrArchiveRequest, MaxArchiveNodes)
	}
	wanted := []string{}
	for _, uuid := range uuids {
		if uuid = strings.ToUpper(strings.TrimSpace(uuid)); uuid != "" && !slices.Contains(wanted, uuid) {
			wanted = append(wanted, uuid)
		}
	}
	if len(wanted) == 0 {
		return nil, fmt.Errorf("%w: no nodes", ErrArchiveRequest)
	}
	var found []OsqueryNode
	if err := n.DB.Where("environment_id = ? AND uuid IN ?", envID, wanted).Find(&found).Error; err != nil {
		return nil, fmt.Errorf("error getting nodes %w", err)
	}
	cutoff := ActiveTimeCutoff(inactiveHours)
	results := make([]ArchiveResult, 0, len(wanted))
	for _, uuid := range wanted {
		i := slices.IndexFunc(found, func(node OsqueryNode) bool { return node.UUID == uuid })
		if i < 0 {
			results = append(results, ArchiveResult{UUID: uuid, Status: ArchiveNotFound})
			continue
		}
		node := found[i]
		result := ArchiveResult{UUID: uuid, Hostname: node.Hostname, LastSeen: node.LastSeen, Active: node.LastSeen.After(cutoff), Status: ArchiveReady}
		if !preview {
			ok, err := n.archiveDelete(node, "delete")
			switch {
			case err != nil:
				log.Err(err).Msgf("error archiving node %s", uuid)
				result.Status = ArchiveFailed
			case !ok:
				result.Status = ArchiveNotFound
			default:
				result.Status = ArchiveDone
				if archived != nil {
					archived(node)
				}
			}
		}
		results = append(results, result)
	}
	return results, nil
}
