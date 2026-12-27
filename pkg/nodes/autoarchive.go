package nodes

import (
	"fmt"
	"time"

	"gorm.io/gorm"
)

const (
	// archiveBatch is how many stale nodes a sweep reads at a time.
	archiveBatch = 500
	// archiveQuietPeriod pauses auto-archiving in an environment where no node
	// checked in for this long: that is an outage, not a fleet that went away.
	archiveQuietPeriod = 24 * time.Hour
)

// AutoArchive is the auto-archive policy of an environment and its effect now.
type AutoArchive struct {
	// Days without a check-in after which a node is archived; 0 is off.
	Days int64 `json:"days"`
	// StaleNodes is how many nodes are past that now.
	StaleNodes int64 `json:"stale_nodes"`
	// Paused is set when there are stale nodes but no node of the environment
	// checked in during the last day, so none are archived.
	Paused bool `json:"paused"`
}

// staleNodes selects the nodes of an environment without a sign of life for
// days, or for inactiveHours when that is longer: a node that still counts as
// active is never stale. updated_at covers the nodes that enrolled, again or for
// the first time, and did not check in yet.
func staleNodes(db *gorm.DB, envID uint, days, inactiveHours int64) *gorm.DB {
	cutoff := ActiveTimeCutoff(max(days*24, inactiveHours))
	return db.Where("environment_id = ? AND last_seen <= ? AND updated_at <= ?", envID, cutoff, cutoff)
}

// AutoArchiveStatus says what archiving the nodes of an environment that did not
// check in for days would do now.
func (n *NodeManager) AutoArchiveStatus(envID uint, days, inactiveHours int64) (AutoArchive, error) {
	if days <= 0 {
		return AutoArchive{}, nil
	}
	status := AutoArchive{Days: days}
	if err := staleNodes(n.DB.Model(&OsqueryNode{}), envID, days, inactiveHours).Count(&status.StaleNodes).Error; err != nil {
		return status, fmt.Errorf("error counting stale nodes %w", err)
	}
	if status.StaleNodes > 0 {
		var alive int64
		if err := n.DB.Model(&OsqueryNode{}).
			Where("environment_id = ? AND last_seen > ?", envID, timeNow().Add(-archiveQuietPeriod)).
			Count(&alive).Error; err != nil {
			return status, fmt.Errorf("error counting recent nodes %w", err)
		}
		status.Paused = alive == 0
	}
	return status, nil
}

// ArchiveStaleNodes archives and deletes the nodes AutoArchiveStatus counts,
// unless paused, and returns how many. It calls archived, if set, for each one.
func (n *NodeManager) ArchiveStaleNodes(envID uint, days, inactiveHours int64, archived func(OsqueryNode)) (int, error) {
	status, err := n.AutoArchiveStatus(envID, days, inactiveHours)
	if err != nil || status.StaleNodes == 0 || status.Paused {
		return 0, err
	}
	count := 0
	for lastID := uint(0); ; {
		var batch []OsqueryNode
		if err := staleNodes(n.DB, envID, days, inactiveHours).Where("id > ?", lastID).
			Order("id").Limit(archiveBatch).Find(&batch).Error; err != nil {
			return count, fmt.Errorf("error getting stale nodes %w", err)
		}
		if len(batch) == 0 {
			return count, nil
		}
		for _, node := range batch {
			lastID = node.ID
			// The delete repeats the condition, so a node that checked in
			// meanwhile, or that another osctrl-api archived, is left alone.
			var deleted int64
			if err := n.DB.Transaction(func(tx *gorm.DB) error {
				res := staleNodes(tx.Unscoped(), envID, days, inactiveHours).Where("id = ?", node.ID).Delete(&OsqueryNode{})
				if deleted = res.RowsAffected; res.Error != nil || deleted == 0 {
					return res.Error
				}
				copied := nodeArchiveFromNode(node, "inactive")
				return tx.Create(&copied).Error
			}); err != nil {
				return count, fmt.Errorf("error archiving node %s %w", node.UUID, err)
			}
			if deleted == 0 {
				continue
			}
			n.revokeKey(node.NodeKey)
			count++
			if archived != nil {
				archived(node)
			}
		}
	}
}
