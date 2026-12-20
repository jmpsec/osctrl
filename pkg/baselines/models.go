// Package baselines compares what nodes report against values an environment
// admin declares, and records which nodes match (baseline), differ (drifted)
// or cannot be judged (unknown). Everything is inert unless --baseline-enabled
// is set: no tables, no ingest, no sweep and no routes.
package baselines

import (
	"time"

	"github.com/jmpsec/osctrl/pkg/schema"
	"gorm.io/gorm"
)

// QueryPrefix names the scheduled queries whose results are baseline evidence.
const QueryPrefix = "osctrl:baseline:"

// Baseline is one declared set of expected values for the nodes of an
// environment, optionally narrowed to a tag.
type Baseline struct {
	ID            uint      `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Name          string    `gorm:"size:128;uniqueIndex:idx_baselines_env_name" json:"name"`
	EnvironmentID uint      `gorm:"uniqueIndex:idx_baselines_env_name" json:"environment_id"`
	// TagID narrows the baseline to nodes carrying this tag; 0 means every
	// node of the environment. A deleted tag matches no node.
	TagID    uint   `json:"tag_id"`
	Category string `gorm:"size:64" json:"category"`
	// Expected is the JSON object of column to allowed values.
	Expected      string `gorm:"type:text" json:"expected"`
	MaxAgeMinutes int    `json:"max_age_minutes"`
	Enabled       bool   `json:"enabled"`
	// Revision increases on every update, so the sweep re-evaluates nodes
	// and reads treat older results as unknown.
	Revision  int    `json:"revision"`
	CreatedBy string `gorm:"size:128" json:"created_by"`
}

// TableName overrides the default table name.
func (Baseline) TableName() string { return "baselines" }

// Evidence is the latest snapshot result of one baseline query for one node.
type Evidence struct {
	ID            uint   `gorm:"primarykey" json:"id"`
	NodeID        uint   `gorm:"uniqueIndex:idx_baseline_evidence_node_cat" json:"node_id"`
	Category      string `gorm:"size:64;uniqueIndex:idx_baseline_evidence_node_cat" json:"category"`
	EnvironmentID uint   `gorm:"index" json:"environment_id"`
	// CollectedAt is when the node ran the query (its unixTime, capped at
	// receipt). Nil when the node sent none.
	CollectedAt *time.Time `json:"collected_at"`
	ReceivedAt  time.Time  `json:"received_at"`
	// Oversized marks a result over MaxEvidenceBytes, stored without rows.
	Oversized bool   `json:"oversized"`
	Rows      string `gorm:"type:text" json:"-"`
}

// TableName overrides the default table name.
func (Evidence) TableName() string { return "baseline_evidence" }

// Status is the last evaluation of one baseline for one node.
type Status struct {
	ID                 uint       `gorm:"primarykey" json:"id"`
	BaselineID         uint       `gorm:"uniqueIndex:idx_baseline_status_baseline_node" json:"baseline_id"`
	NodeID             uint       `gorm:"uniqueIndex:idx_baseline_status_baseline_node" json:"node_id"`
	Status             string     `gorm:"size:16;index" json:"status"`
	Reason             string     `gorm:"size:128" json:"reason"`
	Differences        string     `gorm:"type:text" json:"differences"`
	EvidenceReceivedAt time.Time  `json:"evidence_received_at"`
	CollectedAt        *time.Time `json:"collected_at"`
	BaselineRevision   int        `json:"baseline_revision"`
	DriftedSince       *time.Time `json:"drifted_since"`
	EvaluatedAt        time.Time  `json:"evaluated_at"`
}

// TableName overrides the default table name.
func (Status) TableName() string { return "baseline_status" }

// Migrate creates the baseline tables.
func Migrate(db *gorm.DB) error {
	return schema.AutoMigrate(db, &Baseline{}, &Evidence{}, &Status{})
}
