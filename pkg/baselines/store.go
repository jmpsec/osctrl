package baselines

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// MaxEvidenceBytes caps a stored result. A larger one is kept as oversized,
// without rows: a truncated result could hide the row that drifted.
const MaxEvidenceBytes = 256 * 1024

var categoryRe = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ValidCategory reports whether c can name a baseline query.
func ValidCategory(c string) bool { return categoryRe.MatchString(c) }

// Store writes baseline evidence from osctrl-tls log ingest. A nil *Store is
// the disabled feature: Ingest does nothing.
type Store struct {
	DB  *gorm.DB
	now func() time.Time
}

// NewStore returns the evidence store.
func NewStore(db *gorm.DB) *Store {
	return &Store{DB: db, now: time.Now}
}

// Ingest stores the newest snapshot of every baseline query in results for
// one node. Differential results are ignored: they are not the whole result,
// and a removed row would read as present. Several snapshots of one query in
// a batch (a node catching up after being offline) are never merged; the
// newest by unixTime wins, the later entry on a tie. No reads; errors are
// logged and never fail the log request.
func (s *Store) Ingest(nodeID, envID uint, results []types.LogResultData) {
	if s == nil {
		return
	}
	newest := map[string]types.LogResultData{}
	var order []string
	for _, r := range results {
		category, ok := strings.CutPrefix(r.Name, QueryPrefix)
		if !ok || r.Action != "snapshot" || !ValidCategory(category) {
			continue
		}
		prev, seen := newest[category]
		if !seen {
			order = append(order, category)
		}
		if !seen || r.UnixTime >= prev.UnixTime {
			newest[category] = r
		}
	}
	now := s.now()
	for _, category := range order {
		r := newest[category]
		ev, ok := evidenceFrom(r, now)
		if !ok {
			log.Warn().Uint("node_id", nodeID).Str("query", r.Name).Msg("baselines: result is not a JSON array, not stored")
			continue
		}
		ev.NodeID, ev.EnvironmentID, ev.Category = nodeID, envID, category
		if err := s.save(ev); err != nil {
			log.Warn().Err(err).Uint("node_id", nodeID).Str("query", r.Name).Msg("baselines: evidence not stored")
		}
	}
}

// evidenceFrom builds the stored form of one snapshot result.
func evidenceFrom(r types.LogResultData, now time.Time) (Evidence, bool) {
	raw := bytes.TrimSpace(r.Columns)
	if len(raw) == 0 {
		raw = bytes.TrimSpace(r.Snapshot)
	}
	ev := Evidence{ReceivedAt: now}
	if r.UnixTime > 0 {
		at := time.Unix(int64(r.UnixTime), 0).UTC()
		if at.After(now) {
			at = now
		}
		ev.CollectedAt = &at
	}
	if len(raw) > MaxEvidenceBytes {
		ev.Oversized = true
		return ev, true
	}
	if len(raw) == 0 {
		raw = []byte("[]")
	}
	var rows []map[string]json.RawMessage
	if raw[0] != '[' || json.Unmarshal(raw, &rows) != nil {
		return ev, false
	}
	ev.Rows = string(raw)
	return ev, true
}

// save replaces the stored evidence unless it was collected later: a slow
// request finishing after a newer one must not put older rows back. A
// conditional update then an insert keeps this portable (MySQL has no WHERE
// on its upsert) without reading first.
func (s *Store) save(ev Evidence) error {
	cols := map[string]any{"environment_id": ev.EnvironmentID, "collected_at": ev.CollectedAt,
		"received_at": ev.ReceivedAt, "oversized": ev.Oversized, "rows": ev.Rows}
	newer := "collected_at IS NULL"
	args := []any{}
	if ev.CollectedAt != nil {
		newer, args = "(collected_at IS NULL OR collected_at <= ?)", []any{*ev.CollectedAt}
	}
	update := func() *gorm.DB {
		return s.DB.Model(&Evidence{}).Where("node_id = ? AND category = ?", ev.NodeID, ev.Category).
			Where(newer, args...).Updates(cols)
	}
	res := update()
	if res.Error != nil || res.RowsAffected > 0 {
		return res.Error
	}
	// No row updated: either none exists or the stored one is newer. Insert;
	// if a row exists (or a concurrent request inserted one first), retry
	// the conditional update so the newer result still wins.
	res = s.DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&ev)
	if res.Error != nil || res.RowsAffected > 0 {
		return res.Error
	}
	return update().Error
}
