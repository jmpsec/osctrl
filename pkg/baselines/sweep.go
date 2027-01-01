package baselines

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// sweepBatch bounds the nodes evaluated per query.
const sweepBatch = 1000

// Transition is a node entering drifted for one baseline, with usable
// evidence. It is reported once per drift event.
type Transition struct {
	BaselineID    uint
	BaselineName  string
	EnvironmentID uint
	Environment   string // environment name
	NodeID        uint
	NodeUUID      string
	Hostname      string
	// Reason is set when the drift has no differences, such as "no rows".
	Reason      string
	Differences []Difference
}

// Locker lets one osctrl-tls replica sweep at a time.
type Locker interface {
	Acquire(ctx context.Context) bool
	Release(ctx context.Context)
}

// Sweeper re-evaluates baselines against stored evidence. It runs in
// osctrl-tls and reads and writes the primary database.
type Sweeper struct {
	DB *gorm.DB
	// Lock is nil in tests: no locking.
	Lock Locker
	// OnDrift receives the transitions of one sweep; nil until alerts use it.
	OnDrift func([]Transition)
	now     func() time.Time
}

// Run sweeps every interval until stop is closed.
func (s *Sweeper) Run(stop <-chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), redisLockTTL-15*time.Second)
			if err := s.Sweep(ctx); err != nil {
				log.Err(err).Msg("baselines: sweep failed")
			}
			cancel()
		}
	}
}

// Sweep evaluates every enabled baseline once. Nodes are re-evaluated only
// when their evidence or the baseline changed, or when stored evidence has
// stopped being usable (it aged out, or the node re-enrolled).
func (s *Sweeper) Sweep(ctx context.Context) error {
	if s.Lock != nil {
		if !s.Lock.Acquire(ctx) {
			return nil
		}
		defer s.Lock.Release(ctx)
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	db := s.DB.WithContext(ctx)
	// Status is stored node by node: transitions stored before an error are
	// still reported, or they would never alert.
	var transitions []Transition
	defer func() {
		if s.OnDrift != nil && len(transitions) > 0 {
			s.OnDrift(transitions)
		}
	}()
	var list []Baseline
	if err := db.Where("enabled = ?", true).Order("id").Find(&list).Error; err != nil {
		return err
	}
	for _, b := range list {
		var envNames []string
		if err := db.Model(&environments.TLSEnvironment{}).Where("id = ?", b.EnvironmentID).Limit(1).Pluck("name", &envNames).Error; err != nil {
			return err
		}
		if len(envNames) == 0 {
			continue
		}
		tr, err := s.sweepBaseline(db, b, envNames[0], now)
		transitions = append(transitions, tr...)
		if err != nil {
			return err
		}
	}
	// Disabled or deleted baselines keep no status, and evidence of deleted
	// nodes is dropped.
	if err := db.Where("baseline_id NOT IN (?)", db.Model(&Baseline{}).Select("id").Where("enabled = ?", true)).
		Delete(&Status{}).Error; err != nil {
		return err
	}
	if err := db.Where("node_id NOT IN (?)", db.Model(&nodes.OsqueryNode{}).Select("id")).
		Delete(&Evidence{}).Error; err != nil {
		return err
	}
	return nil
}

// ScopedNodes selects the live nodes a baseline applies to: its environment,
// narrowed to live carriers of its tag when it has one.
func ScopedNodes(db *gorm.DB, b Baseline) *gorm.DB {
	q := db.Model(&nodes.OsqueryNode{}).Where("osquery_nodes.environment_id = ?", b.EnvironmentID)
	if b.TagID != 0 {
		q = q.Where("osquery_nodes.id IN (SELECT node_id FROM tagged_nodes WHERE admin_tag_id = ? AND deleted_at IS NULL)", b.TagID).
			Where("EXISTS (SELECT 1 FROM admin_tags WHERE id = ? AND deleted_at IS NULL)", b.TagID)
	}
	return q
}

func (s *Sweeper) sweepBaseline(db *gorm.DB, b Baseline, envName string, now time.Time) ([]Transition, error) {
	exp, err := ParseExpected(b.Expected)
	if err != nil {
		log.Warn().Err(err).Uint("baseline", b.ID).Msg("baselines: invalid expected values, skipped")
		return nil, nil
	}
	maxAge := time.Duration(b.MaxAgeMinutes) * time.Minute
	var transitions []Transition
	var lastID uint
	for {
		var batch []nodes.OsqueryNode
		if err := ScopedNodes(db, b).Select("id", "uuid", "hostname", "environment_id", "created_at").
			Where("osquery_nodes.id > ?", lastID).Order("osquery_nodes.id").Limit(sweepBatch).Find(&batch).Error; err != nil {
			return transitions, err
		}
		if len(batch) == 0 {
			break
		}
		lastID = batch[len(batch)-1].ID
		tr, err := s.sweepNodes(db, b, envName, exp, maxAge, batch, now)
		transitions = append(transitions, tr...)
		if err != nil {
			return transitions, err
		}
	}
	// Nodes that left the scope, or were deleted, keep no status.
	err = db.Where("baseline_id = ? AND node_id NOT IN (?)", b.ID, ScopedNodes(db, b).Select("osquery_nodes.id")).
		Delete(&Status{}).Error
	return transitions, err
}

func (s *Sweeper) sweepNodes(db *gorm.DB, b Baseline, envName string, exp Expected, maxAge time.Duration, batch []nodes.OsqueryNode, now time.Time) ([]Transition, error) {
	ids := make([]uint, len(batch))
	for i, n := range batch {
		ids[i] = n.ID
	}
	// Rows are loaded only for the nodes evaluated below.
	var evs []Evidence
	if err := db.Omit("rows").Where("category = ? AND node_id IN ?", b.Category, ids).Find(&evs).Error; err != nil {
		return nil, err
	}
	evidence := make(map[uint]Evidence, len(evs))
	for _, ev := range evs {
		evidence[ev.NodeID] = ev
	}
	var sts []Status
	if err := db.Where("baseline_id = ? AND node_id IN ?", b.ID, ids).Find(&sts).Error; err != nil {
		return nil, err
	}
	statuses := make(map[uint]Status, len(sts))
	for _, st := range sts {
		statuses[st.NodeID] = st
	}
	enrolled, err := EnrolledAt(db, ids)
	if err != nil {
		return nil, err
	}
	var transitions []Transition
	for _, n := range batch {
		ev, hasEv := evidence[n.ID]
		prev, hasPrev := statuses[n.ID]
		usable, reason := false, "no data"
		if hasEv {
			usable, reason = Usable(ev, maxAge, n.EnvironmentID, enrolled[n.ID], now)
		}
		changed := !hasPrev || prev.BaselineRevision != b.Revision ||
			hasEv != !prev.EvidenceReceivedAt.IsZero() ||
			(hasEv && !ev.ReceivedAt.Equal(prev.EvidenceReceivedAt)) ||
			(prev.Status != StatusUnknown && !usable)
		if !changed {
			continue
		}
		res := Result{Status: StatusUnknown, Reason: reason}
		if usable {
			var raw string
			if err := db.Model(&Evidence{}).Where("id = ?", ev.ID).Pluck("rows", &raw).Error; err != nil {
				return transitions, err
			}
			var rows []map[string]json.RawMessage
			if err := json.Unmarshal([]byte(raw), &rows); err != nil {
				res = Result{Status: StatusUnknown, Reason: "unreadable result"}
			} else {
				res = Evaluate(exp, rows)
			}
		}
		st := Status{BaselineID: b.ID, NodeID: n.ID, Status: res.Status, Reason: res.Reason,
			BaselineRevision: b.Revision, EvaluatedAt: now}
		if hasEv {
			st.EvidenceReceivedAt, st.CollectedAt = ev.ReceivedAt, ev.CollectedAt
		}
		if len(res.Differences) > 0 {
			diffs, _ := json.Marshal(res.Differences)
			st.Differences = string(diffs)
		}
		if hasPrev {
			st.DriftedSince = prev.DriftedSince
		}
		var drift *Transition
		switch res.Status {
		case StatusBaseline:
			st.DriftedSince = nil
		case StatusDrifted:
			if st.DriftedSince == nil {
				at := now
				st.DriftedSince = &at
				drift = &Transition{BaselineID: b.ID, BaselineName: b.Name, EnvironmentID: b.EnvironmentID,
					Environment: envName, NodeID: n.ID, NodeUUID: n.UUID, Hostname: n.Hostname,
					Reason: res.Reason, Differences: res.Differences}
			}
		}
		if err := db.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "baseline_id"}, {Name: "node_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"status", "reason", "differences", "evidence_received_at",
				"collected_at", "baseline_revision", "drifted_since", "evaluated_at"}),
		}).Create(&st).Error; err != nil {
			return transitions, err
		}
		// Reported only once stored: an unstored one is found again next sweep.
		if drift != nil {
			transitions = append(transitions, *drift)
		}
	}
	return transitions, nil
}

// EnrolledAt returns each node's latest enrollment: the later of its row's
// creation and its newest re-enrollment archive (trigger "exists"), which the
// TLS enroll handler writes whenever a known UUID enrolls again.
func EnrolledAt(db *gorm.DB, nodeIDs []uint) (map[uint]time.Time, error) {
	out := make(map[uint]time.Time, len(nodeIDs))
	if len(nodeIDs) == 0 {
		return out, nil
	}
	var rows []nodes.OsqueryNode
	if err := db.Model(&nodes.OsqueryNode{}).Select("id", "created_at").Where("id IN ?", nodeIDs).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, n := range rows {
		out[n.ID] = n.CreatedAt
	}
	var archives []nodes.ArchiveOsqueryNode
	if err := db.Select("node_id", "created_at").Where(map[string]any{"trigger": "exists"}).
		Where("node_id IN ?", nodeIDs).Find(&archives).Error; err != nil {
		return nil, err
	}
	for _, a := range archives {
		if a.CreatedAt.After(out[a.NodeID]) {
			out[a.NodeID] = a.CreatedAt
		}
	}
	return out, nil
}

// redisLockTTL bounds how long a crashed sweeper blocks the others.
const redisLockTTL = 2 * time.Minute

func redisLockKey() string { return "osctrl:baselines:sweep" }

type redisLocker struct {
	client *cache.Client
	token  string
}

// NewRedisLocker returns a Redis lock shared by all osctrl-tls replicas.
func NewRedisLocker(client *cache.Client) Locker {
	return &redisLocker{client: client}
}

func (l *redisLocker) Acquire(ctx context.Context) bool {
	token := strconv.FormatUint(rand.Uint64(), 36)
	ok, err := l.client.SetNX(ctx, l.client.Key(redisLockKey()), token, redisLockTTL).Result()
	if err != nil {
		log.Warn().Err(err).Msg("baselines: sweep lock unavailable, skipping")
		return false
	}
	if ok {
		l.token = token
	}
	return ok
}

// releaseScript deletes the lock only while it still holds this token.
var releaseScript = redis.NewScript(`if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) end return 0`)

func (l *redisLocker) Release(ctx context.Context) {
	if l.token == "" {
		return
	}
	if err := releaseScript.Run(ctx, l.client, []string{l.client.Key(redisLockKey())}, l.token).Err(); err != nil && !errors.Is(err, redis.Nil) {
		log.Warn().Err(err).Msg("baselines: releasing the sweep lock failed; it expires on its own")
	}
	l.token = ""
}
