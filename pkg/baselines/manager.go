package baselines

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"gorm.io/gorm"
)

// MaxBaselinesPerEnv bounds the baselines of one environment.
const MaxBaselinesPerEnv = 50

// Errors returned by the manager. Every validation failure wraps ErrInvalid.
var (
	ErrNotFound = errors.New("baseline not found")
	ErrInvalid  = errors.New("invalid baseline")
	ErrExists   = errors.New("a baseline with this name already exists in the environment")
)

// Collection states of a baseline query in an environment schedule. They are
// guidance only: a node config override may also supply the query.
const (
	CollectionOK          = "ok"
	CollectionNotSnapshot = "not_snapshot"
	CollectionMissing     = "missing"
)

// Manager serves baselines and their node statuses to osctrl-api.
type Manager struct {
	DB  *gorm.DB
	now func() time.Time
}

// NewManager returns the manager.
func NewManager(db *gorm.DB) *Manager {
	return &Manager{DB: db, now: time.Now}
}

func (m *Manager) clock() time.Time {
	if m.now == nil {
		return time.Now()
	}
	return m.now()
}

// Input is a baseline as an admin submits it.
type Input struct {
	Name          string
	TagID         uint
	Category      string
	Expected      Expected
	MaxAgeMinutes int
	// Enabled defaults to true on create.
	Enabled *bool
}

// NodeStatus is one node's effective status for one baseline.
type NodeStatus struct {
	BaselineID   uint         `json:"baseline_id,omitempty"`
	BaselineName string       `json:"baseline_name,omitempty"`
	NodeID       uint         `json:"node_id"`
	UUID         string       `json:"uuid"`
	Hostname     string       `json:"hostname"`
	Status       string       `json:"status"`
	Reason       string       `json:"reason,omitempty"`
	Differences  []Difference `json:"differences,omitempty"`
	DriftedSince *time.Time   `json:"drifted_since,omitempty"`
	CollectedAt  *time.Time   `json:"collected_at,omitempty"`
}

// Counts is how many in-scope nodes have each effective status.
type Counts struct {
	Baseline int64 `json:"baseline"`
	Drifted  int64 `json:"drifted"`
	Unknown  int64 `json:"unknown"`
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// validate checks in and returns its normalized form. excludeID is the
// baseline being updated, 0 on create.
func (m *Manager) validate(envID, excludeID uint, in Input) (Input, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Category = strings.TrimSpace(in.Category)
	if in.Name == "" || len(in.Name) > 128 {
		return in, invalid("name must be 1 to 128 characters")
	}
	if !ValidCategory(in.Category) {
		return in, invalid("category must be 1 to 64 characters from a-z, 0-9, _ and -")
	}
	if err := in.Expected.Validate(); err != nil {
		return in, invalid("%v", err)
	}
	if in.MaxAgeMinutes < 0 {
		return in, invalid("max_age_minutes must be zero (default) or greater")
	}
	if in.MaxAgeMinutes == 0 {
		in.MaxAgeMinutes = DefaultMaxAgeMins
	}
	if in.TagID != 0 {
		var n int64
		if err := m.DB.Model(&tags.AdminTag{}).Where("id = ? AND environment_id = ?", in.TagID, envID).Count(&n).Error; err != nil {
			return in, err
		}
		if n == 0 {
			return in, invalid("tag %d is not a tag of this environment", in.TagID)
		}
	}
	var dup int64
	if err := m.DB.Model(&Baseline{}).Where("environment_id = ? AND name = ? AND id <> ?", envID, in.Name, excludeID).Count(&dup).Error; err != nil {
		return in, err
	}
	if dup > 0 {
		return in, ErrExists
	}
	return in, nil
}

// Create stores a new baseline.
func (m *Manager) Create(envID uint, in Input, user string) (Baseline, error) {
	in, err := m.validate(envID, 0, in)
	if err != nil {
		return Baseline{}, err
	}
	var count int64
	if err := m.DB.Model(&Baseline{}).Where("environment_id = ?", envID).Count(&count).Error; err != nil {
		return Baseline{}, err
	}
	if count >= MaxBaselinesPerEnv {
		return Baseline{}, invalid("an environment can have at most %d baselines", MaxBaselinesPerEnv)
	}
	expected, _ := json.Marshal(in.Expected)
	b := Baseline{Name: in.Name, EnvironmentID: envID, TagID: in.TagID, Category: in.Category, Expected: string(expected),
		MaxAgeMinutes: in.MaxAgeMinutes, Enabled: in.Enabled == nil || *in.Enabled, Revision: 1, CreatedBy: user}
	return b, m.DB.Create(&b).Error
}

// Update replaces a baseline's fields and increases its revision, so every
// node reads unknown until the sweep re-evaluates it.
func (m *Manager) Update(envID, id uint, in Input) (Baseline, error) {
	b, err := m.Get(envID, id)
	if err != nil {
		return Baseline{}, err
	}
	in, err = m.validate(envID, id, in)
	if err != nil {
		return Baseline{}, err
	}
	expected, _ := json.Marshal(in.Expected)
	b.Name, b.TagID, b.Category, b.Expected, b.MaxAgeMinutes = in.Name, in.TagID, in.Category, string(expected), in.MaxAgeMinutes
	if in.Enabled != nil {
		b.Enabled = *in.Enabled
	}
	b.Revision++
	return b, m.DB.Save(&b).Error
}

// Delete removes a baseline and its node statuses.
func (m *Manager) Delete(envID, id uint) error {
	b, err := m.Get(envID, id)
	if err != nil {
		return err
	}
	return m.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("baseline_id = ?", b.ID).Delete(&Status{}).Error; err != nil {
			return err
		}
		return tx.Delete(&b).Error
	})
}

// Get returns a baseline of the environment; another environment's id is
// ErrNotFound.
func (m *Manager) Get(envID, id uint) (Baseline, error) {
	var b Baseline
	err := m.DB.Where("id = ? AND environment_id = ?", id, envID).First(&b).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return b, ErrNotFound
	}
	return b, err
}

// List returns the environment's baselines by name.
func (m *Manager) List(envID uint) ([]Baseline, error) {
	var out []Baseline
	err := m.DB.Where("environment_id = ?", envID).Order("name").Find(&out).Error
	return out, err
}

// Collection says whether the environment schedule runs the baseline query
// as a snapshot query.
func Collection(schedule environments.ScheduleConf, category string) string {
	q, ok := schedule[QueryPrefix+category]
	switch {
	case !ok || (q.Removed != nil && *q.Removed):
		return CollectionMissing
	case !q.Snapshot:
		return CollectionNotSnapshot
	}
	return CollectionOK
}

// effective is the SQL for a node's effective status for b: unknown with no
// status row, a stale revision or evidence past the baseline's maximum age.
// The age cutoff is computed here, which keeps the SQL portable.
func (m *Manager) effective(b Baseline) (string, []any) {
	// UTC like the stored times: SQLite compares them as text.
	cutoff := m.clock().UTC().Add(-time.Duration(b.MaxAgeMinutes) * time.Minute)
	return "CASE WHEN s.id IS NULL OR s.baseline_revision <> ? OR s.collected_at IS NULL OR s.collected_at < ? THEN 'unknown' ELSE s.status END",
		[]any{b.Revision, cutoff}
}

// statusQuery selects the in-scope nodes of b joined to their status.
func (m *Manager) statusQuery(b Baseline, scope func(*gorm.DB) *gorm.DB) *gorm.DB {
	return scope(ScopedNodes(m.DB, b)).
		Joins("LEFT JOIN baseline_status s ON s.node_id = osquery_nodes.id AND s.baseline_id = ?", b.ID)
}

type statusRow struct {
	NodeID           uint
	UUID             string
	Hostname         string
	Effective        string
	Status           *string
	Reason           *string
	Differences      *string
	DriftedSince     *time.Time
	CollectedAt      *time.Time
	BaselineRevision *int
}

// Nodes lists the in-scope nodes of b with their effective status, filtered
// by status when it is set, ordered by hostname.
func (m *Manager) Nodes(b Baseline, scope func(*gorm.DB) *gorm.DB, status string, page, pageSize int) ([]NodeStatus, int64, error) {
	expr, args := m.effective(b)
	q := m.statusQuery(b, scope)
	if status != "" {
		q = q.Where("("+expr+") = ?", append(args, status)...)
	}
	var total int64
	if err := q.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []statusRow
	err := q.Select("osquery_nodes.id AS node_id, osquery_nodes.uuid, osquery_nodes.hostname, ("+expr+") AS effective, "+
		"s.status, s.reason, s.differences, s.drifted_since, s.collected_at, s.baseline_revision", args...).
		Order("osquery_nodes.hostname, osquery_nodes.id").Offset((page - 1) * pageSize).Limit(pageSize).Scan(&rows).Error
	if err != nil {
		return nil, 0, err
	}
	out := make([]NodeStatus, 0, len(rows))
	for _, r := range rows {
		ns := NodeStatus{NodeID: r.NodeID, UUID: r.UUID, Hostname: r.Hostname, Status: r.Effective, CollectedAt: r.CollectedAt}
		switch {
		case r.Status == nil:
			ns.Reason = "not evaluated yet"
		case *r.BaselineRevision != b.Revision:
			ns.Reason = "baseline changed, not evaluated yet"
		case r.Effective != *r.Status:
			ns.Reason = "stale"
		case r.Reason != nil:
			ns.Reason = *r.Reason
		}
		if r.Effective == StatusDrifted {
			ns.DriftedSince = r.DriftedSince
			if r.Differences != nil && *r.Differences != "" {
				_ = json.Unmarshal([]byte(*r.Differences), &ns.Differences)
			}
		}
		out = append(out, ns)
	}
	return out, total, nil
}

// Counts returns how many in-scope nodes of b have each effective status.
func (m *Manager) Counts(b Baseline, scope func(*gorm.DB) *gorm.DB) (Counts, error) {
	expr, args := m.effective(b)
	var c Counts
	for status, dst := range map[string]*int64{StatusBaseline: &c.Baseline, StatusDrifted: &c.Drifted, StatusUnknown: &c.Unknown} {
		if err := m.statusQuery(b, scope).Where("("+expr+") = ?", append(args, status)...).Count(dst).Error; err != nil {
			return Counts{}, err
		}
	}
	return c, nil
}

// DriftedFilter restricts a query over osquery_nodes to the nodes currently
// drifted from any enabled baseline of the environment. It reads stored
// statuses, so a re-enrolled node leaves the list at the next sweep.
func (m *Manager) DriftedFilter(envID uint) (func(*gorm.DB) *gorm.DB, error) {
	var list []Baseline
	if err := m.DB.Where("environment_id = ? AND enabled = ?", envID, true).Find(&list).Error; err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return func(db *gorm.DB) *gorm.DB { return db.Where("1 = 0") }, nil
	}
	now := m.clock().UTC()
	var clauses []string
	var args []any
	for _, b := range list {
		clauses = append(clauses, "(baseline_id = ? AND baseline_revision = ? AND collected_at >= ?)")
		args = append(args, b.ID, b.Revision, now.Add(-time.Duration(b.MaxAgeMinutes)*time.Minute))
	}
	sub := "SELECT node_id FROM baseline_status WHERE status = 'drifted' AND (" + strings.Join(clauses, " OR ") + ")"
	return func(db *gorm.DB) *gorm.DB { return db.Where("osquery_nodes.id IN ("+sub+")", args...) }, nil
}

// NodeDrift evaluates one node live against every enabled baseline that
// applies to it, ignoring stored statuses, so a scheduler never acts on a
// result a sweep has not caught up with. overall is drifted when any baseline
// drifted, else unknown when any is unknown, else baseline; none when no
// baseline applies.
func (m *Manager) NodeDrift(node nodes.OsqueryNode) (string, []NodeStatus, error) {
	var list []Baseline
	if err := m.DB.Where("environment_id = ? AND enabled = ?", node.EnvironmentID, true).Order("name").Find(&list).Error; err != nil {
		return "", nil, err
	}
	enrolled, err := EnrolledAt(m.DB, []uint{node.ID})
	if err != nil {
		return "", nil, err
	}
	now := m.clock()
	overall := StatusNone
	var per []NodeStatus
	for _, b := range list {
		var applies int64
		if err := ScopedNodes(m.DB, b).Where("osquery_nodes.id = ?", node.ID).Count(&applies).Error; err != nil {
			return "", nil, err
		}
		if applies == 0 {
			continue
		}
		ns := NodeStatus{BaselineID: b.ID, BaselineName: b.Name, NodeID: node.ID, UUID: node.UUID, Hostname: node.Hostname}
		res := m.evaluateNode(b, node, enrolled[node.ID], now)
		ns.Status, ns.Reason, ns.Differences = res.Status, res.Reason, res.Differences
		if res.Status == StatusDrifted {
			var st Status
			if err := m.DB.Where("baseline_id = ? AND node_id = ?", b.ID, node.ID).Limit(1).Find(&st).Error; err != nil {
				return "", nil, err
			}
			ns.DriftedSince = st.DriftedSince
		}
		per = append(per, ns)
		switch {
		case res.Status == StatusDrifted:
			overall = StatusDrifted
		case res.Status == StatusUnknown && overall != StatusDrifted:
			overall = StatusUnknown
		case res.Status == StatusBaseline && overall == StatusNone:
			overall = StatusBaseline
		}
	}
	return overall, per, nil
}

func (m *Manager) evaluateNode(b Baseline, node nodes.OsqueryNode, enrolledAt, now time.Time) Result {
	exp, err := ParseExpected(b.Expected)
	if err != nil {
		return Result{Status: StatusUnknown, Reason: "invalid baseline"}
	}
	var ev Evidence
	err = m.DB.Where("node_id = ? AND category = ?", node.ID, b.Category).First(&ev).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Result{Status: StatusUnknown, Reason: "no data"}
	}
	if err != nil {
		return Result{Status: StatusUnknown, Reason: "error reading data"}
	}
	if ok, reason := Usable(ev, time.Duration(b.MaxAgeMinutes)*time.Minute, node.EnvironmentID, enrolledAt, now); !ok {
		return Result{Status: StatusUnknown, Reason: reason}
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(ev.Rows), &rows); err != nil {
		return Result{Status: StatusUnknown, Reason: "unreadable result"}
	}
	return Evaluate(exp, rows)
}

// Request is a baseline as the API receives it on create and update. Update
// replaces every field; an omitted enabled keeps the current value.
type Request struct {
	Name          string              `json:"name"`
	TagID         uint                `json:"tag_id"`
	Category      string              `json:"category"`
	Expected      map[string][]string `json:"expected"`
	MaxAgeMinutes int                 `json:"max_age_minutes"`
	Enabled       *bool               `json:"enabled,omitempty"`
}

// Input converts the request for the manager.
func (r Request) Input() Input {
	return Input{Name: r.Name, TagID: r.TagID, Category: r.Category, Expected: r.Expected,
		MaxAgeMinutes: r.MaxAgeMinutes, Enabled: r.Enabled}
}

// View is a baseline as the API returns it, with whether the environment
// schedule collects its query and its node counts within the caller's scope.
type View struct {
	ID            uint                `json:"id"`
	Name          string              `json:"name"`
	EnvironmentID uint                `json:"environment_id"`
	TagID         uint                `json:"tag_id"`
	Category      string              `json:"category"`
	Query         string              `json:"query"`
	Expected      map[string][]string `json:"expected"`
	MaxAgeMinutes int                 `json:"max_age_minutes"`
	Enabled       bool                `json:"enabled"`
	Revision      int                 `json:"revision"`
	CreatedBy     string              `json:"created_by"`
	CreatedAt     time.Time           `json:"created_at"`
	UpdatedAt     time.Time           `json:"updated_at"`
	Collection    string              `json:"collection"`
	Counts        Counts              `json:"counts"`
}

// NewView builds the API form of b.
func NewView(b Baseline, collection string, counts Counts) View {
	exp, _ := ParseExpected(b.Expected)
	return View{ID: b.ID, Name: b.Name, EnvironmentID: b.EnvironmentID, TagID: b.TagID, Category: b.Category,
		Query: QueryPrefix + b.Category, Expected: exp, MaxAgeMinutes: b.MaxAgeMinutes, Enabled: b.Enabled,
		Revision: b.Revision, CreatedBy: b.CreatedBy, CreatedAt: b.CreatedAt, UpdatedAt: b.UpdatedAt,
		Collection: collection, Counts: counts}
}

// NodesResponse is one page of a baseline's nodes.
type NodesResponse struct {
	Items      []NodeStatus `json:"items"`
	Page       int          `json:"page"`
	PageSize   int          `json:"page_size"`
	TotalItems int64        `json:"total_items"`
	TotalPages int          `json:"total_pages"`
}

// DriftResponse is one node's overall status and its status per baseline.
type DriftResponse struct {
	Status    string       `json:"status"`
	Baselines []NodeStatus `json:"baselines"`
}

// EvidenceResponse is the latest stored result of one baseline query for a
// node. Rows are node-reported data.
type EvidenceResponse struct {
	Category    string          `json:"category"`
	CollectedAt *time.Time      `json:"collected_at"`
	ReceivedAt  time.Time       `json:"received_at"`
	Oversized   bool            `json:"oversized"`
	Rows        json.RawMessage `json:"rows"`
}

// Evidence returns the stored evidence of node for category reported while
// the node was in envID; ErrNotFound when there is none, so a node that moved
// environments never shows the old environment's results.
func (m *Manager) Evidence(nodeID, envID uint, category string) (Evidence, error) {
	var ev Evidence
	err := m.DB.Where("node_id = ? AND environment_id = ? AND category = ?", nodeID, envID, category).First(&ev).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ev, ErrNotFound
	}
	return ev, err
}
