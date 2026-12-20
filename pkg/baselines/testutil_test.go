package baselines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// newTestDB returns a private in-memory database with the baseline tables and
// the node and tag tables they are read with.
func newTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := "file:" + strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()) + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, db.AutoMigrate(&environments.TLSEnvironment{}, &nodes.OsqueryNode{}, &nodes.ArchiveOsqueryNode{}, &tags.TaggedNode{}, &tags.AdminTag{}))
	require.NoError(t, Migrate(db))
	return db
}

// fixedClock is a settable clock for code that takes a now func.
type fixedClock struct{ t time.Time }

func (c *fixedClock) now() time.Time          { return c.t }
func (c *fixedClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *fixedClock {
	return &fixedClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
}

// fixture builds environments, nodes, evidence and baselines for tests.
type fixture struct {
	t   *testing.T
	db  *gorm.DB
	clk *fixedClock
	env environments.TLSEnvironment
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := newTestDB(t)
	env := environments.TLSEnvironment{UUID: "env-uuid", Name: "env"}
	require.NoError(t, db.Create(&env).Error)
	return &fixture{t: t, db: db, clk: newClock(), env: env}
}

func (f *fixture) node(uuid string) nodes.OsqueryNode {
	f.t.Helper()
	n := nodes.OsqueryNode{UUID: uuid, EnvironmentID: f.env.ID, Environment: f.env.Name}
	n.CreatedAt = f.clk.now().Add(-30 * 24 * time.Hour)
	require.NoError(f.t, f.db.Create(&n).Error)
	return n
}

// evidence stores rows for node n, collected and received age ago.
func (f *fixture) evidence(n nodes.OsqueryNode, category, rows string, age time.Duration) {
	f.t.Helper()
	at := f.clk.now().Add(-age)
	ev := Evidence{NodeID: n.ID, Category: category, EnvironmentID: n.EnvironmentID, CollectedAt: &at, ReceivedAt: at, Rows: rows}
	require.NoError(f.t, f.db.Where(Evidence{NodeID: n.ID, Category: category}).Assign(ev).FirstOrCreate(&Evidence{}).Error)
}

func (f *fixture) baseline(name, category, expected string, tagID uint) Baseline {
	f.t.Helper()
	b := Baseline{Name: name, EnvironmentID: f.env.ID, TagID: tagID, Category: category, Expected: expected, MaxAgeMinutes: 60, Enabled: true, Revision: 1}
	require.NoError(f.t, f.db.Create(&b).Error)
	return b
}

func (f *fixture) status(b Baseline, n nodes.OsqueryNode) *Status {
	f.t.Helper()
	var st Status
	err := f.db.Where("baseline_id = ? AND node_id = ?", b.ID, n.ID).First(&st).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	require.NoError(f.t, err)
	return &st
}
