package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const (
	ncEnvConfig = `{"options":{"a":1}}`
	ncOverride  = `{"options":{"verbose":true}}`
)

type nodeConfigFixture struct {
	db  *gorm.DB
	h   *HandlersTLS
	m   *nodeconfig.Manager
	env environments.TLSEnvironment
}

func newNodeConfigFixture(t *testing.T, envConfig string, withManager bool) *nodeConfigFixture {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	envs := environments.CreateEnvironment(db)
	nodesRepo := nodes.CreateNodes(db)
	t.Cleanup(nodesRepo.Cache.Close)
	env := environments.TLSEnvironment{UUID: "11111111-1111-4111-8111-111111111111", Name: "env", Configuration: envConfig}
	require.NoError(t, db.Create(&env).Error)
	for _, n := range []nodes.OsqueryNode{
		{NodeKey: "key-a", UUID: "NODE-A", EnvironmentID: env.ID},
		{NodeKey: "key-b", UUID: "NODE-B", EnvironmentID: env.ID},
	} {
		require.NoError(t, db.Create(&n).Error)
	}
	opts := []Option{
		WithEnvCache(environments.NewEnvCache(*envs)),
		WithNodes(nodesRepo),
		WithTags(tags.CreateTagManager(db)),
		WithWriteHandler(&batchWriter{events: make(chan lastSeenUpdate, 8)}),
	}
	f := &nodeConfigFixture{db: db, env: env}
	if withManager {
		f.m, err = nodeconfig.NewManager(db, nil)
		require.NoError(t, err)
		opts = append(opts, WithNodeConfig(f.m))
	}
	f.h = CreateHandlersTLS(opts...)
	return f
}

func (f *nodeConfigFixture) config(t *testing.T, nodeKey string) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/"+f.env.UUID+"/config", bytes.NewBufferString(`{"node_key":"`+nodeKey+`"}`))
	r.SetPathValue("env", f.env.UUID)
	w := httptest.NewRecorder()
	f.h.ConfigHandler(w, r)
	require.Equal(t, http.StatusOK, w.Code)
	return w.Body.String()
}

func (f *nodeConfigFixture) set(t *testing.T, uuid, cfg string, expires *time.Time) {
	t.Helper()
	_, err := f.m.Set(context.Background(), nodeconfig.Override{NodeUUID: uuid, EnvironmentID: f.env.ID, Config: cfg, ExpiresAt: expires})
	require.NoError(t, err)
}

func TestConfigServesMergedOverride(t *testing.T) {
	f := newNodeConfigFixture(t, ncEnvConfig, true)
	f.set(t, "NODE-A", ncOverride, nil)
	var got struct {
		Options map[string]any `json:"options"`
	}
	require.NoError(t, json.Unmarshal([]byte(f.config(t, "key-a")), &got))
	require.EqualValues(t, 1, got.Options["a"])
	require.Equal(t, true, got.Options["verbose"])
}

func TestConfigOtherNodesUnaffected(t *testing.T) {
	f := newNodeConfigFixture(t, ncEnvConfig, true)
	f.set(t, "NODE-A", ncOverride, nil)
	require.Equal(t, ncEnvConfig, f.config(t, "key-b"))
}

func TestConfigIgnoresExpiredOverride(t *testing.T) {
	f := newNodeConfigFixture(t, ncEnvConfig, true)
	past := time.Now().Add(-time.Hour)
	f.set(t, "NODE-A", ncOverride, &past)
	require.Equal(t, ncEnvConfig, f.config(t, "key-a"))
}

func TestConfigFallsBackOnInvalidStoredOverride(t *testing.T) {
	f := newNodeConfigFixture(t, ncEnvConfig, true)
	require.NoError(t, f.db.Create(&nodeconfig.Override{
		NodeUUID: "NODE-A", EnvironmentID: f.env.ID, Config: `{"options":{"tls_hostname":"evil"}}`,
	}).Error)
	require.Equal(t, ncEnvConfig, f.config(t, "key-a"))
}

func TestConfigFallsBackOnInvalidEnvironmentConfig(t *testing.T) {
	f := newNodeConfigFixture(t, "{", true)
	f.set(t, "NODE-A", ncOverride, nil)
	require.Equal(t, "{", f.config(t, "key-a"))
}

func TestConfigWithoutNodeConfigManager(t *testing.T) {
	f := newNodeConfigFixture(t, ncEnvConfig, false)
	require.Nil(t, f.h.NodeConfig)
	require.Equal(t, ncEnvConfig, f.config(t, "key-a"))
}

const ncTargeted = `{"schedule":{"all":{"query":"select 1"},"web":{"query":"select 2","osctrl_tags":["web"]}}}`

func (f *nodeConfigFixture) tag(t *testing.T, uuid, tag string) {
	t.Helper()
	node, err := f.h.Nodes.GetByUUIDEnv(uuid, f.env.ID)
	require.NoError(t, err)
	require.NoError(t, f.h.Tags.TagNode(tag, node, "alice", false, tags.TagTypeTag, ""))
}

func TestConfigServesTargetedQueries(t *testing.T) {
	f := newNodeConfigFixture(t, ncTargeted, true)
	const all, web = `{"schedule":{"all":{"query":"select 1"}}}`, `{"schedule":{"all":{"query":"select 1"},"web":{"query":"select 2"}}}`
	require.JSONEq(t, all, f.config(t, "key-a"))
	f.tag(t, "NODE-A", "web")
	require.JSONEq(t, web, f.config(t, "key-a"), "the next fetch follows the tag")
	require.JSONEq(t, all, f.config(t, "key-b"))
	require.NoError(t, f.h.Tags.DeleteGet("web", f.env.ID))
	require.JSONEq(t, all, f.config(t, "key-a"), "a deleted tag matches nobody")

	// A host's override is applied first: it can change a targeted query only
	// where the host gets it, or give it to the host.
	f.set(t, "NODE-B", `{"schedule":{"web":{"interval":60}}}`, nil)
	require.JSONEq(t, all, f.config(t, "key-b"))
	f.set(t, "NODE-B", `{"schedule":{"web":{"osctrl_tags":[]}}}`, nil)
	require.JSONEq(t, web, f.config(t, "key-b"))
}

func TestConfigTargetsWithoutTags(t *testing.T) {
	f := newNodeConfigFixture(t, ncTargeted, false)
	fetch := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/"+f.env.UUID+"/config", bytes.NewBufferString(`{"node_key":"key-a"}`))
		r.SetPathValue("env", f.env.UUID)
		w := httptest.NewRecorder()
		f.h.ConfigHandler(w, r)
		return w
	}
	require.NoError(t, f.db.Migrator().DropTable(&tags.TaggedNode{}))
	w := fetch()
	require.Equal(t, http.StatusInternalServerError, w.Code, "osquery keeps the configuration it has")
	require.NotContains(t, w.Body.String(), "select")
	f.h.Tags = nil
	require.Equal(t, http.StatusInternalServerError, fetch().Code)
}
