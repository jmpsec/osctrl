package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
)

const gpuBaseline = `{"name":"drivers","category":"gpu","expected":{"driver":["560.35.*"]}}`

func setupBaselines(t *testing.T) tierFixture {
	t.Helper()
	f := setupTiers(t)
	require.NoError(t, baselines.Migrate(f.h.DB))
	f.h.Baselines = baselines.NewManager(f.h.DB)
	al, err := auditlog.CreateAuditLogManager(f.h.DB, "api", true)
	require.NoError(t, err)
	f.h.AuditLog = al
	return f
}

// baselineDo calls fn as user with {env} (and {id} when set).
func (f tierFixture) baselineDo(fn http.HandlerFunc, method, target, user, body, id string) *httptest.ResponseRecorder {
	r := consoleRequest(method, target, []byte(body), user)
	r.SetPathValue("env", f.env.UUID)
	if id != "" {
		r.SetPathValue("id", id)
	}
	rr := httptest.NewRecorder()
	fn(rr, r)
	return rr
}

func (f tierFixture) createBaseline(t *testing.T, body string) baselines.View {
	t.Helper()
	rr := f.baselineDo(f.h.BaselinesCreateHandler, http.MethodPost, "/", "alice", body, "")
	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	var v baselines.View
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &v))
	return v
}

func idOf(v baselines.View) string { return jsonID(v.ID) }

func jsonID(id uint) string { b, _ := json.Marshal(id); return string(b) }

func TestBaselineWriteRequiresEnvAdmin(t *testing.T) {
	f := setupBaselines(t)
	f.user(t, "querier")
	f.tier(t, "querier", f.env.UUID, users.QueryLevel, users.TierFull)
	rr := f.baselineDo(f.h.BaselinesCreateHandler, http.MethodPost, "/", "querier", gpuBaseline, "")
	require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
	v := f.createBaseline(t, gpuBaseline)
	require.Equal(t, "drivers", v.Name)
	require.Equal(t, map[string][]string{"driver": {"560.35.*"}}, v.Expected)
	require.Equal(t, baselines.CollectionMissing, v.Collection)

	for _, call := range []struct {
		fn     http.HandlerFunc
		method string
	}{{f.h.BaselineUpdateHandler, http.MethodPatch}, {f.h.BaselineDeleteHandler, http.MethodDelete}} {
		rr = f.baselineDo(call.fn, call.method, "/", "querier", gpuBaseline, idOf(v))
		require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
	}
}

func TestBaselineCreateRejectsNotSnapshot(t *testing.T) {
	f := setupBaselines(t)
	require.NoError(t, f.h.DB.Model(&f.env).Update("schedule", `{"osctrl:baseline:gpu":{"query":"SELECT 1","interval":3600}}`).Error)
	rr := f.baselineDo(f.h.BaselinesCreateHandler, http.MethodPost, "/", "alice", gpuBaseline, "")
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), "query osctrl:baseline:gpu is scheduled without snapshot")

	require.NoError(t, f.h.DB.Model(&f.env).Update("schedule", `{"osctrl:baseline:gpu":{"query":"SELECT 1","interval":3600,"snapshot":true}}`).Error)
	require.Equal(t, baselines.CollectionOK, f.createBaseline(t, gpuBaseline).Collection)
}

func TestBaselineCreateValidation400(t *testing.T) {
	f := setupBaselines(t)
	for _, body := range []string{
		`{"name":"x","category":"Bad!","expected":{"a":["b"]}}`,
		`{"name":"x","category":"gpu","expected":{}}`,
		`{"name":"x","category":"gpu"`,
		`{"name":"x","category":"gpu","expected":{"a":["b"]},"unknown_field":1}`,
	} {
		rr := f.baselineDo(f.h.BaselinesCreateHandler, http.MethodPost, "/", "alice", body, "")
		require.Equal(t, http.StatusBadRequest, rr.Code, body)
	}
}

func TestBaselineDuplicate409(t *testing.T) {
	f := setupBaselines(t)
	f.createBaseline(t, gpuBaseline)
	rr := f.baselineDo(f.h.BaselinesCreateHandler, http.MethodPost, "/", "alice", gpuBaseline, "")
	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
}

func TestBaselineBodyTooLarge413(t *testing.T) {
	f := setupBaselines(t)
	body := `{"name":"` + strings.Repeat("a", 70*1024) + `"}`
	rr := f.baselineDo(f.h.BaselinesCreateHandler, http.MethodPost, "/", "alice", body, "")
	require.Equal(t, http.StatusRequestEntityTooLarge, rr.Code)
}

func TestBaselineGetOtherEnv404(t *testing.T) {
	f := setupBaselines(t)
	other, err := f.h.Baselines.Create(f.other.ID, baselines.Input{Name: "x", Category: "gpu", Expected: baselines.Expected{"a": {"b"}}}, "root")
	require.NoError(t, err)
	for _, call := range []struct {
		fn     http.HandlerFunc
		method string
	}{{f.h.BaselineGetHandler, http.MethodGet}, {f.h.BaselineUpdateHandler, http.MethodPatch},
		{f.h.BaselineDeleteHandler, http.MethodDelete}, {f.h.BaselineNodesHandler, http.MethodGet}} {
		rr := f.baselineDo(call.fn, call.method, "/", "alice", gpuBaseline, jsonID(other.ID))
		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
	}
	rr := f.baselineDo(f.h.BaselineGetHandler, http.MethodGet, "/", "alice", "", "abc")
	require.Equal(t, http.StatusNotFound, rr.Code)
}

func TestBaselineReadNoTier403(t *testing.T) {
	f := setupBaselines(t)
	v := f.createBaseline(t, gpuBaseline)
	f.user(t, "nobody")
	f.tier(t, "nobody", f.env.UUID, users.QueryLevel, users.TierNone)
	require.Equal(t, http.StatusForbidden, f.baselineDo(f.h.BaselinesListHandler, http.MethodGet, "/", "nobody", "", "").Code)
	require.Equal(t, http.StatusForbidden, f.baselineDo(f.h.BaselineGetHandler, http.MethodGet, "/", "nobody", "", idOf(v)).Code)
	require.Equal(t, http.StatusForbidden, f.baselineDo(f.h.BaselineNodesHandler, http.MethodGet, "/", "nobody", "", idOf(v)).Code)
}

func TestBaselineNodesRespectScope(t *testing.T) {
	f := setupBaselines(t)
	v := f.createBaseline(t, gpuBaseline)
	// N2 is sensitive: hidden from the standard tier.
	secret := tags.AdminTag{Name: "secret", EnvironmentID: f.env.ID, Sensitive: true}
	require.NoError(t, f.h.DB.Create(&secret).Error)
	require.NoError(t, f.h.DB.Create(&tags.TaggedNode{AdminTagID: secret.ID, NodeID: f.n2.ID}).Error)
	// A node of the setupConsoleHandlers fixture is also in env; drop it to keep counts exact.
	require.NoError(t, f.h.DB.Exec("DELETE FROM osquery_nodes WHERE uuid = 'NODE-UUID'").Error)

	nodesOf := func(user string, query string) baselines.NodesResponse {
		rr := f.baselineDo(f.h.BaselineNodesHandler, http.MethodGet, "/x"+query, user, "", idOf(v))
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var out baselines.NodesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
		return out
	}
	uuids := func(r baselines.NodesResponse) []string {
		var out []string
		for _, it := range r.Items {
			out = append(out, it.UUID)
		}
		return out
	}

	f.user(t, "tagger")
	f.tier(t, "tagger", f.env.UUID, users.QueryLevel, users.TierTags, 7)
	require.Equal(t, []string{"N1"}, uuids(nodesOf("tagger", "")))
	f.user(t, "standard")
	f.tier(t, "standard", f.env.UUID, users.QueryLevel, users.TierStandard)
	require.Equal(t, []string{"N1"}, uuids(nodesOf("standard", "")))
	require.ElementsMatch(t, []string{"N1", "N2"}, uuids(nodesOf("alice", "")))

	rr := f.baselineDo(f.h.BaselineGetHandler, http.MethodGet, "/", "tagger", "", idOf(v))
	require.Equal(t, http.StatusOK, rr.Code)
	var got baselines.View
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	require.Equal(t, baselines.Counts{Unknown: 1}, got.Counts)

	rr = f.baselineDo(f.h.BaselinesListHandler, http.MethodGet, "/", "tagger", "", "")
	require.Equal(t, http.StatusOK, rr.Code)
	var list []baselines.View
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &list))
	require.Len(t, list, 1)
	require.Equal(t, baselines.Counts{Unknown: 1}, list[0].Counts)

	require.Empty(t, nodesOf("alice", "?status=drifted").Items)
	require.Equal(t, http.StatusBadRequest, f.baselineDo(f.h.BaselineNodesHandler, http.MethodGet, "/x?status=bogus", "alice", "", idOf(v)).Code)
	paged := nodesOf("alice", "?page=2&page_size=1")
	require.Len(t, paged.Items, 1)
	require.EqualValues(t, 2, paged.TotalItems)
	require.Equal(t, 2, paged.TotalPages)
}

func TestBaselineWritesAudited(t *testing.T) {
	f := setupBaselines(t)
	v := f.createBaseline(t, gpuBaseline)
	off := `{"name":"drivers2","category":"gpu","expected":{"driver":["560.*"]},"enabled":false}`
	rr := f.baselineDo(f.h.BaselineUpdateHandler, http.MethodPatch, "/", "alice", off, idOf(v))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var up baselines.View
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &up))
	require.False(t, up.Enabled)
	require.Equal(t, 2, up.Revision)
	require.Equal(t, http.StatusNoContent, f.baselineDo(f.h.BaselineDeleteHandler, http.MethodDelete, "/", "alice", "", idOf(v)).Code)

	var lines []string
	require.NoError(t, f.h.DB.Model(&auditlog.AuditLog{}).Pluck("line", &lines).Error)
	all := strings.Join(lines, "\n")
	for _, want := range []string{"baseline: create " + idOf(v) + " drivers", "baseline: update " + idOf(v) + " drivers2", "baseline: delete " + idOf(v) + " drivers2"} {
		require.Contains(t, all, want)
	}
}
