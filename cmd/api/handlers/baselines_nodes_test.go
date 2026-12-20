package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/stretchr/testify/require"
)

// evidence stores rows as node n's latest baseline result, received now.
func (f tierFixture) evidence(t *testing.T, n nodes.OsqueryNode, category, rows string) {
	t.Helper()
	now := time.Now()
	ev := baselines.Evidence{NodeID: n.ID, EnvironmentID: n.EnvironmentID, Category: category, CollectedAt: &now, ReceivedAt: now, Rows: rows}
	require.NoError(t, f.h.DB.Where(baselines.Evidence{NodeID: n.ID, Category: category}).Assign(ev).FirstOrCreate(&baselines.Evidence{}).Error)
}

func (f tierFixture) drift(t *testing.T, user, uuid string) (int, baselines.DriftResponse) {
	t.Helper()
	rr := f.nodeGet(f.h.NodeDriftHandler, user, map[string]string{"env": f.env.Name, "uuid": uuid})
	var out baselines.DriftResponse
	if rr.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
	}
	return rr.Code, out
}

func TestNodeDriftStatuses(t *testing.T) {
	f := setupBaselines(t)
	code, d := f.drift(t, "alice", "N1")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, baselines.StatusNone, d.Status)

	f.createBaseline(t, gpuBaseline)
	f.evidence(t, f.n1, "gpu", `[{"driver":"560.35.03"}]`)
	_, d = f.drift(t, "alice", "N1")
	require.Equal(t, baselines.StatusBaseline, d.Status)

	f.evidence(t, f.n1, "gpu", `[{"driver":"550.54"}]`)
	_, d = f.drift(t, "alice", "N1")
	require.Equal(t, baselines.StatusDrifted, d.Status)
	require.Len(t, d.Baselines, 1)
	require.Equal(t, "550.54", d.Baselines[0].Differences[0].Found)
}

func TestNodeDriftReenrolledIsUnknown(t *testing.T) {
	f := setupBaselines(t)
	require.NoError(t, f.h.DB.AutoMigrate(&nodes.ArchiveOsqueryNode{}))
	v := f.createBaseline(t, gpuBaseline)
	f.evidence(t, f.n1, "gpu", `[{"driver":"560.35.03"}]`)
	now := time.Now()
	st := baselines.Status{BaselineID: v.ID, NodeID: f.n1.ID, Status: baselines.StatusBaseline, BaselineRevision: v.Revision, CollectedAt: &now, EvaluatedAt: now}
	require.NoError(t, f.h.DB.Create(&st).Error)

	arch := nodes.ArchiveOsqueryNode{NodeID: f.n1.ID, UUID: f.n1.UUID, Trigger: "exists"}
	arch.CreatedAt = time.Now().Add(time.Second)
	require.NoError(t, f.h.DB.Create(&arch).Error)
	_, d := f.drift(t, "alice", "N1")
	require.Equal(t, baselines.StatusUnknown, d.Status)
	require.Equal(t, "collected before enrollment", d.Baselines[0].Reason)
}

func TestNodeDriftOutOfScope404(t *testing.T) {
	f := setupBaselines(t)
	f.user(t, "tagger")
	f.tier(t, "tagger", f.env.UUID, users.QueryLevel, users.TierTags, 7)
	code, _ := f.drift(t, "tagger", "N1")
	require.Equal(t, http.StatusOK, code)
	code, _ = f.drift(t, "tagger", "N2")
	require.Equal(t, http.StatusNotFound, code)
	code, _ = f.drift(t, "tagger", "B1") // another environment's node
	require.Equal(t, http.StatusNotFound, code)
	f.user(t, "nobody")
	code, _ = f.drift(t, "nobody", "N1")
	require.Equal(t, http.StatusForbidden, code)
}

func TestBaselineEvidence404AndOK(t *testing.T) {
	f := setupBaselines(t)
	get := func(user, uuid, category string) (int, baselines.EvidenceResponse) {
		rr := f.nodeGet(f.h.NodeBaselineEvidenceHandler, user, map[string]string{"env": f.env.Name, "uuid": uuid, "category": category})
		var out baselines.EvidenceResponse
		if rr.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
		}
		return rr.Code, out
	}
	code, _ := get("alice", "N1", "gpu")
	require.Equal(t, http.StatusNotFound, code)
	code, _ = get("alice", "N1", "Bad!")
	require.Equal(t, http.StatusBadRequest, code)

	f.evidence(t, f.n1, "gpu", `[{"driver":"560.35.03"}]`)
	code, ev := get("alice", "N1", "gpu")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "gpu", ev.Category)
	require.JSONEq(t, `[{"driver":"560.35.03"}]`, string(ev.Rows))
	require.NotNil(t, ev.CollectedAt)

	f.user(t, "tagger")
	f.tier(t, "tagger", f.env.UUID, users.QueryLevel, users.TierTags, 9)
	code, _ = get("tagger", "N1", "gpu")
	require.Equal(t, http.StatusNotFound, code)
}

func TestNodesPagedDriftedFilter(t *testing.T) {
	f := setupBaselines(t)
	f.createBaseline(t, gpuBaseline)
	f.evidence(t, f.n1, "gpu", `[{"driver":"550.54"}]`)
	f.evidence(t, f.n2, "gpu", `[{"driver":"560.35.03"}]`)
	require.NoError(t, (&baselines.Sweeper{DB: f.h.DB}).Sweep(t.Context()))

	paged := func(h http.HandlerFunc, user, query string) (int, types.NodesPagedResponse) {
		r := consoleRequest(http.MethodGet, "/x?"+query, nil, user)
		r.SetPathValue("env", f.env.Name)
		rr := httptest.NewRecorder()
		h(rr, r)
		var out types.NodesPagedResponse
		if rr.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
		}
		return rr.Code, out
	}
	code, out := paged(f.h.NodesPagedHandler, "alice", "drifted=true")
	require.Equal(t, http.StatusOK, code)
	require.Len(t, out.Items, 1)
	require.Equal(t, "N1", out.Items[0].UUID)

	code, _ = paged(f.h.NodesPagedHandler, "alice", "drifted=yes")
	require.Equal(t, http.StatusBadRequest, code)

	f.user(t, "viewer")
	require.NoError(t, f.h.Users.SetEnvLevel("viewer", f.env.UUID, users.UserLevel, true))
	code, _ = paged(f.h.NodesPagedHandler, "viewer", "")
	require.Equal(t, http.StatusOK, code)
	code, _ = paged(f.h.NodesPagedHandler, "viewer", "drifted=true")
	require.Equal(t, http.StatusForbidden, code)

	f.h.Baselines = nil
	code, _ = paged(f.h.NodesPagedHandler, "alice", "drifted=true")
	require.Equal(t, http.StatusBadRequest, code)
}
