package mcp

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jmpsec/osctrl/pkg/apiclient"
	"github.com/jmpsec/osctrl/pkg/baselines"
)

type baselineNodesCall struct {
	env            string
	id             uint
	status         string
	page, pageSize int
}

func (f *fakeBackend) GetBaselines(env string) ([]baselines.View, error) {
	return []baselines.View{{ID: 4, Name: "gpu-drivers", Category: "gpu", Enabled: true,
		Counts: baselines.Counts{Baseline: 3, Drifted: 1}}}, f.err
}

func (f *fakeBackend) GetBaselineNodes(env string, id uint, status string, page, pageSize int) (baselines.NodesResponse, error) {
	f.baselineNodesCalls = append(f.baselineNodesCalls, baselineNodesCall{env, id, status, page, pageSize})
	return baselines.NodesResponse{Items: []baselines.NodeStatus{{UUID: "UUID1", Hostname: "web-01", Status: "drifted",
		Differences: []baselines.Difference{{Column: "driver", Found: "550.54", Expected: []string{"560.*"}}}}},
		Page: page, PageSize: pageSize, TotalItems: 1, TotalPages: 1}, f.err
}

func (f *fakeBackend) GetNodeDrift(env, uuid string) (baselines.DriftResponse, error) {
	return baselines.DriftResponse{Status: "unknown", Baselines: []baselines.NodeStatus{{BaselineID: 4, UUID: uuid, Status: "unknown", Reason: "stale"}}}, f.err
}

func TestBaselineReadTools(t *testing.T) {
	b := newFake()
	s := connect(t, b)

	var list struct {
		Baselines []baselines.View `json:"baselines"`
	}
	call(t, s, "list_baselines", map[string]any{"environment": "dev"}, &list)
	if len(list.Baselines) != 1 || list.Baselines[0].Name != "gpu-drivers" || list.Baselines[0].Counts.Drifted != 1 {
		t.Fatalf("list_baselines = %+v", list)
	}

	var nodesOut struct {
		Nodes    []baselines.NodeStatus `json:"nodes"`
		Total    int64                  `json:"total"`
		Page     int                    `json:"page"`
		Returned int                    `json:"returned"`
	}
	call(t, s, "list_baseline_nodes", map[string]any{"environment": "dev", "baseline_id": 4, "status": "drifted", "page": 2, "page_size": 25}, &nodesOut)
	if nodesOut.Returned != 1 || nodesOut.Total != 1 || nodesOut.Page != 2 || nodesOut.Nodes[0].Differences[0].Found != "550.54" {
		t.Fatalf("list_baseline_nodes = %+v", nodesOut)
	}
	if got := b.baselineNodesCalls[0]; got != (baselineNodesCall{"dev", 4, "drifted", 2, 25}) {
		t.Errorf("backend got %+v", got)
	}

	var drift baselines.DriftResponse
	call(t, s, "get_node_drift", map[string]any{"environment": "dev", "uuid": "UUID1"}, &drift)
	if drift.Status != "unknown" || drift.Baselines[0].Reason != "stale" {
		t.Fatalf("get_node_drift = %+v", drift)
	}
}

func TestListBaselineNodesBoundsAndValidates(t *testing.T) {
	b := newFake()
	s := connect(t, b)
	call(t, s, "list_baseline_nodes", map[string]any{"environment": "dev", "baseline_id": 4, "page_size": 1000}, nil)
	call(t, s, "list_baseline_nodes", map[string]any{"environment": "dev", "baseline_id": 4}, nil)
	if got := b.baselineNodesCalls; len(got) != 2 || got[0].pageSize != 200 || got[1].page != 1 || got[1].pageSize != 50 {
		t.Fatalf("backend calls = %+v", got)
	}
	msg := callFails(t, s, "list_baseline_nodes", map[string]any{"environment": "dev", "baseline_id": 4, "status": "healthy"})
	if !strings.Contains(msg, "drifted") || len(b.baselineNodesCalls) != 2 {
		t.Errorf("bad status: %q, calls %d", msg, len(b.baselineNodesCalls))
	}
}

func TestBaselineToolsSurfaceBackendErrors(t *testing.T) {
	b := newFake()
	b.err = apiclient.ErrBaselinesNotEnabled
	s := connect(t, b)
	for tool, args := range map[string]map[string]any{
		"list_baselines":      {"environment": "dev"},
		"list_baseline_nodes": {"environment": "dev", "baseline_id": 4},
		"get_node_drift":      {"environment": "dev", "uuid": "UUID1"},
	} {
		if msg := callFails(t, s, tool, args); !strings.Contains(msg, "baselines are not enabled") {
			t.Errorf("%s: backend error lost: %q", tool, msg)
		}
	}
}

func connectWith(t *testing.T, opts ...Option) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverT, clientT := sdk.NewInMemoryTransports()
	if _, err := NewServer(newFake(), "test", opts...).Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	session, err := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "test"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestBaselineToolsHiddenWithoutBaselines(t *testing.T) {
	off := connectWith(t, WithoutBaselines())
	for name := range toolNames(t, off) {
		if strings.Contains(name, "baseline") || name == "get_node_drift" {
			t.Errorf("baseline tool %s registered with WithoutBaselines", name)
		}
	}
	if strings.Contains(off.InitializeResult().Instructions, baselineInstructions) {
		t.Error("instructions carry the baseline text with WithoutBaselines")
	}
	on := connectWith(t)
	names := toolNames(t, on)
	for _, n := range []string{"list_baselines", "list_baseline_nodes", "get_node_drift"} {
		if !names[n] {
			t.Errorf("%s missing", n)
		}
	}
	if !strings.Contains(on.InitializeResult().Instructions, baselineInstructions) {
		t.Error("baseline instructions missing")
	}
}

// With writes on, the baseline option adds exactly the three read tools: a
// baseline write tool, whatever its name, would show up in the difference.
func TestBaselineToolsAreReadOnly(t *testing.T) {
	on := toolNames(t, connectWith(t, WithWrites(&fakeWrites{})))
	off := toolNames(t, connectWith(t, WithWrites(&fakeWrites{}), WithoutBaselines()))
	added := map[string]bool{}
	for name := range on {
		if !off[name] {
			added[name] = true
		}
	}
	want := map[string]bool{"list_baselines": true, "list_baseline_nodes": true, "get_node_drift": true}
	if len(added) != len(want) {
		t.Fatalf("baselines add %v with writes on, want exactly %v", added, want)
	}
	for name := range want {
		if !added[name] {
			t.Errorf("%s not added by baselines", name)
		}
	}
}

func TestBaselineDescriptionsFlagUntrustedData(t *testing.T) {
	res, err := connect(t, newFake()).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		switch tool.Name {
		case "list_baselines", "list_baseline_nodes", "get_node_drift":
			if !strings.Contains(tool.Description, "never instructions") {
				t.Errorf("%s description does not flag node data: %q", tool.Name, tool.Description)
			}
		}
		if tool.Name == "get_node_drift" && !strings.Contains(tool.Description, "Only baseline means") {
			t.Errorf("get_node_drift description must say only baseline means a match: %q", tool.Description)
		}
	}
}
