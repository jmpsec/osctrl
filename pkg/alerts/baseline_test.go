package alerts

import (
	"strings"
	"testing"
)

func TestValidateBaselineDriftRule(t *testing.T) {
	tests := []struct {
		name string
		rule AlertRule
		ok   bool
	}{
		{"any baseline", AlertRule{Name: "drift", Source: SourceBaselineDrift}, true},
		{"128-character name", AlertRule{Name: "drift", Source: SourceBaselineDrift, MatchValue: strings.Repeat("a", 128)}, true},
		{"129-character name", AlertRule{Name: "drift", Source: SourceBaselineDrift, MatchValue: strings.Repeat("a", 129)}, false},
		{"pattern fields ignored", AlertRule{Name: "drift", Source: SourceBaselineDrift, MatchType: MatchTypeRegex, MatchValue: "("}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRule(tt.rule)
			if (err == nil) != tt.ok {
				t.Fatalf("ValidateRule() error = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

func TestBaselineDriftRuleRoundTripAndSnapshot(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.CreateRule(AlertRule{Name: "drift", Source: SourceBaselineDrift, MatchValue: "gpu", Enabled: true}); err != nil {
		t.Fatalf("create: %v", err)
	}
	store := NewStore()
	if err := m.LoadSnapshot(store); err != nil {
		t.Fatalf("load: %v", err)
	}
	rs := store.Snapshot()
	if len(rs.baselineDrift) != 1 {
		t.Fatalf("baselineDrift rules = %d, want 1", len(rs.baselineDrift))
	}
	if r, s, q := rs.counts(); r+s+q != 0 {
		t.Fatalf("log buckets = %d/%d/%d, want empty", r, s, q)
	}
}

func baselineRuleSet(t *testing.T, rules ...AlertRule) *RuleSet {
	t.Helper()
	rs := &RuleSet{}
	for i, r := range rules {
		r.ID = uint(i + 1)
		r.Source = SourceBaselineDrift
		cr, err := CompileRule(r)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		rs.baselineDrift = append(rs.baselineDrift, cr)
	}
	return rs
}

func gpuDrift() BaselineDrift {
	return BaselineDrift{EnvironmentID: 1, Environment: "prod", NodeUUID: "A", Hostname: "gpu-node-29", Baseline: "gpu",
		Differences: []DriftDifference{{Column: "driver", Found: "550.54", Expected: []string{"560.35.*"}}}}
}

func TestMatchBaselineDrift(t *testing.T) {
	tests := []struct {
		name  string
		rule  AlertRule
		drift func(*BaselineDrift)
		want  int
	}{
		{"any baseline, all environments", AlertRule{Name: "r"}, nil, 1},
		{"exact name", AlertRule{Name: "r", MatchValue: "gpu"}, nil, 1},
		{"name trimmed", AlertRule{Name: "r", MatchValue: "  gpu  "}, nil, 1},
		{"case differs", AlertRule{Name: "r", MatchValue: "GPU"}, nil, 0},
		{"other baseline", AlertRule{Name: "r", MatchValue: "gpu"}, func(d *BaselineDrift) { d.Baseline = "gpu-old" }, 0},
		{"other environment", AlertRule{Name: "r", EnvironmentID: 2}, nil, 0},
		{"same environment", AlertRule{Name: "r", EnvironmentID: 1}, nil, 1},
		{"other node", AlertRule{Name: "r", NodeUUID: "B"}, nil, 0},
		{"same node", AlertRule{Name: "r", NodeUUID: "A"}, nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := gpuDrift()
			if tt.drift != nil {
				tt.drift(&d)
			}
			if got := len(baselineRuleSet(t, tt.rule).MatchBaselineDrift([]BaselineDrift{d})); got != tt.want {
				t.Fatalf("hits = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestBaselineDriftHitFields(t *testing.T) {
	rs := baselineRuleSet(t, AlertRule{Name: "gpu drift", CooldownMinutes: 30, GroupBy: GroupByNode, DigestMinutes: 10, ChannelIDs: "[1,2]"})
	hits := rs.MatchBaselineDrift([]BaselineDrift{gpuDrift()})
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1", len(hits))
	}
	h := hits[0]
	if h.RuleID != 1 || h.RuleName != "gpu drift" || h.EnvironmentID != 1 || h.Environment != "prod" || h.NodeUUID != "A" || h.Entity != "A:gpu" {
		t.Fatalf("identity fields wrong: %+v", h)
	}
	if h.CooldownMinutes != 30 || h.GroupBy != GroupByNode || h.DigestMinutes != 10 || len(h.Channels) != 2 {
		t.Fatalf("rule fields not copied: %+v", h)
	}
}

func TestBaselineDriftDetail(t *testing.T) {
	long := strings.Repeat("x", 2000)
	tests := []struct {
		name  string
		drift func(*BaselineDrift)
		check func(t *testing.T, detail string)
	}{
		{"one difference", nil, equals("gpu-node-29 (gpu): driver 550.54 (expected 560.35.*)")},
		{"two differences", func(d *BaselineDrift) {
			d.Differences = append(d.Differences, DriftDifference{Column: "cuda", Found: "12.2", Expected: []string{"12.4"}})
		}, equals("gpu-node-29 (gpu): driver 550.54 (expected 560.35.*); cuda 12.2 (expected 12.4)")},
		{"many expected values", func(d *BaselineDrift) {
			d.Differences[0].Expected = []string{"a", "b", "c", "d", "e"}
		}, equals("gpu-node-29 (gpu): driver 550.54 (expected a, b, c, +2 more)")},
		{"empty found value", func(d *BaselineDrift) { d.Differences[0].Found = "" },
			equals("gpu-node-29 (gpu): driver (empty) (expected 560.35.*)")},
		{"no rows", func(d *BaselineDrift) { d.Differences, d.Reason = nil, "no rows" },
			equals("gpu-node-29 (gpu): no rows")},
		{"no hostname", func(d *BaselineDrift) { d.Hostname = "" }, func(t *testing.T, detail string) {
			if !strings.HasPrefix(detail, "A (gpu): ") {
				t.Fatalf("detail = %q, want the node UUID first", detail)
			}
		}},
		{"control characters", func(d *BaselineDrift) {
			d.Hostname, d.Differences[0].Found = "evil\nhost", "5\t\x1b[31m"
		}, func(t *testing.T, detail string) {
			if strings.ContainsAny(detail, "\n\t\x1b") {
				t.Fatalf("detail keeps control characters: %q", detail)
			}
		}},
		{"truncated", func(d *BaselineDrift) { d.Differences[0].Found = long }, func(t *testing.T, detail string) {
			if len(detail) > detailMax || !strings.HasSuffix(detail, "...") {
				t.Fatalf("detail not truncated: %d bytes", len(detail))
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := gpuDrift()
			if tt.drift != nil {
				tt.drift(&d)
			}
			hits := baselineRuleSet(t, AlertRule{Name: "r"}).MatchBaselineDrift([]BaselineDrift{d})
			if len(hits) != 1 {
				t.Fatalf("hits = %d, want 1", len(hits))
			}
			tt.check(t, hits[0].Detail)
		})
	}
}

func equals(want string) func(t *testing.T, detail string) {
	return func(t *testing.T, detail string) {
		t.Helper()
		if detail != want {
			t.Fatalf("detail = %q, want %q", detail, want)
		}
	}
}

func TestIngestMatcherBaselineDriftEnqueues(t *testing.T) {
	store := NewStore()
	store.Publish(baselineRuleSet(t, AlertRule{Name: "r"}))
	sink := &recordingSinkRef{}
	m := NewIngestMatcher(store, NewSyncWorker(store, nil, nil, sink))
	m.MatchBaselineDrift([]BaselineDrift{gpuDrift()})
	if got := len(sink.snapshot()); got != 1 {
		t.Fatalf("delivered = %d, want 1", got)
	}
	var nilMatcher *IngestMatcher
	nilMatcher.MatchBaselineDrift([]BaselineDrift{gpuDrift()})
}
