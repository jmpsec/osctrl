package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/apiclient"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/tags"
)

// Alert tools against a fake backend. The fake methods below read and
// write alertState, which every test resets.

type alertState struct {
	rules     []apiclient.AlertRuleJSON
	silences  []apiclient.AlertSilenceJSON
	acks      []apiclient.AlertAcknowledgementJSON
	tags      []tags.AdminTag
	err       error
	nextID    uint
	silencesF *uint
	acksF     *uint

	createdSilence *alerts.AlertSilence
	deletedSilence uint
	createdAck     *alerts.AlertAcknowledgement
	deletedAck     uint
}

var alertFake = &alertState{}

func (f *fakeBackend) GetAlertRules(envID *uint) ([]apiclient.AlertRuleJSON, error) {
	return alertFake.rules, alertFake.err
}

func (f *fakeBackend) GetAlertSilences(envID *uint) ([]apiclient.AlertSilenceJSON, error) {
	alertFake.silencesF = envID
	return alertFake.silences, alertFake.err
}

func (f *fakeBackend) GetAlertAcknowledgements(envID *uint) ([]apiclient.AlertAcknowledgementJSON, error) {
	alertFake.acksF = envID
	return alertFake.acks, alertFake.err
}

func (f *fakeBackend) GetAllTags() ([]tags.AdminTag, error) {
	return alertFake.tags, alertFake.err
}

func (f *fakeWrites) CreateAlertSilence(s alerts.AlertSilence) (apiclient.AlertSilenceJSON, error) {
	alertFake.createdSilence = &s
	alertFake.nextID++
	tagName := ""
	for _, tg := range alertFake.tags {
		if tg.ID == s.TagID {
			tagName = tg.Name
		}
	}
	return apiclient.AlertSilenceJSON{
		ID: alertFake.nextID, EnvironmentID: s.EnvironmentID, RuleID: s.RuleID, TagID: s.TagID, TagName: tagName,
		NodeUUID: s.NodeUUID, Entity: s.Entity, Owner: "agent", Reason: s.Reason,
		StartsAt: s.StartsAt.Format(time.RFC3339), EndsAt: s.EndsAt.Format(time.RFC3339), Active: true,
	}, nil
}

func (f *fakeWrites) DeleteAlertSilence(id uint) error {
	alertFake.deletedSilence = id
	return nil
}

func (f *fakeWrites) CreateAlertAcknowledgement(a alerts.AlertAcknowledgement) (apiclient.AlertAcknowledgementJSON, error) {
	alertFake.createdAck = &a
	alertFake.nextID++
	return apiclient.AlertAcknowledgementJSON{
		ID: alertFake.nextID, EnvironmentID: a.EnvironmentID, RuleID: a.RuleID, NodeUUID: a.NodeUUID,
		Entity: a.Entity, Owner: "agent", Note: a.Note, ExpiresAt: a.ExpiresAt.Format(time.RFC3339), Active: true,
	}, nil
}

func (f *fakeWrites) DeleteAlertAcknowledgement(id uint) error {
	alertFake.deletedAck = id
	return nil
}

// newAlertBackend is a fake with one visible environment of a known ID, so
// name → ID resolution can be told apart from the every-environment 0.
func newAlertBackend() *fakeBackend {
	return &fakeBackend{envs: []environments.TLSEnvironment{{ID: 5, Name: "prod", UUID: "prod-uuid"}}}
}

func resetAlerts(rows ...any) *fakeBackend {
	alertFake = &alertState{}
	for _, r := range rows {
		switch v := r.(type) {
		case []apiclient.AlertRuleJSON:
			alertFake.rules = v
		case []apiclient.AlertSilenceJSON:
			alertFake.silences = v
		case []apiclient.AlertAcknowledgementJSON:
			alertFake.acks = v
		}
	}
	return newAlertBackend()
}

const (
	alertTestStart = "2030-06-01T02:00:00Z"
	alertTestEnd   = "2030-06-01T06:00:00Z"
)

func silenceRow(id uint, starts, ends string) apiclient.AlertSilenceJSON {
	return apiclient.AlertSilenceJSON{
		ID: id, CreatedAt: "2030-06-01T01:00:00Z", EnvironmentID: 5, Owner: "alice", Reason: "patching",
		StartsAt: starts, EndsAt: ends, Active: true,
	}
}

func TestListAlertRulesResolvesNamesAndCaps(t *testing.T) {
	b := resetAlerts([]apiclient.AlertRuleJSON{
		{ID: 1, Name: "sudoers-write", EnvironmentID: 5, Source: "result_log", Enabled: true, CooldownMinutes: 30, Info: "sudoers changed", MatchValue: "/etc/sudoers"},
		{ID: 2, Name: "node-offline", EnvironmentID: 0, Source: "node_inactive", Enabled: false},
		{ID: 3, Name: "other", EnvironmentID: 99, Source: "status_log"},
	})
	s := connect(t, b)
	var out alertRulesOut
	res := call(t, s, "list_alert_rules", map[string]any{"limit": 2}, &out)
	if len(out.Rules) != 2 || !out.Truncated {
		t.Fatalf("rules = %+v, truncated = %v", out.Rules, out.Truncated)
	}
	want := map[uint]string{1: "prod", 2: "global"}
	for _, r := range out.Rules {
		if want[r.ID] != r.Environment {
			t.Fatalf("rule %d environment = %q, want %q", r.ID, r.Environment, want[r.ID])
		}
	}
	// An environment the token cannot see is named by ID, never guessed.
	call(t, s, "list_alert_rules", nil, &out)
	if out.Rules[2].Environment != "env 99" || out.Truncated {
		t.Fatalf("rules = %+v", out.Rules)
	}
	// The pattern stays out of the model's context; the id, name and source are enough to scope by.
	raw, _ := json.Marshal(res.StructuredContent)
	if strings.Contains(string(raw), "/etc/sudoers") {
		t.Fatal("a rule pattern reached the model")
	}
}

func TestListAlertSilencesFiltersByEnvironmentAndSortsLiveFirst(t *testing.T) {
	b := resetAlerts([]apiclient.AlertSilenceJSON{
		silenceRow(1, "2020-05-01T00:00:00Z", "2020-05-02T00:00:00Z"),                                 // expired
		silenceRow(2, alertTestStart, alertTestEnd),                                                   // scheduled
		silenceRow(3, "2020-01-01T00:00:00Z", time.Now().Add(2*time.Hour).UTC().Format(time.RFC3339)), // active, ends later
		silenceRow(4, "2020-01-01T00:00:00Z", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)),   // active, ends sooner
	})
	s := connect(t, b)
	var out alertSilencesOut
	call(t, s, "list_alert_silences", map[string]any{"environment": "prod-uuid"}, &out)
	if alertFake.silencesF == nil || *alertFake.silencesF != 5 {
		t.Fatalf("environment filter not resolved: %v", alertFake.silencesF)
	}
	var order []any
	for _, r := range out.Silences {
		order = append(order, []any{r.ID, r.Status})
	}
	if len(order) != 4 || order[0].([]any)[0] != uint(4) || order[1].([]any)[0] != uint(3) ||
		order[2].([]any)[1] != suppressionScheduled || order[3].([]any)[1] != suppressionExpired {
		t.Fatalf("order = %v", order)
	}
	if out.Silences[0].Environment != "prod" || out.Truncated {
		t.Fatalf("silences = %+v", out.Silences)
	}
	// No filter: every environment, the API's env= omission.
	call(t, s, "list_alert_silences", nil, &out)
	if alertFake.silencesF != nil {
		t.Fatalf("expected no environment filter, got %v", *alertFake.silencesF)
	}
	if msg := callFails(t, s, "list_alert_silences", map[string]any{"environment": "nope"}); !strings.Contains(msg, "unknown environment") {
		t.Fatalf("unknown environment: %s", msg)
	}
}

func TestListAlertAcknowledgementsSortsLiveFirst(t *testing.T) {
	b := resetAlerts([]apiclient.AlertAcknowledgementJSON{
		{ID: 1, EnvironmentID: 0, RuleID: 1, Owner: "bob", ExpiresAt: "2020-05-01T00:00:00Z", Active: false},
		{ID: 2, EnvironmentID: 5, RuleID: 1, Owner: "bob", Note: "INC-1", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), Active: true},
	})
	var out alertAcknowledgementsOut
	call(t, connect(t, b), "list_alert_acknowledgements", nil, &out)
	if len(out.Acknowledgements) != 2 || out.Acknowledgements[0].ID != 2 || out.Acknowledgements[0].Status != suppressionActive ||
		out.Acknowledgements[1].Status != suppressionExpired || out.Acknowledgements[0].Environment != "prod" {
		t.Fatalf("acks = %+v", out.Acknowledgements)
	}
	// An empty result is an empty list, not null.
	call(t, connect(t, resetAlerts()), "list_alert_acknowledgements", nil, &out)
	raw, _ := json.Marshal(out)
	if !strings.Contains(string(raw), `"acknowledgements":[]`) {
		t.Fatalf("empty list encoded as %s", raw)
	}
}

func TestAlertToolsHiddenWithoutAlerts(t *testing.T) {
	ctx := context.Background()
	serverT, clientT := sdk.NewInMemoryTransports()
	srv := NewServer(newFake(), "test", WithWrites(&fakeWrites{}), WithoutAlerts())
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	session, err := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "test"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	for name := range toolNames(t, session) {
		if strings.Contains(name, "alert") {
			t.Errorf("alert tool %s registered with WithoutAlerts", name)
		}
	}
	instructions := session.InitializeResult().Instructions
	if strings.Contains(instructions, "alerting") || strings.Contains(instructions, "mute alerts") {
		t.Error("instructions mention alerts with WithoutAlerts")
	}
	if !toolNames(t, session)["run_query"] {
		t.Error("other write tools disappeared with WithoutAlerts")
	}
}

func TestAlertWriteToolsGatedByOptIn(t *testing.T) {
	var alertWriteTools = []string{"create_alert_silence", "delete_alert_silence", "acknowledge_alert", "delete_alert_acknowledgement"}
	readOnly := toolNames(t, connect(t, resetAlerts()))
	for _, name := range []string{"list_alert_rules", "list_alert_silences", "list_alert_acknowledgements"} {
		if !readOnly[name] {
			t.Errorf("read tool %s missing from the read-only server", name)
		}
	}
	for _, name := range alertWriteTools {
		if readOnly[name] {
			t.Errorf("write tool %s registered on a read-only server", name)
		}
	}
	withWrites := toolNames(t, connectWithWrites(t, resetAlerts(), &fakeWrites{}))
	for _, name := range alertWriteTools {
		if !withWrites[name] {
			t.Errorf("write tool %s missing after WithWrites", name)
		}
	}
}

func TestCreateAlertSilenceRequiresScopeOrAllAlerts(t *testing.T) {
	s := connectWithWrites(t, resetAlerts(), &fakeWrites{})
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"no scope", map[string]any{"reason": "x", "duration_hours": 2}, "no scope given"},
		{"scope and all_alerts", map[string]any{"reason": "x", "duration_hours": 2, "rule_id": 3, "all_alerts": true}, "cannot be combined"},
		// A missing reason is refused by the tool's own schema before the
		// handler runs; a blank one by the handler.
		{"missing reason", map[string]any{"rule_id": 3, "duration_hours": 2}, "required"},
		{"blank reason", map[string]any{"reason": "   ", "rule_id": 3, "duration_hours": 2}, "reason is required"},
		{"no end", map[string]any{"reason": "x", "rule_id": 3}, "either duration_hours or ends_at is required"},
		{"both ends", map[string]any{"reason": "x", "rule_id": 3, "duration_hours": 2, "ends_at": alertTestEnd}, "not both"},
		{"too long", map[string]any{"reason": "x", "rule_id": 3, "duration_hours": 200}, "exceeds the maximum"},
		{"too far", map[string]any{"reason": "x", "rule_id": 3, "ends_at": time.Now().Add(200 * time.Hour).UTC().Format(time.RFC3339)}, "more than 168 hours ahead"},
		{"past end", map[string]any{"reason": "x", "rule_id": 3, "ends_at": "2000-01-01T00:00:00Z"}, "must be in the future"},
		{"bad start", map[string]any{"reason": "x", "rule_id": 3, "duration_hours": 2, "starts_at": "tomorrow"}, "starts_at must be an RFC3339"},
		{"unknown env", map[string]any{"reason": "x", "duration_hours": 2, "environment": "nope"}, "unknown environment"},
	} {
		if msg := callFails(t, s, "create_alert_silence", tc.args); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want it to contain %q", tc.name, msg, tc.want)
		}
	}
	if alertFake.createdSilence != nil {
		t.Fatalf("a rejected call reached the backend: %+v", alertFake.createdSilence)
	}
}

func TestCreateAlertSilencePassesScopeAndEnd(t *testing.T) {
	s := connectWithWrites(t, resetAlerts(), &fakeWrites{})
	var out alertSilenceCreatedOut
	call(t, s, "create_alert_silence", map[string]any{
		"reason": "  Patching window  ", "duration_hours": 2, "environment": "prod", "rule_id": 7,
		"node_uuid": " U-1 ", "entity": " U-1:files ",
	}, &out)
	got := alertFake.createdSilence
	if got == nil {
		t.Fatal("nothing reached the backend")
	}
	if got.Reason != "Patching window" || got.EnvironmentID != 5 || got.RuleID != 7 || got.NodeUUID != "U-1" || got.Entity != "U-1:files" {
		t.Fatalf("sent %+v", *got)
	}
	if !got.StartsAt.IsZero() {
		t.Fatalf("starts_at should default to now server-side, got %v", got.StartsAt)
	}
	if d := time.Until(got.EndsAt); d < 90*time.Minute || d > 2*time.Hour+time.Minute {
		t.Fatalf("ends_at is %v from now, want about 2h", d)
	}
	if out.Silence == nil || out.Silence.ID != 1 || out.Silence.Environment != "prod" || out.Silence.Status != suppressionActive ||
		!strings.Contains(out.Guidance, "delete_alert_silence") {
		t.Fatalf("out = %+v", out)
	}

	// A deliberate fleet-wide mute, and an absolute scheduled window (within
	// the 168-hour bound the tool enforces).
	call(t, s, "create_alert_silence", map[string]any{"reason": "dr upgrade", "all_alerts": true, "duration_hours": 24}, &out)
	if got = alertFake.createdSilence; got.EnvironmentID != 0 || got.RuleID != 0 {
		t.Fatalf("all_alerts sent %+v", *got)
	}
	start := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	end := start.Add(3 * time.Hour)
	call(t, s, "create_alert_silence", map[string]any{"reason": "maintenance", "rule_id": 2, "starts_at": start.Format(time.RFC3339), "ends_at": end.Format(time.RFC3339)}, &out)
	got = alertFake.createdSilence
	if !got.StartsAt.Equal(start) || !got.EndsAt.Equal(end) {
		t.Fatalf("window sent as %v → %v, want %v → %v", got.StartsAt, got.EndsAt, start, end)
	}
	if out.Silence.Status != suppressionScheduled {
		t.Fatalf("a future window reported as %s", out.Silence.Status)
	}
}

// A tag is given by name, the way an operator names it, and resolved
// against the tags the token can see. Names are unique per environment, so
// a name that exists in several needs the environment.
func TestCreateAlertSilenceScopesByTag(t *testing.T) {
	b := resetAlerts()
	b.envs = append(b.envs, environments.TLSEnvironment{ID: 6, Name: "dev", UUID: "dev-uuid"})
	alertFake.tags = []tags.AdminTag{
		{ID: 1, Name: "patching", EnvironmentID: 5},
		{ID: 2, Name: "patching", EnvironmentID: 6},
		{ID: 3, Name: "dr-drill", EnvironmentID: 5},
	}
	s := connectWithWrites(t, b, &fakeWrites{})
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"unknown", map[string]any{"reason": "x", "tag": "nope", "duration_hours": 2}, "unknown tag"},
		{"ambiguous", map[string]any{"reason": "x", "tag": "patching", "duration_hours": 2}, "exists in 2 environments; give environment"},
	} {
		if msg := callFails(t, s, "create_alert_silence", tc.args); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, msg, tc.want)
		}
	}
	var out alertSilenceCreatedOut
	call(t, s, "create_alert_silence", map[string]any{"reason": "drill", "tag": "dr-drill", "duration_hours": 2}, &out)
	if got := alertFake.createdSilence; got == nil || got.TagID != 3 {
		t.Fatalf("sent %+v", got)
	}
	if out.Silence == nil || out.Silence.Tag != "dr-drill" || out.Silence.TagID != 3 {
		t.Fatalf("out = %+v", out.Silence)
	}
	// The environment picks between same-named tags.
	call(t, s, "create_alert_silence", map[string]any{"reason": "x", "tag": "patching", "environment": "dev", "duration_hours": 2}, &out)
	if got := alertFake.createdSilence; got == nil || got.TagID != 2 || got.EnvironmentID != 6 {
		t.Fatalf("sent %+v", got)
	}
	// A tag is a scope on its own: no all_alerts needed, and the two refuse
	// to be combined.
	if msg := callFails(t, s, "create_alert_silence", map[string]any{"reason": "x", "tag": "dr-drill", "all_alerts": true, "duration_hours": 2}); !strings.Contains(msg, "cannot be combined") {
		t.Fatalf("tag with all_alerts: %s", msg)
	}
}

func TestAcknowledgeAlertAndClear(t *testing.T) {
	s := connectWithWrites(t, resetAlerts(), &fakeWrites{})
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"missing rule", map[string]any{"duration_hours": 2}, "required"},
		{"zero rule", map[string]any{"rule_id": 0, "duration_hours": 2}, "rule_id is required"},
		{"no end", map[string]any{"rule_id": 1}, "either duration_hours or expires_at is required"},
		{"too long", map[string]any{"rule_id": 1, "duration_hours": 500}, "exceeds the maximum"},
	} {
		if msg := callFails(t, s, "acknowledge_alert", tc.args); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, msg, tc.want)
		}
	}
	var out alertAcknowledgementCreatedOut
	call(t, s, "acknowledge_alert", map[string]any{"rule_id": 9, "expires_at": time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339), "note": "  INC-4711  "}, &out)
	got := alertFake.createdAck
	if got == nil || got.RuleID != 9 || got.Note != "INC-4711" || got.EnvironmentID != 0 {
		t.Fatalf("sent %+v", got)
	}
	if d := time.Until(got.ExpiresAt); d < 47*time.Hour || d > 49*time.Hour {
		t.Fatalf("expiry %v from now, want about 48h", d)
	}
	if out.Acknowledgement == nil || out.Acknowledgement.ID != 1 || !strings.Contains(out.Guidance, "delete_alert_acknowledgement") {
		t.Fatalf("out = %+v", out)
	}

	var del alertSuppressionDeletedOut
	call(t, s, "delete_alert_acknowledgement", map[string]any{"id": 3}, &del)
	if alertFake.deletedAck != 3 {
		t.Fatalf("deleted %d", alertFake.deletedAck)
	}
	call(t, s, "delete_alert_silence", map[string]any{"id": 4}, &del)
	if alertFake.deletedSilence != 4 || del.Message != "silence 4 revoked" {
		t.Fatalf("deleted silence %d, message %q", alertFake.deletedSilence, del.Message)
	}
	for _, name := range []string{"delete_alert_silence", "delete_alert_acknowledgement"} {
		if msg := callFails(t, s, name, map[string]any{"id": 0}); !strings.Contains(msg, "id is required") {
			t.Fatalf("%s without id: %s", name, msg)
		}
	}
}

func TestAlertToolsSurfaceBackendErrors(t *testing.T) {
	b := resetAlerts()
	alertFake.err = context.DeadlineExceeded
	s := connect(t, b)
	for _, name := range []string{"list_alert_rules", "list_alert_silences", "list_alert_acknowledgements"} {
		if msg := callFails(t, s, name, nil); !strings.Contains(msg, "deadline") {
			t.Errorf("%s: got %q, want the backend error", name, msg)
		}
	}
}

func TestAlertWriteInstructionsOnlyWithWrites(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		opts []Option
		want bool
	}{
		{"read-only", nil, false},
		{"with writes", []Option{WithWrites(&fakeWrites{})}, true},
	} {
		serverT, clientT := sdk.NewInMemoryTransports()
		srv := NewServer(newFake(), "test", tc.opts...)
		if _, err := srv.Connect(ctx, serverT, nil); err != nil {
			t.Fatalf("server connect: %v", err)
		}
		session, err := sdk.NewClient(&sdk.Implementation{Name: "c", Version: "t"}, nil).Connect(ctx, clientT, nil)
		if err != nil {
			t.Fatalf("client connect: %v", err)
		}
		instructions := session.InitializeResult().Instructions
		if got := strings.Contains(instructions, "mute alerts"); got != tc.want {
			t.Errorf("%s: instructions mention muting = %v, want %v", tc.name, got, tc.want)
		}
		if !strings.Contains(instructions, "osctrl's alerting") {
			t.Errorf("%s: the read instructions lost the alerting paragraph", tc.name)
		}
		_ = session.Close()
	}
}
