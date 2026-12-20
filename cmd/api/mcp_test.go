package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// The hosted MCP server deliberately owns no authorization logic: every tool
// call is dispatched back through osctrl-api's own mux so the real handler
// chain decides. These tests pin the two properties that makes it safe —
// the caller's credentials reach the handler, and the handler's verdict
// reaches the MCP client.

// recordingAPI stands in for the API mux. It records the last request it saw
// and serves whatever the test configures.
type recordingAPI struct {
	gotAuth       string
	gotCookies    []*http.Cookie
	gotRemoteAddr string
	gotUserAgent  string
	gotPath       string
	// gotURLs keeps every dispatched request, in order, as path?query.
	gotURLs []string
	status  int
	body    string
}

func (a *recordingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.gotAuth = r.Header.Get("Authorization")
	a.gotCookies = r.Cookies()
	a.gotRemoteAddr = r.RemoteAddr
	a.gotUserAgent = r.Header.Get("User-Agent")
	a.gotPath = r.URL.Path
	a.gotURLs = append(a.gotURLs, r.URL.Path+"?"+r.URL.RawQuery)
	if a.status == 0 {
		a.status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	_, _ = w.Write([]byte(a.body))
}

type fakeMCPAuditCall struct {
	username string
	tool     string
	args     string
	ip       string
	envID    uint
	failed   bool
}

type fakeAuditLog struct {
	calls []fakeMCPAuditCall
}

func (a *fakeAuditLog) MCPToolCall(username, tool, args, ip string, envID uint, failed bool) {
	a.calls = append(a.calls, fakeMCPAuditCall{
		username: username,
		tool:     tool,
		args:     args,
		ip:       ip,
		envID:    envID,
		failed:   failed,
	})
}

// newMCPClient mounts mcpHandler over api and returns a connected MCP session.
// creds are applied to the inbound HTTP request the way a real client would.
// Santa, alerting and baselines are on; the gating tests build their own server.
func newMCPClient(t *testing.T, api http.Handler, apply func(*http.Request)) *sdk.ClientSession {
	t.Helper()
	srv := httptest.NewServer(mcpHandler(api, "test", false, true, true, true, &fakeAuditLog{}))
	t.Cleanup(srv.Close)

	client := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "test"}, nil)
	session, err := client.Connect(context.Background(), &sdk.StreamableClientTransport{
		Endpoint:   srv.URL,
		HTTPClient: &http.Client{Transport: headerInjector{apply: apply}},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// headerInjector applies the test's credentials to every outbound request.
type headerInjector struct{ apply func(*http.Request) }

func (h headerInjector) RoundTrip(r *http.Request) (*http.Response, error) {
	if h.apply != nil {
		h.apply(r)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestLoopbackTransportPropagatesCaller(t *testing.T) {
	api := &recordingAPI{body: `[]`}
	session := newMCPClient(t, api, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer caller-token")
		r.Header.Set("User-Agent", "mcp-client/1.0")
		r.AddCookie(&http.Cookie{Name: "osctrl_token", Value: "cookie-value"})
	})

	if _, err := session.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "list_environments", Arguments: map[string]any{},
	}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	// The handler must authenticate as the caller, not as the service.
	if api.gotAuth != "Bearer caller-token" {
		t.Errorf("Authorization = %q, want the caller's bearer token", api.gotAuth)
	}
	if len(api.gotCookies) != 1 || api.gotCookies[0].Value != "cookie-value" {
		t.Errorf("cookies = %+v, want the caller's session cookie", api.gotCookies)
	}
	// Audit entries and rate-limit buckets must attribute to the real client.
	if api.gotRemoteAddr == "" {
		t.Error("RemoteAddr not propagated — audit logs would attribute to the server")
	}
	if api.gotUserAgent != "mcp-client/1.0" {
		t.Errorf("User-Agent = %q, want the caller's", api.gotUserAgent)
	}
	if api.gotPath != "/api/v1/environments" {
		t.Errorf("dispatched to %q, want /api/v1/environments", api.gotPath)
	}
}

// The point of dispatching through the mux: whatever the handler decides
// about permissions is what the MCP client gets. A 403 must surface as a
// tool error, never as empty-but-successful data.
func TestHandlerDenialSurfacesAsToolError(t *testing.T) {
	api := &recordingAPI{status: http.StatusForbidden, body: `{"error":"no access"}`}
	session := newMCPClient(t, api, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer low-privilege")
	})

	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{
		Name:      "get_node",
		Arguments: map[string]any{"environment": "prod", "identifier": "UUID1"},
	})
	if err == nil && !res.IsError {
		t.Fatal("a 403 from the handler chain must surface as a tool error, not as success")
	}
}

// A baseline tool call is dispatched into the API mux as the caller, and the
// handler's denial reaches the model unchanged: the API's dataScope check is
// the only authorization.
func TestHostedBaselineToolDelegatesToAPI(t *testing.T) {
	api := &recordingAPI{body: `[]`}
	session := newMCPClient(t, api, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer reader")
	})
	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "list_baselines", Arguments: map[string]any{"environment": "dev"},
	})
	if err != nil || res.IsError {
		t.Fatalf("list_baselines failed: %v %+v", err, res)
	}
	if api.gotPath != "/api/v1/baselines/dev" || api.gotAuth != "Bearer reader" {
		t.Errorf("dispatched %s as %q, want /api/v1/baselines/dev as the caller", api.gotPath, api.gotAuth)
	}

	api.status, api.body = http.StatusForbidden, `{"error":"no access"}`
	res, err = session.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "list_baselines", Arguments: map[string]any{"environment": "dev"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !res.IsError {
		t.Fatal("a 403 from the baseline handler must surface as a tool error")
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if !strings.Contains(text, "403") {
		t.Errorf("tool error %q does not carry the 403", text)
	}
}

func TestToolDataRoundTripsThroughLoopback(t *testing.T) {
	api := &recordingAPI{body: `[{"uuid":"e1","name":"prod","hostname":"osctrl.example.com","type":"osquery","secret":"LEAKME"}]`}
	session := newMCPClient(t, api, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer token")
	})

	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "list_environments", Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %+v", res.Content)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out struct {
		Environments []struct {
			Name string `json:"name"`
		} `json:"environments"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Environments) != 1 || out.Environments[0].Name != "prod" {
		t.Fatalf("unexpected environments: %s", raw)
	}
	// The projection still applies over the hosted transport.
	if string(raw) != "" && containsSecret(string(raw)) {
		t.Errorf("enrollment secret leaked through the hosted transport: %s", raw)
	}
}

func containsSecret(s string) bool {
	for i := 0; i+6 <= len(s); i++ {
		if s[i:i+6] == "LEAKME" {
			return true
		}
	}
	return false
}

// Each request builds its own server bound to that request's credentials, so
// two callers can never share an identity.
func TestPerRequestCredentialIsolation(t *testing.T) {
	api := &recordingAPI{body: `[]`}

	first := newMCPClient(t, api, func(r *http.Request) { r.Header.Set("Authorization", "Bearer alice") })
	if _, err := first.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "list_environments", Arguments: map[string]any{},
	}); err != nil {
		t.Fatalf("alice: %v", err)
	}
	if api.gotAuth != "Bearer alice" {
		t.Fatalf("Authorization = %q, want alice", api.gotAuth)
	}

	second := newMCPClient(t, api, func(r *http.Request) { r.Header.Set("Authorization", "Bearer bob") })
	if _, err := second.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "list_environments", Arguments: map[string]any{},
	}); err != nil {
		t.Fatalf("bob: %v", err)
	}
	if api.gotAuth != "Bearer bob" {
		t.Fatalf("Authorization = %q, want bob — a cached client leaked alice's identity", api.gotAuth)
	}
}

func TestAuditToolCallsRecordsToolCallOutcome(t *testing.T) {
	for _, tc := range []struct {
		name       string
		result     sdk.Result
		err        error
		wantFailed bool
	}{
		{
			name:       "success",
			result:     &sdk.CallToolResult{},
			wantFailed: false,
		},
		{
			name:       "tool error result",
			result:     &sdk.CallToolResult{IsError: true},
			wantFailed: true,
		},
		{
			name:       "protocol error",
			err:        context.Canceled,
			wantFailed: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditLog := &fakeAuditLog{}
			handler := auditToolCalls(auditLog, "alice", "192.0.2.10")(func(context.Context, string, sdk.Request) (sdk.Result, error) {
				return tc.result, tc.err
			})
			req := &sdk.ServerRequest[*sdk.CallToolParamsRaw]{
				Params: &sdk.CallToolParamsRaw{
					Name:      "get_node",
					Arguments: json.RawMessage(`{"environment":"prod","identifier":"node-1"}`),
				},
			}

			_, _ = handler(context.Background(), "tools/call", req)

			if len(auditLog.calls) != 1 {
				t.Fatalf("audit calls = %d, want 1", len(auditLog.calls))
			}
			call := auditLog.calls[0]
			if call.username != "alice" || call.ip != "192.0.2.10" {
				t.Fatalf("audit attribution = %+v, want alice/192.0.2.10", call)
			}
			if call.tool != "get_node" {
				t.Fatalf("tool = %q, want get_node", call.tool)
			}
			if call.args != `{"environment":"prod","identifier":"node-1"}` {
				t.Fatalf("args = %q", call.args)
			}
			if call.failed != tc.wantFailed {
				t.Fatalf("failed = %v, want %v", call.failed, tc.wantFailed)
			}
		})
	}
}

// The hosted handler must honour the operator's write switch: mounting MCP
// does not by itself put mutating tools on the wire.
func TestHostedWriteToolsGated(t *testing.T) {
	api := &recordingAPI{body: `[]`}

	for _, tc := range []struct {
		name        string
		allowWrites bool
		santa       bool
		alerts      bool
		baselines   bool
		want        bool
	}{
		{"writes off", false, true, true, true, false},
		{"writes on", true, true, true, true, true},
		{"santa off", true, false, true, true, true},
		{"alerts off", true, true, false, true, true},
		{"baselines off", true, true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(mcpHandler(api, "test", tc.allowWrites, tc.santa, tc.alerts, tc.baselines, &fakeAuditLog{}))
			defer srv.Close()

			client := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "test"}, nil)
			session, err := client.Connect(context.Background(), &sdk.StreamableClientTransport{
				Endpoint: srv.URL,
				HTTPClient: &http.Client{Transport: headerInjector{apply: func(r *http.Request) {
					r.Header.Set("Authorization", "Bearer token")
				}}},
			}, nil)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer func() { _ = session.Close() }()

			tools, err := session.ListTools(context.Background(), nil)
			if err != nil {
				t.Fatalf("ListTools: %v", err)
			}
			found := map[string]bool{}
			for _, tool := range tools.Tools {
				found[tool.Name] = true
			}
			if found["run_query"] != tc.want {
				t.Errorf("run_query present = %v, want %v", found["run_query"], tc.want)
			}
			for _, name := range []string{"create_santa_rule", "delete_santa_rule", "set_santa_mode_override", "delete_santa_mode_override"} {
				if found[name] != (tc.want && tc.santa) {
					t.Errorf("%s present = %v, want %v", name, found[name], tc.want && tc.santa)
				}
			}
			if found["list_santa_events"] != tc.santa {
				t.Errorf("read tool list_santa_events present = %v, want %v", found["list_santa_events"], tc.santa)
			}
			for _, name := range []string{"create_alert_silence", "delete_alert_silence", "acknowledge_alert", "delete_alert_acknowledgement"} {
				if found[name] != (tc.want && tc.alerts) {
					t.Errorf("%s present = %v, want %v", name, found[name], tc.want && tc.alerts)
				}
			}
			if found["list_alert_silences"] != tc.alerts {
				t.Errorf("read tool list_alert_silences present = %v, want %v", found["list_alert_silences"], tc.alerts)
			}
			for _, name := range []string{"list_baselines", "list_baseline_nodes", "get_node_drift"} {
				if found[name] != tc.baselines {
					t.Errorf("read tool %s present = %v, want %v", name, found[name], tc.baselines)
				}
			}
			for name := range found {
				if strings.Contains(name, "baseline") && !strings.HasPrefix(name, "list_") {
					t.Errorf("baseline write tool %s registered", name)
				}
			}
		})
	}
}

// An alert tool call is dispatched into the API mux as the caller, with the
// caller's credentials, and the handler's answer is what the tool returns.
func TestHostedAlertToolRoundTripsThroughHandlers(t *testing.T) {
	api := &recordingAPI{body: `[{"id":7,"created_at":"2030-06-01T01:00:00Z","environment_id":0,"rule_id":3,"owner":"alice","reason":"patching","starts_at":"2020-01-01T00:00:00Z","ends_at":"2099-06-01T06:00:00Z","active":true}]`}
	session := newMCPClient(t, api, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer alert-admin")
	})

	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: "list_alert_silences"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("list_alert_silences failed: %+v", res.Content)
	}
	// No environment filter must not become env=0, which would hide every
	// environment-scoped silence behind the global ones. (The tool also
	// resolves environment names, so the silences request is not the last one.)
	if api.gotAuth != "Bearer alert-admin" {
		t.Errorf("Authorization = %q, want the caller's", api.gotAuth)
	}
	if !slices.Contains(api.gotURLs, "/api/v1/alerts/silences?") || slices.Contains(api.gotURLs, "/api/v1/alerts/silences?env=0") {
		t.Errorf("dispatched %v, want /api/v1/alerts/silences with no env filter", api.gotURLs)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out struct {
		Silences []struct {
			ID     uint   `json:"id"`
			Status string `json:"status"`
		} `json:"silences"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Silences) != 1 || out.Silences[0].ID != 7 || out.Silences[0].Status != "active" {
		t.Fatalf("silences = %+v", out.Silences)
	}

	// What the handler decides about permissions is what the model gets.
	api.status, api.body = http.StatusForbidden, `{"error":"no access"}`
	res, err = session.CallTool(context.Background(), &sdk.CallToolParams{Name: "list_alert_acknowledgements"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !res.IsError {
		t.Fatal("a 403 from the handler surfaced as success")
	}
	if api.gotPath != "/api/v1/alerts/acknowledgements" {
		t.Errorf("dispatched to %q", api.gotPath)
	}
}
