package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/patrickdomnick/fritzbox-mcp/internal/config"
	"github.com/patrickdomnick/fritzbox-mcp/internal/fritz"
	"github.com/patrickdomnick/fritzbox-mcp/internal/fritz/fritztest"
)

const testToken = "made-up-token-for-tests-only-0123456789"

func serve(t *testing.T, cfg *config.Config, client *fritz.Client) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(Handler(cfg, "test", client, slog.New(slog.DiscardHandler)))
	t.Cleanup(ts.Close)
	return ts
}

func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	return serve(t, &config.Config{Token: testToken, Missing: []string{"something"}}, nil)
}

func testServerWithBox(t *testing.T) *httptest.Server {
	t.Helper()
	box := httptest.NewServer(&fritztest.Box{})
	t.Cleanup(box.Close)
	u, _ := url.Parse(box.URL)
	cfg := &config.Config{Token: testToken, UpstreamURL: u, TR064URL: u, User: fritztest.User, Password: fritztest.Password}
	client, err := fritz.NewClient(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return serve(t, cfg, client)
}

func TestRejectsBadTokens(t *testing.T) {
	ts := testServer(t)
	for name, header := range map[string]string{
		"none":         "",
		"wrong":        "Bearer nope",
		"empty bearer": "Bearer ",
		"wrong scheme": "Basic " + testToken,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/mcp", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}

func TestHealthzIsOpen(t *testing.T) {
	resp, err := http.Get(testServer(t).URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

type withToken struct{}

func (withToken) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+testToken)
	return http.DefaultTransport.RoundTrip(r)
}

func connectMCP(t *testing.T, ts *httptest.Server) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           &http.Client{Transport: withToken{}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func decodeStructured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool returned error result: %+v", res.Content)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

var wantTools = []string{
	"fritz_cable_signal", "fritz_call", "fritz_describe_endpoint", "fritz_event_log", "fritz_hosts",
	"fritz_line", "fritz_overview", "fritz_search_endpoints", "fritz_wifi", "server_status",
}

func TestToolsWhenUnconfigured(t *testing.T) {
	session := connectMCP(t, testServer(t))

	tools, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %s is not marked read-only", tool.Name)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, wantTools) {
		t.Errorf("tools = %v, want exactly %v", names, wantTools)
	}

	got := decodeStructured[statusOutput](t, mustCall(t, session, "server_status", nil))
	if got.Version != "test" || got.Mode != "read-only" || got.UpstreamConfigured || len(got.Missing) != 1 {
		t.Errorf("unexpected status: %+v", got)
	}
	found := decodeStructured[searchEndpointsOutput](t, mustCall(t, session, "fritz_search_endpoints", map[string]any{"query": "docsis"}))
	if found.Count != 1 || found.Endpoints[0].ID != "web.docInfo" {
		t.Errorf("unexpected search result: %+v", found)
	}
	desc := decodeStructured[describeEndpointOutput](t, mustCall(t, session, "fritz_describe_endpoint", map[string]any{"endpoint_id": "tr064.Hosts.GetGenericHostEntry"}))
	if len(desc.Endpoint.Args) != 1 || !desc.Endpoint.NeedsLogin {
		t.Errorf("unexpected description: %+v", desc)
	}
	// A tool that needs the box returns an error result and does not fail the transport.
	if res := mustCall(t, session, "fritz_overview", nil); !res.IsError {
		t.Error("expected an error from fritz_overview while unconfigured")
	}
}

func TestEndToEnd(t *testing.T) {
	session := connectMCP(t, testServerWithBox(t))

	if status := decodeStructured[statusOutput](t, mustCall(t, session, "server_status", nil)); !status.UpstreamConfigured {
		t.Fatalf("unexpected status: %+v", status)
	}
	for name, args := range map[string]map[string]any{
		"fritz_overview": nil, "fritz_line": nil, "fritz_cable_signal": nil, "fritz_wifi": nil,
		"fritz_event_log": {"category": "wifi"}, "fritz_hosts": {"state": "active"},
		"fritz_call": {"endpoint_id": "tr064.WLANConfiguration1.GetInfo"},
	} {
		res := mustCall(t, session, name, args)
		if res.IsError {
			t.Errorf("%s failed: %+v", name, res.Content)
		}
		b, _ := json.Marshal(res)
		if strings.Contains(string(b), fritztest.Password) || strings.Contains(string(b), fritztest.WiFiKey) {
			t.Errorf("%s returned a secret: %s", name, b)
		}
	}
	for _, id := range []string{"tr064.WLANConfiguration1.GetSecurityKeys", "tr064.DeviceConfig.Reboot"} {
		if res := mustCall(t, session, "fritz_call", map[string]any{"endpoint_id": id}); !res.IsError {
			t.Errorf("%s was not refused", id)
		}
	}
}

func mustCall(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) failed: %v", name, err)
	}
	return res
}
