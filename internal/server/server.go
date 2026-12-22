// Package server exposes the MCP tools over authenticated HTTP.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/patrickdomnick/fritzbox-mcp/internal/config"
	"github.com/patrickdomnick/fritzbox-mcp/internal/fritz"
)

// Handler serves MCP on /mcp, behind the bearer token, and an open /healthz.
// client is nil while the FRITZ!Box is not configured.
func Handler(cfg *config.Config, version string, client *fritz.Client, log *slog.Logger) http.Handler {
	s := newMCPServer(cfg, version, client)
	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, Logger: log},
	)

	mux := http.NewServeMux()
	mux.Handle("/mcp", requireToken(cfg.Token, log, http.NewCrossOriginProtection().Handler(mcpHandler)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}

func requireToken(token config.Secret, log *slog.Logger, next http.Handler) http.Handler {
	// Hashing first keeps the comparison constant-time for any input length.
	want := sha256.Sum256([]byte(token.Reveal()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, given, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		got := sha256.Sum256([]byte(given))
		if !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			log.Warn("rejected request without a valid token", "remote", r.RemoteAddr)
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type statusOutput struct {
	Version            string   `json:"version"`
	Mode               string   `json:"mode" jsonschema:"always read-only"`
	UpstreamConfigured bool     `json:"upstream_configured"`
	Missing            []string `json:"missing" jsonschema:"settings or credential files still to be provided"`
	CatalogEndpoints   int      `json:"catalog_endpoints"`
}

func newMCPServer(cfg *config.Config, version string, client *fritz.Client) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "fritzbox-mcp", Version: version}, nil)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "server_status",
		Description: "Report this MCP server's version, catalogue size, and whether its FRITZ!Box connection is configured. Does not contact the FRITZ!Box.",
		Annotations: readOnly(false),
	}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, statusOutput, error) {
		return nil, statusOutput{
			Version:            version,
			Mode:               "read-only",
			UpstreamConfigured: client != nil,
			Missing:            append([]string{}, cfg.Missing...),
			CatalogEndpoints:   len(fritz.AllEndpoints()),
		}, nil
	})
	registerFritzTools(s, cfg, client)
	return s
}
