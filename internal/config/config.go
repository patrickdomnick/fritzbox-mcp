// Package config loads settings from the environment and credentials from files.
package config

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	tokenFile      = "mcp_token"
	caFile         = "upstream_ca.pem"
	minTokenLength = 32
)

type Config struct {
	ListenAddr string
	// Token is what MCP clients must present as a bearer token.
	Token Secret
	// UpstreamURL is the web interface of the FRITZ!Box, nil until it is configured.
	UpstreamURL *url.URL
	// TR064URL is the box's official API over plain HTTP, derived from UpstreamURL.
	// With an https UpstreamURL, logins use the TLS port that this one reports.
	TR064URL *url.URL
	User     Secret
	Password Secret
	// UpstreamCert is the only certificate trusted for https, if it is set.
	UpstreamCert *x509.Certificate
	// Missing names the upstream settings that still have to be provided.
	Missing []string
}

// ListenAddr defaults to loopback; the container sets it explicitly.
func ListenAddr(getenv func(string) string) string {
	if addr := getenv("LISTEN_ADDR"); addr != "" {
		return addr
	}
	return "127.0.0.1:8080"
}

// Load fails if the MCP token is missing or weak. Missing upstream settings are
// reported in Config.Missing so the server can start before they exist.
func Load(getenv func(string) string) (*Config, error) {
	dir := getenv("SECRETS_DIR")
	if dir == "" {
		dir = "secrets"
	}
	cfg := &Config{ListenAddr: ListenAddr(getenv)}

	token, err := readSecret(dir, tokenFile)
	if err != nil {
		return nil, err
	}
	if len(token) < minTokenLength {
		return nil, fmt.Errorf("%s must exist and hold at least %d characters", filepath.Join(dir, tokenFile), minTokenLength)
	}
	cfg.Token = token

	if raw := getenv(urlEnv); raw == "" {
		cfg.Missing = append(cfg.Missing, urlEnv)
	} else {
		// The value is left out of the errors: it identifies the user's network.
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("%s is not a valid URL", urlEnv)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("%s must use http or https", urlEnv)
		}
		if u.User != nil {
			return nil, fmt.Errorf("%s must not contain credentials", urlEnv)
		}
		cfg.UpstreamURL = &url.URL{Scheme: u.Scheme, Host: u.Host}
		cfg.TR064URL = &url.URL{Scheme: "http", Host: net.JoinHostPort(u.Hostname(), tr064Port)}
	}

	if cfg.User, err = readSecret(dir, userFile); err != nil {
		return nil, err
	}
	if cfg.User == "" {
		cfg.User = Secret(strings.TrimSpace(getenv(userEnv)))
	}
	if cfg.User == "" {
		cfg.Missing = append(cfg.Missing, userFile)
	}
	if cfg.Password, err = readSecret(dir, passwordFile); err != nil {
		return nil, err
	}
	if cfg.Password == "" {
		cfg.Missing = append(cfg.Missing, passwordFile)
	}

	pinned, err := readSecret(dir, caFile)
	if err != nil {
		return nil, err
	}
	if pinned != "" {
		block, _ := pem.Decode([]byte(pinned.Reveal()))
		if block == nil {
			return nil, fmt.Errorf("%s does not contain a valid PEM certificate", caFile)
		}
		if cfg.UpstreamCert, err = x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("%s does not contain a valid PEM certificate", caFile)
		}
	}
	return cfg, nil
}

// readSecret returns "" if the file does not exist.
func readSecret(dir, name string) (Secret, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("opening secrets directory: %w", err)
	}
	defer root.Close()

	b, err := root.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading credential file: %w", err)
	}
	return Secret(strings.TrimSpace(string(b))), nil
}
