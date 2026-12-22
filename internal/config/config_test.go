package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var testToken = strings.Repeat("t", minTokenLength)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func secretsDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadComplete(t *testing.T) {
	dir := secretsDir(t, map[string]string{tokenFile: testToken + "\n", userFile: "reader\n", passwordFile: "made-up\n"})
	cfg, err := Load(env(map[string]string{"SECRETS_DIR": dir, urlEnv: "http://192.0.2.1/", userEnv: "ignored"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token.Reveal() != testToken || cfg.User.Reveal() != "reader" || cfg.Password.Reveal() != "made-up" {
		t.Error("a credential was not read or not trimmed")
	}
	if len(cfg.Missing) != 0 {
		t.Errorf("Missing = %v, want none", cfg.Missing)
	}
	if cfg.UpstreamURL.String() != "http://192.0.2.1" || cfg.TR064URL.String() != "http://192.0.2.1:49000" {
		t.Errorf("unexpected URLs: %s %s", cfg.UpstreamURL, cfg.TR064URL)
	}
}

func TestLoadUserFromEnv(t *testing.T) {
	dir := secretsDir(t, map[string]string{tokenFile: testToken})
	cfg, err := Load(env(map[string]string{"SECRETS_DIR": dir, userEnv: "reader"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User.Reveal() != "reader" {
		t.Error("user name was not taken from the environment")
	}
}

func TestLoadReportsMissingUpstream(t *testing.T) {
	cfg, err := Load(env(map[string]string{"SECRETS_DIR": secretsDir(t, map[string]string{tokenFile: testToken})}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{urlEnv, userFile, passwordFile}
	if !slices.Equal(cfg.Missing, want) {
		t.Errorf("Missing = %v, want %v", cfg.Missing, want)
	}
}

func TestLoadRejects(t *testing.T) {
	for name, tc := range map[string]struct{ token, url string }{
		"no token":           {"", "http://192.0.2.1"},
		"short token":        {"short", "http://192.0.2.1"},
		"other scheme":       {testToken, "ftp://192.0.2.1"},
		"credentials in url": {testToken, "http://user:pass@192.0.2.1"},
		"no host":            {testToken, "not-a-url"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := secretsDir(t, map[string]string{tokenFile: tc.token})
			if _, err := Load(env(map[string]string{"SECRETS_DIR": dir, urlEnv: tc.url})); err == nil {
				t.Error("Load succeeded, want an error")
			}
		})
	}
}

func TestSecretNeverPrints(t *testing.T) {
	s := Secret("hunter2")
	b, err := json.Marshal(map[string]any{"s": s})
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("%v %+v %#v %s %q", s, struct{ S Secret }{s}, s, s, s) + string(b)
	if strings.Contains(out, "hunter2") {
		t.Errorf("secret leaked: %s", out)
	}
}

func testSelfSignedPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fritz.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestLoadUpstreamCert(t *testing.T) {
	dir := secretsDir(t, map[string]string{tokenFile: testToken, caFile: testSelfSignedPEM(t)})
	cfg, err := Load(env(map[string]string{"SECRETS_DIR": dir}))
	if err != nil {
		t.Fatalf("Load with valid PEM failed: %v", err)
	}
	if cfg.UpstreamCert == nil {
		t.Error("UpstreamCert was not loaded")
	}

	badDir := secretsDir(t, map[string]string{tokenFile: testToken, caFile: "not a certificate"})
	if _, err := Load(env(map[string]string{"SECRETS_DIR": badDir})); err == nil {
		t.Error("Load with invalid PEM succeeded, want an error")
	}
}
