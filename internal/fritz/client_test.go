package fritz

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickdomnick/fritzbox-mcp/internal/config"
	"github.com/patrickdomnick/fritzbox-mcp/internal/fritz/fritztest"
)

func newTestClient(t *testing.T, box http.Handler, change func(*config.Config)) *Client {
	t.Helper()
	ts := httptest.NewServer(box)
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	cfg := &config.Config{UpstreamURL: u, TR064URL: u, User: fritztest.User, Password: fritztest.Password}
	if change != nil {
		change(cfg)
	}
	c, err := NewClient(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wrongPassword(cfg *config.Config) { cfg.Password = "wrong-password" }

func TestSolveChallenge(t *testing.T) {
	got, err := solveChallenge(fritztest.Challenge, fritztest.Password)
	if err != nil || got != fritztest.Response {
		t.Errorf("solveChallenge = %q, %v", got, err)
	}
	for _, bad := range []string{"", "1234abcd", "2$1$zz$1$5A", "2$0$5A$1$5A", "2$99999999999$5A$1$5A"} {
		if _, err := solveChallenge(bad, "x"); !errors.Is(err, ErrShape) {
			t.Errorf("%q: err = %v, want ErrShape", bad, err)
		}
	}
}

// The example of RFC 2617, section 3.5.
func TestDigestExample(t *testing.T) {
	d, err := parseDigest(`Digest realm="testrealm@` + `host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`)
	if err != nil {
		t.Fatal(err)
	}
	d.count = 1
	if h := d.header("GET", "/dir/index.html", "Mufasa", "Circle Of Life", "0a4f113b"); !strings.Contains(h, `response="6629fae49393a05397450978507c4ef1"`) {
		t.Errorf("unexpected header: %s", h)
	}
	for _, bad := range []string{"", `Basic realm="x"`, `Digest realm="x"`, `Digest nonce="x", algorithm=SHA-256`, `Digest nonce="x", qop="auth-int"`} {
		if _, err := parseDigest(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestDigestLoginSurvivesExpiredNonce(t *testing.T) {
	box := &fritztest.Box{}
	c := newTestClient(t, box, nil)
	for range 2 {
		res, err := c.Call(t.Context(), "tr064.DeviceInfo.GetInfo", CallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		m := res.Data.(map[string]any)
		if m["NewModelName"] != "FRITZ!Box 6660 Cable" || m["NewSerialNumber"] != redactedValue || m["NewProvisioningCode"] != redactedValue {
			t.Errorf("unexpected result: %+v", m)
		}
		if _, ok := m["NewDeviceLog"]; ok {
			t.Error("the log was not left out")
		}
		box.ExpireNonce()
	}
	if box.Refused != 0 {
		t.Errorf("%d refused logins, want none", box.Refused)
	}
}

func TestRefusedLoginIsNotRepeated(t *testing.T) {
	for name, id := range map[string]string{"tr064": "tr064.DeviceInfo.GetInfo", "web": "web.docInfo"} {
		t.Run(name, func(t *testing.T) {
			box := &fritztest.Box{}
			c := newTestClient(t, box, wrongPassword)
			now := time.Now()
			c.now = func() time.Time { return now }

			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() {
					if _, err := c.Call(t.Context(), id, CallOptions{}); !errors.Is(err, ErrLogin) || strings.Contains(err.Error(), "wrong-password") {
						t.Errorf("err = %v, want ErrLogin without the password", err)
					}
				})
			}
			wg.Wait()
			if box.Refused != 1 {
				t.Fatalf("%d refused logins after parallel calls, want 1", box.Refused)
			}
			// The pause doubles: one minute, then two.
			for _, step := range []struct {
				wait time.Duration
				want int
			}{{59 * time.Second, 1}, {2 * time.Second, 2}, {61 * time.Second, 2}, {60 * time.Second, 3}} {
				now = now.Add(step.wait)
				_, _ = c.Call(t.Context(), id, CallOptions{})
				if box.Refused != step.want {
					t.Fatalf("%d refused logins, want %d", box.Refused, step.want)
				}
			}
		})
	}
}

func TestOverviewSparesSecondLogin(t *testing.T) {
	box := &fritztest.Box{}
	out, err := newTestClient(t, box, wrongPassword).Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if box.Refused != 1 || box.Logins != 0 || out.Line == nil || !out.Line.Connected {
		t.Errorf("refused %d, web logins %d, line %+v", box.Refused, box.Logins, out.Line)
	}
}

func TestBlockTimeIsHonoured(t *testing.T) {
	box := &fritztest.Box{BlockTime: 90}
	c := newTestClient(t, box, nil)
	now := time.Now()
	c.now = func() time.Time { return now }
	if _, err := c.CableSignal(t.Context()); !errors.Is(err, ErrLogin) {
		t.Fatalf("err = %v, want ErrLogin", err)
	}
	box.BlockTime = 0
	now = now.Add(89 * time.Second)
	if _, err := c.CableSignal(t.Context()); !errors.Is(err, ErrLogin) || box.Logins != 0 {
		t.Fatalf("err = %v after %d logins, want none during the block", err, box.Logins)
	}
	now = now.Add(2 * time.Second)
	if _, err := c.CableSignal(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestSessionIsReusedRenewedAndClosed(t *testing.T) {
	for name, loginPage := range map[string]bool{"redirect": false, "login page": true} {
		t.Run(name, func(t *testing.T) { testSession(t, &fritztest.Box{LoginPage: loginPage}) })
	}
}

func testSession(t *testing.T, box *fritztest.Box) {
	c := newTestClient(t, box, nil)
	read := func(wantLogins int) {
		t.Helper()
		if _, err := c.CableSignal(t.Context()); err != nil {
			t.Fatal(err)
		}
		if box.Logins != wantLogins {
			t.Fatalf("%d logins, want %d", box.Logins, wantLogins)
		}
	}
	read(1)
	read(1)
	box.ExpireSession()
	read(2)
	before := box.Logouts
	for range 2 {
		if err := c.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if box.Logouts != before+1 {
		t.Errorf("%d logouts on shutdown, want 1", box.Logouts-before)
	}
}

func TestNothingSecretIsReturned(t *testing.T) {
	c := newTestClient(t, &fritztest.Box{}, nil)
	for _, id := range []string{"web.docInfo", "web.log", "tr064.WLANConfiguration1.GetInfo", "tr064.DeviceInfo.GetInfo"} {
		res, err := c.Call(t.Context(), id, CallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res)
		for _, secret := range []string{fritztest.Password, fritztest.WiFiKey, "00000000000000a1", "PSK", "made-up-serial"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s returned %q: %s", id, secret, b)
			}
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the redirect was followed")
	}))
	defer other.Close()
	c := newTestClient(t, &fritztest.Box{Redirect: other.URL}, nil)
	for _, id := range []string{"igd.WANIPConnection.GetStatusInfo", "tr064.DeviceInfo.GetInfo", "web.log"} {
		if _, err := c.Call(t.Context(), id, CallOptions{}); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Errorf("%s: err = %v, want a blocked redirect", id, err)
		}
	}
}

func TestErrorsHideTheAddress(t *testing.T) {
	ts := httptest.NewServer(&fritztest.Box{})
	u, _ := url.Parse(ts.URL)
	ts.Close()
	c := newTestClient(t, &fritztest.Box{}, func(cfg *config.Config) { cfg.UpstreamURL, cfg.TR064URL = u, u })
	_, err := c.Line(t.Context())
	if err == nil || strings.Contains(err.Error(), u.Hostname()) {
		t.Errorf("err = %v, want one without the address", err)
	}
}

// selfSigned makes a certificate like the box's own: for its name, not its address.
func selfSigned(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"fritz.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert
}

func TestPinnedCertificate(t *testing.T) {
	box := &fritztest.Box{}
	served, pinned := selfSigned(t)
	_, other := selfSigned(t)
	ts := httptest.NewUnstartedServer(box)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{served}}
	ts.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	ts.StartTLS()
	defer ts.Close()
	secure, _ := url.Parse(ts.URL)
	box.SecurityPort = secure.Port()

	for name, tc := range map[string]struct {
		cert *x509.Certificate
		ok   bool
	}{"pinned": {pinned, true}, "other": {other, false}, "none": {nil, false}} {
		t.Run(name, func(t *testing.T) {
			c := newTestClient(t, box, func(cfg *config.Config) { cfg.UpstreamURL, cfg.UpstreamCert = secure, tc.cert })
			for _, id := range []string{"tr064.DeviceInfo.GetInfo", "web.docInfo"} {
				if _, err := c.Call(t.Context(), id, CallOptions{}); (err == nil) != tc.ok {
					t.Errorf("%s: err = %v, want success %v", id, err, tc.ok)
				}
			}
		})
	}
}

func TestPasswordIsNotLogged(t *testing.T) {
	var logs bytes.Buffer
	c := newTestClient(t, &fritztest.Box{}, wrongPassword)
	c.log = slog.New(slog.NewTextHandler(&logs, nil))
	_, _ = c.CableSignal(t.Context())
	_, _ = c.WiFi(t.Context())
	if !strings.Contains(logs.String(), "refused") || strings.Contains(logs.String(), "wrong-password") {
		t.Errorf("unexpected logs: %s", logs.String())
	}
}
