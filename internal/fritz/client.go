package fritz

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickdomnick/fritzbox-mcp/internal/config"
)

const (
	maxRawResponseBytes = 10 << 20 // 10 MiB
	requestTimeout      = 20 * time.Second
	firstLoginPause     = time.Minute
	maxLoginPause       = time.Hour
)

var (
	ErrUnknownEndpoint = errors.New("unknown FRITZ!Box endpoint")
	ErrInvalidParam    = errors.New("invalid endpoint argument")
	// ErrLogin covers refused logins and the pause that follows one.
	ErrLogin = errors.New("FRITZ!Box login not possible")
	// ErrShape means the box answered, but not in the expected form.
	ErrShape = errors.New("unexpected FRITZ!Box response")
	// errRedirect is never followed. For the web interface it can mean an expired session.
	errRedirect = errors.New("unexpected redirect from the FRITZ!Box (redirects are blocked)")
)

// loginGuard keeps a wrong password from being tried again and again: the box
// answers repeated failures with a growing block that also hits its owner.
type loginGuard struct {
	until time.Time
	fails int
}

func (g *loginGuard) check(now time.Time) error {
	if wait := g.until.Sub(now); wait > 0 {
		return fmt.Errorf("%w: paused for %s after a refused login or a block by the box; check fritz_user and fritz_password",
			ErrLogin, wait.Round(time.Second))
	}
	return nil
}

func (g *loginGuard) refused(now time.Time, block time.Duration) error {
	pause := maxLoginPause
	if g.fails < 6 {
		pause = firstLoginPause << g.fails
	}
	g.fails++
	pause = max(pause, block)
	g.until = now.Add(pause)
	return fmt.Errorf("%w: refused; check fritz_user and fritz_password (next try in %s at the earliest)", ErrLogin, pause)
}

// Client talks to a FRITZ!Box. It can only send what the catalogue lists.
type Client struct {
	webURL   *url.URL
	tr064URL *url.URL // plain HTTP, for everything that needs no login
	user     config.Secret
	password config.Secret
	http     *http.Client
	log      *slog.Logger
	now      func() time.Time

	// lock serialises requests that need a login, so that a wrong password
	// fails once and not once for each parallel call. It guards the rest.
	lock       chan struct{}
	secureBase *url.URL
	digest     *digest
	tr064Guard loginGuard
	webGuard   loginGuard
	sid        string
}

// NewClient constructs a client from cfg. It does not contact the box.
func NewClient(cfg *config.Config, log *slog.Logger) (*Client, error) {
	if cfg == nil || cfg.UpstreamURL == nil || cfg.TR064URL == nil {
		return nil, errors.New("FRITZ!Box address is not configured")
	}
	if cfg.User == "" || cfg.Password == "" {
		return nil, errors.New("FRITZ!Box login is not configured")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{
		webURL:   cfg.UpstreamURL,
		tr064URL: cfg.TR064URL,
		user:     cfg.User,
		password: cfg.Password,
		http: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:     tlsConfig(cfg.UpstreamCert, cfg.UpstreamURL.Hostname()),
				MaxIdleConns:        4,
				IdleConnTimeout:     30 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
			Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		log:  log,
		now:  time.Now,
		lock: make(chan struct{}, 1),
	}, nil
}

// tlsConfig trusts only the pinned certificate if there is one. The box issues
// it for its names and not for its address, so the name expected is then one
// from the certificate itself.
func tlsConfig(pinned *x509.Certificate, host string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pinned == nil {
		return cfg
	}
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(pinned)
	if pinned.VerifyHostname(host) != nil {
		for _, name := range pinned.DNSNames {
			if !strings.Contains(name, "*") {
				cfg.ServerName = name
				break
			}
		}
	}
	return cfg
}

func (c *Client) acquire(ctx context.Context) error {
	select {
	case c.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) release() { <-c.lock }

// Call invokes a catalogued endpoint and returns a sanitized, paged,
// size-bounded result.
func (c *Client) Call(ctx context.Context, endpointID string, opts CallOptions) (CallResult, error) {
	ep, ok := LookupEndpoint(endpointID)
	if !ok {
		return CallResult{}, fmt.Errorf("%w: %q", ErrUnknownEndpoint, endpointID)
	}
	raw, err := c.fetch(ctx, ep.ID, opts.Args)
	if err != nil {
		return CallResult{}, err
	}
	return ShapeResponse(raw, ep, opts), nil
}

// fetch is the only way to the box besides the login. It takes an ID and not an
// Endpoint, so nothing outside the catalogue can be sent.
func (c *Client) fetch(ctx context.Context, id string, args map[string]string) (any, error) {
	ep, ok := endpointByID[id]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownEndpoint, id)
	}
	if err := checkArgs(ep, args); err != nil {
		return nil, err
	}
	if ep.API == APIWeb {
		return c.fetchPage(ctx, ep)
	}
	fields, err := c.soap(ctx, ep, args)
	if err != nil {
		return nil, err
	}
	if ep.ReturnsList {
		return textLines(fields["NewDeviceLog"]), nil
	}
	return fields, nil
}

func (c *Client) fields(ctx context.Context, id string, args map[string]string) (map[string]any, error) {
	raw, err := c.fetch(ctx, id, args)
	if err != nil {
		return nil, err
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w from %s", ErrShape, id)
	}
	return m, nil
}

func textLines(v any) []any {
	out := []any{}
	text, _ := v.(string)
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

type soapResponse struct {
	Body struct {
		Fault *struct {
			Code        string `xml:"detail>UPnPError>errorCode"`
			Description string `xml:"detail>UPnPError>errorDescription"`
		} `xml:"Fault"`
		Result struct {
			XMLName xml.Name
			Fields  []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	} `xml:"Body"`
}

// noiseRE matches input rules such as NewMinCharsPSK, which say nothing about the state.
var noiseRE = regexp.MustCompile(`(Min|Max|Allowed)Chars`)

func (c *Client) soap(ctx context.Context, ep Endpoint, args map[string]string) (map[string]any, error) {
	var body strings.Builder
	fmt.Fprintf(&body, `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" `+
		`s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">`, ep.Action, ep.Service)
	for _, p := range ep.Args {
		fmt.Fprintf(&body, "<%s>", p.Name)
		if err := xml.EscapeText(&body, []byte(args[p.Name])); err != nil {
			return nil, err
		}
		fmt.Fprintf(&body, "</%s>", p.Name)
	}
	fmt.Fprintf(&body, "</u:%s></s:Body></s:Envelope>", ep.Action)
	header := http.Header{
		"Content-Type": {`text/xml; charset="utf-8"`},
		"SOAPAction":   {fmt.Sprintf(`"%s#%s"`, ep.Service, ep.Action)},
	}

	var status int
	var raw []byte
	var err error
	if ep.NeedsLogin {
		status, raw, err = c.sendWithDigest(ctx, ep.ID, ep.controlPath, header, body.String())
	} else {
		status, _, raw, err = c.send(ctx, ep.ID, c.tr064URL, ep.controlPath, header, body.String())
	}
	if err != nil {
		return nil, err
	}
	var parsed soapResponse
	xmlErr := xml.Unmarshal(raw, &parsed)
	if fault := parsed.Body.Fault; xmlErr == nil && fault != nil {
		if fault.Code == "606" {
			return nil, fmt.Errorf("%s: the FRITZ!Box user lacks the permission for this", ep.ID)
		}
		return nil, &UpstreamError{EndpointID: ep.ID, Status: status, Code: fault.Code, Message: c.scrub(fault.Description)}
	}
	if status != http.StatusOK {
		return nil, &UpstreamError{EndpointID: ep.ID, Status: status}
	}
	if xmlErr != nil || parsed.Body.Result.XMLName.Local != ep.Action+"Response" {
		return nil, fmt.Errorf("%w from %s", ErrShape, ep.ID)
	}
	out := map[string]any{}
	for _, f := range parsed.Body.Result.Fields {
		if name := f.XMLName.Local; !noiseRE.MatchString(name) && !slices.Contains(ep.drop, name) {
			out[name] = strings.TrimSpace(f.Value)
		}
	}
	return Sanitize(out, c.password.Reveal()).(map[string]any), nil
}

// UpstreamError is a refusal by the box. It never holds addresses or credentials.
type UpstreamError struct {
	EndpointID string
	Status     int
	Code       string
	Message    string
}

func (e *UpstreamError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: FRITZ!Box error %s: %s", e.EndpointID, e.Code, clip(e.Message, 200))
	}
	return fmt.Sprintf("%s: FRITZ!Box returned HTTP %d", e.EndpointID, e.Status)
}

// send posts body to the box, or gets the path without one. Redirects are never followed.
func (c *Client) send(ctx context.Context, what string, base *url.URL, path string, header http.Header, body string) (int, http.Header, []byte, error) {
	method, reader := http.MethodGet, io.Reader(nil)
	if body != "" {
		method, reader = http.MethodPost, strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base.String()+path, reader)
	if err != nil {
		return 0, nil, nil, c.sanitizeError(what, err)
	}
	req.Header = header.Clone()
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, c.sanitizeError(what, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, nil, nil, fmt.Errorf("%s: %w", what, errRedirect)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRawResponseBytes+1))
	if err != nil {
		return 0, nil, nil, c.sanitizeError(what, err)
	}
	if len(raw) > maxRawResponseBytes {
		return 0, nil, nil, fmt.Errorf("%s: response exceeded %d bytes", what, maxRawResponseBytes)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

// sendWithDigest logs in with the cached challenge, or a new one if that expired.
func (c *Client) sendWithDigest(ctx context.Context, what, path string, header http.Header, body string) (int, []byte, error) {
	if err := c.acquire(ctx); err != nil {
		return 0, nil, err
	}
	defer c.release()
	if err := c.tr064Guard.check(c.now()); err != nil {
		return 0, nil, err
	}
	base, err := c.loginBase(ctx)
	if err != nil {
		return 0, nil, err
	}
	attempt := func() (int, http.Header, []byte, error) {
		h := header.Clone()
		if c.digest != nil {
			h.Set("Authorization", c.digest.authorize(http.MethodPost, path, c.user.Reveal(), c.password.Reveal()))
		}
		return c.send(ctx, what, base, path, h, body)
	}

	status, answer, raw, err := attempt()
	if err == nil && status == http.StatusUnauthorized {
		if c.digest, err = parseDigest(answer.Get("WWW-Authenticate")); err != nil {
			return 0, nil, err
		}
		status, _, raw, err = attempt()
		if err == nil && status == http.StatusUnauthorized {
			c.digest = nil
			c.log.Warn("FRITZ!Box refused the login", "api", APITR064)
			return 0, nil, c.tr064Guard.refused(c.now(), 0)
		}
	}
	if err != nil {
		return 0, nil, err
	}
	c.tr064Guard = loginGuard{}
	return status, raw, nil
}

// loginBase is where TR-064 logins go: over TLS if the web interface uses it.
func (c *Client) loginBase(ctx context.Context) (*url.URL, error) {
	if c.webURL.Scheme != "https" {
		return c.tr064URL, nil
	}
	if c.secureBase == nil {
		ep := endpointByID["tr064.DeviceInfo.GetSecurityPort"]
		ep.NeedsLogin = false // the box answers this one without a login
		fields, err := c.soap(ctx, ep, nil)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(text(fields, "NewSecurityPort"), 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("%w: no TLS port for the API", ErrShape)
		}
		c.secureBase = &url.URL{Scheme: "https", Host: net.JoinHostPort(c.webURL.Hostname(), strconv.FormatUint(port, 10))}
	}
	return c.secureBase, nil
}

func (c *Client) sanitizeError(what string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: no answer from the FRITZ!Box in time", what)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("%s: request failed: %s", what, c.scrub(err.Error()))
}

func (c *Client) scrub(s string) string {
	for _, r := range []string{c.password.Reveal(), c.webURL.Host, c.webURL.Hostname()} {
		s = strings.ReplaceAll(s, r, redactedValue)
	}
	return s
}
