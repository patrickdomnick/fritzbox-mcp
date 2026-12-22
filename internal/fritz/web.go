package fritz

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	loginPath     = "/login_sid.lua?version=2"
	dataPath      = "/data.lua"
	noSID         = "0000000000000000"
	maxIterations = 10_000_000
)

var (
	sidFormRE  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	formHeader = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
)

type sessionInfo struct {
	SID       string `xml:"SID"`
	Challenge string `xml:"Challenge"`
	BlockTime int    `xml:"BlockTime"`
}

// solveChallenge answers "2$iter1$salt1$iter2$salt2". The older MD5 form is not
// supported on purpose: every FRITZ!OS since 7.24 offers this one, and accepting
// both would let someone on the network ask for the weaker answer.
func solveChallenge(challenge, password string) (string, error) {
	bad := fmt.Errorf("%w: unsupported login challenge, FRITZ!OS 7.24 or newer is needed", ErrShape)
	parts := strings.Split(challenge, "$")
	if len(parts) != 5 || parts[0] != "2" {
		return "", bad
	}
	key := []byte(password)
	for _, i := range []int{1, 3} {
		iterations, err := strconv.Atoi(parts[i])
		salt, saltErr := hex.DecodeString(parts[i+1])
		if err != nil || saltErr != nil || iterations < 1 || iterations > maxIterations {
			return "", bad
		}
		if key, err = pbkdf2.Key(sha256.New, string(key), salt, iterations, sha256.Size); err != nil {
			return "", err
		}
	}
	return parts[4] + "$" + hex.EncodeToString(key), nil
}

func (c *Client) session(ctx context.Context, form url.Values) (sessionInfo, error) {
	var info sessionInfo
	status, _, raw, err := c.send(ctx, "login", c.webURL, loginPath, formHeader, form.Encode())
	if err != nil {
		return info, err
	}
	if status != http.StatusOK || xml.Unmarshal(raw, &info) != nil || !sidFormRE.MatchString(info.SID) {
		return info, fmt.Errorf("%w from the login page (HTTP %d)", ErrShape, status)
	}
	return info, nil
}

// login opens a web session. The caller holds the lock.
func (c *Client) login(ctx context.Context) error {
	if err := c.webGuard.check(c.now()); err != nil {
		return err
	}
	info, err := c.session(ctx, nil)
	if err != nil {
		return err
	}
	if info.BlockTime > 0 {
		c.webGuard.until = c.now().Add(time.Duration(info.BlockTime) * time.Second)
		return c.webGuard.check(c.now())
	}
	response, err := solveChallenge(info.Challenge, c.password.Reveal())
	if err != nil {
		return err
	}
	info, err = c.session(ctx, url.Values{"username": {c.user.Reveal()}, "response": {response}})
	if err != nil {
		return err
	}
	if info.SID == noSID {
		c.log.Warn("FRITZ!Box refused the login", "api", APIWeb)
		return c.webGuard.refused(c.now(), time.Duration(info.BlockTime)*time.Second)
	}
	c.webGuard = loginGuard{}
	c.sid = info.SID
	return nil
}

// logout ends the session, if there is one. The caller holds the lock.
func (c *Client) logout(ctx context.Context) error {
	if c.sid == "" {
		return nil
	}
	form := url.Values{"logout": {"1"}, "sid": {c.sid}}
	c.sid = ""
	_, err := c.session(ctx, form)
	return err
}

// Close logs out, so that no session stays open on the box.
func (c *Client) Close(ctx context.Context) error {
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()
	return c.logout(ctx)
}

// fetchPage reads one catalogued page, reusing the session while it lasts.
func (c *Client) fetchPage(ctx context.Context, ep Endpoint) (any, error) {
	if err := c.acquire(ctx); err != nil {
		return nil, err
	}
	defer c.release()

	for reused := c.sid != ""; ; reused = false {
		if c.sid == "" {
			if err := c.login(ctx); err != nil {
				return nil, err
			}
		}
		sid := c.sid
		// These fields are all there is: a page can be asked for, not changed.
		form := url.Values{"xhr": {"1"}, "sid": {sid}, "lang": {"de"}, "page": {ep.Page}, "xhrId": {"all"}, "no_sidrenew": {""}}
		status, _, raw, err := c.send(ctx, ep.ID, c.webURL, dataPath, formHeader, form.Encode())
		if errors.Is(err, errRedirect) {
			// An expired session gets sent to the login page (seen on FRITZ!OS 8.51):
			// log in again, but only once.
			c.sid = ""
			if reused {
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		var answer struct {
			SID  string `json:"sid"`
			Data any    `json:"data"`
		}
		jsonErr := json.Unmarshal(raw, &answer)
		if status == http.StatusForbidden || jsonErr != nil || answer.SID == noSID {
			// Other versions answer with the login page itself: log in again, but only once.
			_ = c.logout(ctx)
			if reused {
				continue
			}
		}
		if status != http.StatusOK {
			return nil, &UpstreamError{EndpointID: ep.ID, Status: status}
		}
		data, ok := Sanitize(answer.Data, c.password.Reveal(), sid).(map[string]any)
		if jsonErr != nil || !ok {
			return nil, fmt.Errorf("%w from %s: no data; the user may lack the permission for FRITZ!Box settings, or FRITZ!OS changed", ErrShape, ep.ID)
		}
		if !ep.ReturnsList {
			return data, nil
		}
		list, ok := data[ep.Page].([]any)
		if !ok {
			return nil, shapeError(ep.ID, data)
		}
		return list, nil
	}
}

// shapeError names the keys found, never values, to help adapt the parser.
func shapeError(id string, data map[string]any) error {
	return fmt.Errorf("%w from %s: this model or FRITZ!OS version uses another format (found: %s)",
		ErrShape, id, clip(strings.Join(sortedMapKeys(data), ", "), 300))
}
