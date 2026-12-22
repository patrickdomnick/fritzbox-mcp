package fritz

import (
	// #nosec G501 -- HTTP digest authentication of the FRITZ!Box offers only MD5
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// digest holds the box's current challenge. The password itself is never sent.
type digest struct {
	realm, nonce, opaque string
	qop                  bool
	count                int
}

var (
	digestParamRE = regexp.MustCompile(`(\w+)\s*=\s*(?:"([^"]*)"|([^\s,"]+))`)
	quoteEscaper  = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
)

// parseDigest refuses anything but digest, so Basic can never leak the password.
func parseDigest(header string) (*digest, error) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(header), " ")
	if !strings.EqualFold(scheme, "Digest") {
		return nil, errors.New("the FRITZ!Box did not offer digest authentication")
	}
	params := map[string]string{}
	for _, m := range digestParamRE.FindAllStringSubmatch(rest, -1) {
		params[strings.ToLower(m[1])] = m[2] + m[3]
	}
	if alg := params["algorithm"]; alg != "" && !strings.EqualFold(alg, "MD5") {
		return nil, errors.New("the FRITZ!Box offered an unsupported digest algorithm")
	}
	d := &digest{realm: params["realm"], nonce: params["nonce"], opaque: params["opaque"]}
	if d.nonce == "" {
		return nil, errors.New("the FRITZ!Box sent a digest challenge without a nonce")
	}
	for q := range strings.SplitSeq(params["qop"], ",") {
		d.qop = d.qop || strings.TrimSpace(q) == "auth"
	}
	if params["qop"] != "" && !d.qop {
		return nil, errors.New("the FRITZ!Box offered an unsupported digest mode")
	}
	return d, nil
}

func md5Hex(parts ...string) string {
	// #nosec G401 -- prescribed by HTTP digest authentication
	sum := md5.Sum([]byte(strings.Join(parts, ":")))
	return hex.EncodeToString(sum[:])
}

func (d *digest) authorize(method, uri, user, password string) string {
	d.count++
	return d.header(method, uri, user, password, rand.Text())
}

func (d *digest) header(method, uri, user, password, cnonce string) string {
	ha1 := md5Hex(user, d.realm, password)
	ha2 := md5Hex(method, uri)
	h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=MD5`,
		quoteEscaper.Replace(user), d.realm, d.nonce, uri)
	if d.qop {
		nc := fmt.Sprintf("%08x", d.count)
		h += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s", response="%s"`, nc, cnonce,
			md5Hex(ha1, d.nonce, nc, cnonce, "auth", ha2))
	} else {
		h += fmt.Sprintf(`, response="%s"`, md5Hex(ha1, d.nonce, ha2))
	}
	if d.opaque != "" {
		h += fmt.Sprintf(`, opaque="%s"`, d.opaque)
	}
	return h
}
