// Package fritztest is a fake FRITZ!Box Cable for tests. All values are made up,
// except for the login example, which is from the vendor's documentation.
package fritztest

import (
	// #nosec G501 -- checks the digest that the client sends
	"crypto/md5"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

const (
	User      = "reader"
	Password  = "1example!" // #nosec G101 -- example from the vendor's documentation
	Challenge = "2$10000$5A1711$2000$5A1722"
	Response  = "5A1722$1798a1672bca7c6463d6b245f82b53703b0f50813401b03e4045a5861e689adb"
	WiFiKey   = "made-up-wifi-key"
	noSID     = "0000000000000000"
)

// Box answers like a FRITZ!Box. Change the fields between requests only.
type Box struct {
	BlockTime    int               // seconds the box says it blocks logins
	SecurityPort string            // port of the API over TLS
	Pages        map[string]string // replaces the answer of a data.lua page
	Redirect     string            // sends every request elsewhere
	LoginPage    bool              // answers an expired session with the login page instead of a redirect to it

	mu       sync.Mutex
	nonce    int
	session  int // number of the current session, 0 for none
	Requests []string
	Logins   int // answers to a challenge of the web interface
	Refused  int // refused logins on both ways
	Logouts  int
}

// ExpireNonce and ExpireSession end the current logins, as the box does after a while.
func (b *Box) ExpireNonce() { b.mu.Lock(); b.nonce++; b.mu.Unlock() }

func (b *Box) ExpireSession() { b.mu.Lock(); b.session = 0; b.mu.Unlock() }

func (b *Box) sid() string {
	if b.session == 0 {
		return noSID
	}
	return fmt.Sprintf("%016x", 0xa0+b.session)
}

func (b *Box) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.Redirect != "":
		http.Redirect(w, r, b.Redirect, http.StatusTemporaryRedirect)
	case r.URL.Path == "/login_sid.lua":
		b.login(w, r)
	case r.URL.Path == "/data.lua":
		b.data(w, r)
	default:
		b.soap(w, r)
	}
}

func (b *Box) login(w http.ResponseWriter, r *http.Request) {
	sid := noSID
	if r.Method == http.MethodPost {
		if r.PostFormValue("logout") != "" {
			if r.PostFormValue("sid") == b.sid() {
				b.session = 0
			}
			b.Logouts++
		} else {
			b.Logins++
			if r.PostFormValue("username") == User && r.PostFormValue("response") == Response {
				b.session = b.Logins
				sid = b.sid()
			} else {
				b.Refused++
			}
		}
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><SessionInfo><SID>%s</SID><Challenge>%s</Challenge><BlockTime>%d</BlockTime></SessionInfo>`,
		sid, Challenge, b.BlockTime)
}

func (b *Box) data(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	page := r.PostFormValue("page")
	b.Requests = append(b.Requests, "data.lua "+page)
	if b.session == 0 || r.PostFormValue("sid") != b.sid() {
		if b.LoginPage {
			_, _ = io.WriteString(w, "<html>login</html>")
		} else {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
		return
	}
	body, ok := b.Pages[page]
	if !ok {
		body = pages[page]
	}
	_, _ = io.WriteString(w, strings.ReplaceAll(body, "$SID", b.sid()))
}

var pages = map[string]string{
	"docInfo": `{"pid":"docInfo","sid":"$SID","data":{"oem":"avm","link":"/x?sid=$SID","channelDs":{
		"docsis30":[
			{"channelID":1,"frequency":"602.000","modulation":"256QAM","powerLevel":"1.5","mse":"-37.6","latency":0.32,"corrErrors":5,"nonCorrErrors":3},
			{"channelID":2,"frequency":"610.000","type":"64QAM","powerLevel":"-14.0","mse":"-29.0","latency":0.32,"corrErrors":5,"nonCorrErrors":7}],
		"docsis31":[{"channelID":193,"frequency":"750.975 - 860.975","modulation":"4096QAM","powerLevel":"0.5","mer":"40","nonCorrErrors":0,"plc":"808","fft":"4K"}]},
		"channelUs":{"docsis30":[{"channelID":3,"frequency":"51.000","modulation":"64QAM","powerLevel":"44.0","multiplex":"ATDMA"}]}}}`,
	"log": `{"pid":"log","sid":"$SID","data":{"filter":"all","log":[
		{"id":24,"group":"net","date":"02.01.26","time":"12:00:02","msg":"Internet connection established","helplink":"/help?sid=$SID"},
		{"id":23,"group":"wlan","date":"02.01.26","time":"12:00:01","msg":"Device joined, password 1example! seen"},
		{"id":22,"group":"sys","date":"02.01.26","time":"12:00:00","msg":"Restarted"}]}}`,
}

// fields takes names and values in turn.
func fields(kv ...string) string {
	var out strings.Builder
	name := ""
	for i, s := range kv {
		if i%2 == 0 {
			name = s
			continue
		}
		_, _ = fmt.Fprintf(&out, "<%s>", name)
		_ = xml.EscapeText(&out, []byte(s))
		_, _ = fmt.Fprintf(&out, "</%s>", name)
	}
	return out.String()
}

func host(name, ip, mac, active string) string {
	return fields("NewHostName", name, "NewIPAddress", ip, "NewMACAddress", mac, "NewActive", active,
		"NewInterfaceType", "Ethernet", "NewAddressSource", "DHCP")
}

var hosts = []string{
	host("Old Laptop", "192.0.2.20", "00:00:5e:00:53:20", "0"),
	host("Gateway", "192.0.2.10", "00:00:5e:00:53:10", "1"),
}

// answers is keyed by service without version, and action.
var answers = map[string]string{
	"DeviceInfo#GetInfo": fields("NewModelName", "FRITZ!Box 6660 Cable", "NewSoftwareVersion", "252.08.51", "NewUpTime", "7200",
		"NewSerialNumber", "made-up-serial", "NewProvisioningCode", "made-up-code", "NewDeviceLog", "long log"),
	"DeviceInfo#GetDeviceLog":      fields("NewDeviceLog", "02.01.26 12:00:02 Internet connection established\n02.01.26 12:00:00 Restarted\n"),
	"UserInterface#GetInfo":        fields("NewUpgradeAvailable", "0"),
	"Hosts#GetHostNumberOfEntries": fields("NewHostNumberOfEntries", "2"),
	"WLANConfiguration#GetInfo": fields("NewEnable", "1", "NewStatus", "Up", "NewChannel", "6", "NewSSID", "Example", "NewBeaconType", "11iandWPA3",
		"NewStandard", "ax", "NewMinCharsPSK", "64", "NewX_AVM-DE_FrequencyBand", "2400", "NewKeyPassphrase", WiFiKey),
	"WLANConfiguration#GetTotalAssociations": fields("NewTotalAssociations", "2"),
	"WLANConfiguration#GetSecurityKeys":      fields("NewKeyPassphrase", WiFiKey),
	"WANIPConnection#GetStatusInfo":          fields("NewConnectionStatus", "Connected", "NewLastConnectionError", "ERROR_NONE", "NewUptime", "3600"),
	"WANCommonInterfaceConfig#GetCommonLinkProperties": fields("NewWANAccessType", "Cable", "NewLayer1UpstreamMaxBitRate", "50000000",
		"NewLayer1DownstreamMaxBitRate", "1000000000", "NewPhysicalLinkStatus", "Up"),
	"WANCommonInterfaceConfig#GetAddonInfos": fields("NewByteSendRate", "125000", "NewByteReceiveRate", "1250000", "NewTotalBytesSent", "1",
		"NewTotalBytesReceived", "2", "NewX_AVM_DE_TotalBytesSent64", "5000000000", "NewX_AVM_DE_TotalBytesReceived64", "6000000000"),
}

var (
	soapActionRE = regexp.MustCompile(`^"urn:(dslforum|schemas-upnp)-org:service:([^:]+):\d+#([^"]+)"$`)
	indexRE      = regexp.MustCompile(`<NewIndex>(\d+)</NewIndex>`)
)

func (b *Box) soap(w http.ResponseWriter, r *http.Request) {
	m := soapActionRE.FindStringSubmatch(r.Header.Get("SOAPAction"))
	if m == nil || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	name, action := m[2]+"#"+m[3], m[3]
	b.Requests = append(b.Requests, name)
	if m[1] == "dslforum" && action != "GetSecurityPort" && !b.authorized(w, r) {
		return
	}
	raw, _ := io.ReadAll(r.Body)
	answer, ok := answers[name]
	code := "401"
	switch name {
	case "DeviceInfo#GetSecurityPort":
		answer, ok = fields("NewSecurityPort", b.SecurityPort), true
	case "Hosts#GetGenericHostEntry":
		code = "713"
		var i int
		if idx := indexRE.FindSubmatch(raw); idx != nil && json.Unmarshal(idx[1], &i) == nil && i < len(hosts) {
			answer, ok = hosts[i], true
		}
	}
	const envelope = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>%s</s:Body></s:Envelope>`
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, envelope, `<s:Fault><faultcode>s:Client</faultcode><detail><UPnPError xmlns="urn:dslforum-org:control-1-0"><errorCode>`+
			code+`</errorCode><errorDescription>made-up error</errorDescription></UPnPError></detail></s:Fault>`)
		return
	}
	// #nosec G705 -- the action is one of the made-up answers above, and nothing renders this
	_, _ = fmt.Fprintf(w, envelope, `<u:`+action+`Response xmlns:u="urn:example">`+answer+`</u:`+action+`Response>`)
}

var digestRE = regexp.MustCompile(`(\w+)="?([^",]+)"?`)

func (b *Box) authorized(w http.ResponseWriter, r *http.Request) bool {
	nonce := fmt.Sprintf("NONCE%d", b.nonce)
	header := r.Header.Get("Authorization")
	if header != "" {
		got := map[string]string{}
		for _, m := range digestRE.FindAllStringSubmatch(header, -1) {
			got[m[1]] = m[2]
		}
		hash := func(s string) string {
			// #nosec G401 -- prescribed by HTTP digest authentication
			return fmt.Sprintf("%x", md5.Sum([]byte(s)))
		}
		want := hash(hash(User+":HTTPS Access:"+Password) + ":" + nonce + ":" + got["nc"] + ":" + got["cnonce"] + ":auth:" + hash("POST:"+r.URL.Path))
		if got["nonce"] == nonce && got["username"] == User && got["uri"] == r.URL.Path && got["response"] == want {
			return true
		}
		if got["nonce"] == nonce {
			b.Refused++
		}
	}
	w.Header().Set("WWW-Authenticate", `Digest realm="HTTPS Access",nonce="`+nonce+`",algorithm=MD5,qop="auth"`)
	w.WriteHeader(http.StatusUnauthorized)
	return false
}
