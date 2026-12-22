package fritz

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdomnick/fritzbox-mcp/internal/fritz/fritztest"
)

// forbidden are read actions of the box that return keys, credentials, call
// lists or URLs with a session ID. They must never enter the catalogue.
var forbidden = []string{
	"GetSecurityKeys", "GetDefaultWEPKeyIndex", "X_AVM-DE_GetWLANHybridMode", "X_AVM-DE_GetWLANDeviceListPath",
	"X_AVM-DE_GetConfigFile", "X_AVM-DE_CreateUrlSID", "GetPersistentData", "X_AVM-DE_GetSupportDataInfo",
	"X_AVM-DE_GetDeviceLogPath", "X_AVM-DE_GetHostListPath", "X_AVM-DE_GetMeshListPath", "X_AVM-DE_GetUserList",
	"X_AVM-DE_GetVoIPAccount", "X_AVM-DE_GetVoIPAccounts", "X_AVM-DE_GetClient3", "GetCallList", "GetPhonebook",
	"GetMessageList", "GetDDNSInfo", "GetUserName", "GetAppRemoteInfo", "GetFilelinkListPath",
}

func TestCatalogHoldsOnlyReads(t *testing.T) {
	getter := regexp.MustCompile(`^(X_AVM[-_]DE_)?Get[A-Z]\w+$`)
	seen := map[string]bool{}
	for _, ep := range AllEndpoints() {
		if seen[ep.ID] {
			t.Errorf("duplicate endpoint ID: %s", ep.ID)
		}
		seen[ep.ID] = true
		switch ep.API {
		case APIWeb:
			if !slices.Contains([]string{"docInfo", "log"}, ep.Page) || !ep.NeedsLogin {
				t.Errorf("%s: unexpected page", ep.ID)
			}
		case APITR064, APIIGD:
			if !getter.MatchString(ep.Action) || slices.Contains(forbidden, ep.Action) {
				t.Errorf("%s must not be in the catalogue", ep.ID)
			}
			if ep.NeedsLogin != (ep.API == APITR064) || !strings.Contains(ep.controlPath, "/control/") {
				t.Errorf("%s is inconsistent", ep.ID)
			}
		default:
			t.Errorf("%s: unknown API", ep.ID)
		}
	}
}

func TestAllowListHolds(t *testing.T) {
	box := &fritztest.Box{}
	c := newTestClient(t, box, nil)
	for _, id := range []string{
		"tr064.WLANConfiguration1.GetSecurityKeys", "tr064.WLANConfiguration1.SetEnable", "tr064.DeviceConfig.Reboot",
		"tr064.deviceinfo.getinfo", "igd.WANIPConnection.ForceTermination", "web.overview", "web.", "",
	} {
		if _, err := c.Call(t.Context(), id, CallOptions{}); !errors.Is(err, ErrUnknownEndpoint) {
			t.Errorf("%q: err = %v, want ErrUnknownEndpoint", id, err)
		}
	}
	for name, tc := range map[string]struct {
		id   string
		args map[string]string
	}{
		"form field on a page": {"web.docInfo", map[string]string{"apply": "1"}},
		"undeclared argument":  {"tr064.DeviceInfo.GetInfo", map[string]string{"NewEnable": "0"}},
		"missing argument":     {"tr064.Hosts.GetGenericHostEntry", nil},
		"xml in an index":      {"tr064.Hosts.GetGenericHostEntry", map[string]string{"NewIndex": "0</NewIndex>"}},
		"text as address":      {"tr064.HostFilter.GetWANAccessByIP", map[string]string{"NewIPv4Address": "fritz.example.com"}},
		"text as MAC":          {"tr064.Hosts.GetSpecificHostEntry", map[string]string{"NewMACAddress": "x"}},
	} {
		if _, err := c.Call(t.Context(), tc.id, CallOptions{Args: tc.args}); !errors.Is(err, ErrInvalidParam) {
			t.Errorf("%s: err = %v, want ErrInvalidParam", name, err)
		}
	}
	if len(box.Requests) != 0 {
		t.Errorf("the box was asked for %v", box.Requests)
	}
}

func TestSearchAndLookup(t *testing.T) {
	if got := SearchEndpoints("port forwarding", "TR064", "wan"); len(got) != 2 {
		t.Errorf("unexpected matches: %+v", got)
	}
	if got := SearchEndpoints("no such thing", "", ""); got == nil || len(got) != 0 {
		t.Errorf("want an empty list, got %+v", got)
	}
	ep, ok := LookupEndpoint("web.log")
	if !ok {
		t.Fatal("web.log not found")
	}
	ep.Tags[0] = "mutated"
	if again, _ := LookupEndpoint("web.log"); again.Tags[0] == "mutated" {
		t.Error("LookupEndpoint did not return an isolated copy")
	}
}
