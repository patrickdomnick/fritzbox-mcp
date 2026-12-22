// Package fritz implements a read-only FRITZ!Box client: a fixed catalogue of
// read actions, both logins, a response sanitizer and shortcut helpers.
package fritz

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// API identifies which interface of the FRITZ!Box an endpoint belongs to.
type API string

const (
	// APITR064 is the official SOAP API, behind the login.
	APITR064 API = "tr064"
	// APIIGD is the UPnP status interface, which needs no login.
	APIIGD API = "igd"
	// APIWeb is the unofficial data source of the web interface, behind the login.
	APIWeb API = "web"
)

// Param describes one argument of an endpoint.
type Param struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // "index", "ip" or "mac"
	Description string `json:"description"`
}

// Endpoint describes one read action. Only what is listed here can be sent.
type Endpoint struct {
	ID          string   `json:"id"`
	API         API      `json:"api"`
	Service     string   `json:"service,omitempty"`
	Action      string   `json:"action,omitempty"`
	Page        string   `json:"page,omitempty"`
	NeedsLogin  bool     `json:"needs_login"`
	Summary     string   `json:"summary"`
	Tags        []string `json:"tags"`
	Args        []Param  `json:"args,omitempty"`
	ReturnsList bool     `json:"returns_list,omitempty"`

	controlPath string
	// drop names response fields that are left out.
	drop []string
}

type action struct {
	name    string
	summary string
	args    []Param
	drop    []string
	list    bool
}

type service struct {
	api     API
	name    string // part of the endpoint ID
	urn     string
	path    string
	tags    []string
	actions []action
}

func index(name, of string) []Param {
	return []Param{{Name: name, Kind: "index", Description: "Zero-based index of the " + of + "."}}
}

// wlan describes one radio; the box has one service for each.
func wlan(n int) service {
	return service{APITR064, fmt.Sprintf("WLANConfiguration%d", n), fmt.Sprintf("urn:dslforum-org:service:WLANConfiguration:%d", n),
		fmt.Sprintf("/upnp/control/wlanconfig%d", n), []string{"wifi"}, []action{
			{name: "GetInfo", summary: "On/off, channel, SSID, standard and encryption type of this radio."},
			{name: "GetChannelInfo", summary: "Current and possible channels, and whether the channel is chosen automatically."},
			{name: "GetStatistics", summary: "Packets sent and received by this radio."},
			{name: "GetTotalAssociations", summary: "Number of connected Wi-Fi devices."},
			{name: "GetGenericAssociatedDeviceInfo", summary: "Speed and signal of one connected Wi-Fi device.", args: index("NewAssociatedDeviceIndex", "connected device")},
			{name: "X_AVM-DE_GetWLANExtInfo", summary: "Access point type, guest timeout and user isolation."},
			{name: "X_AVM-DE_GetWPSInfo", summary: "WPS mode and status."},
			{name: "X_AVM-DE_GetNightControl", summary: "Schedule that turns Wi-Fi off."},
		}}
}

// services is the allow list, built from the descriptions of a FRITZ!Box 6660
// Cable with FRITZ!OS 8.51. It is an explicit list because the names prove
// nothing: some Get actions return keys, credentials, call lists or URLs with a
// session ID, and those are left out on purpose (see catalog_test.go).
var services = []service{
	{APITR064, "DeviceInfo", "urn:dslforum-org:service:DeviceInfo:1", "/upnp/control/deviceinfo", []string{"system"}, []action{
		{name: "GetInfo", summary: "Model, firmware version and uptime.", drop: []string{"NewDeviceLog"}},
		{name: "GetDeviceLog", summary: "Event log as plain lines, newest first. fritz_event_log adds categories.", list: true},
		{name: "GetSecurityPort", summary: "Port of this API over TLS."},
	}},
	{APITR064, "UserInterface", "urn:dslforum-org:service:UserInterface:1", "/upnp/control/userif", []string{"system", "update"}, []action{
		{name: "GetInfo", summary: "Whether a firmware update is available."},
		{name: "X_AVM-DE_GetInfo", summary: "Automatic update mode, and result of the last update."},
	}},
	{APITR064, "Time", "urn:dslforum-org:service:Time:1", "/upnp/control/time", []string{"system"}, []action{
		{name: "GetInfo", summary: "Local time, time zone and time servers."},
	}},
	{APITR064, "Layer3Forwarding", "urn:dslforum-org:service:Layer3Forwarding:1", "/upnp/control/layer3forwarding", []string{"routing"}, []action{
		{name: "GetDefaultConnectionService", summary: "Which connection service carries the internet connection."},
		{name: "GetForwardNumberOfEntries", summary: "Number of static routes."},
		{name: "GetGenericForwardingEntry", summary: "One static route.", args: index("NewForwardingIndex", "route")},
	}},
	{APITR064, "Storage", "urn:dslforum-org:service:X_AVM-DE_Storage:1", "/upnp/control/x_storage", []string{"exposure"}, []action{
		{name: "GetInfo", summary: "Whether FTP and SMB are on, and FTP from the internet."},
	}},
	{APITR064, "UPnP", "urn:dslforum-org:service:X_AVM-DE_UPnP:1", "/upnp/control/x_upnp", []string{"exposure"}, []action{
		{name: "GetInfo", summary: "Whether UPnP status information and the media server are on."},
	}},
	{APITR064, "RemoteAccess", "urn:dslforum-org:service:X_AVM-DE_RemoteAccess:1", "/upnp/control/x_remote", []string{"exposure"}, []action{
		{name: "GetInfo", summary: "Whether the web interface is reachable from the internet, and its port."},
	}},
	{APITR064, "Homeplug", "urn:dslforum-org:service:X_AVM-DE_Homeplug:1", "/upnp/control/x_homeplug", []string{"devices"}, []action{
		{name: "GetNumberOfDeviceEntries", summary: "Number of powerline devices."},
		{name: "GetGenericDeviceEntry", summary: "One powerline device.", args: index("NewIndex", "device")},
	}},
	{APITR064, "HostFilter", "urn:dslforum-org:service:X_AVM-DE_HostFilter:1", "/upnp/control/x_hostfilter", []string{"devices"}, []action{
		{name: "GetWANAccessByIP", summary: "Whether a device may use the internet.",
			args: []Param{{Name: "NewIPv4Address", Kind: "ip", Description: "IPv4 address of the device."}}},
	}},
	wlan(1), wlan(2), wlan(3),
	{APITR064, "Hosts", "urn:dslforum-org:service:Hosts:1", "/upnp/control/hosts", []string{"devices"}, []action{
		{name: "GetHostNumberOfEntries", summary: "Number of known devices."},
		{name: "GetGenericHostEntry", summary: "One known device. fritz_hosts lists them all.", args: index("NewIndex", "device")},
		{name: "GetSpecificHostEntry", summary: "Known device with this MAC address.",
			args: []Param{{Name: "NewMACAddress", Kind: "mac", Description: "MAC address of the device."}}},
		{name: "X_AVM-DE_GetSpecificHostEntryByIP", summary: "Details of the device with this IP address: port, speed, model, guest network, mesh.",
			args: []Param{{Name: "NewIPAddress", Kind: "ip", Description: "IP address of the device."}},
			drop: []string{"NewX_AVM-DE_URL", "NewX_AVM-DE_URLParameters", "NewX_AVM-DE_InfoURL"}},
	}},
	{APITR064, "LANEthernetInterfaceConfig", "urn:dslforum-org:service:LANEthernetInterfaceConfig:1", "/upnp/control/lanethernetifcfg", []string{"lan"}, []action{
		{name: "GetInfo", summary: "State and speed of the LAN interface."},
		{name: "GetStatistics", summary: "Bytes and packets on the LAN interface."},
	}},
	{APITR064, "LANHostConfigManagement", "urn:dslforum-org:service:LANHostConfigManagement:1", "/upnp/control/lanhostconfigmgm", []string{"lan", "dhcp", "dns"}, []action{
		{name: "GetInfo", summary: "DHCP server, address range, subnet mask and DNS servers of the home network."},
	}},
	{APITR064, "WANCommonInterfaceConfig", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "/upnp/control/wancommonifconfig1", []string{"line", "wan"}, []action{
		{name: "GetCommonLinkProperties", summary: "Access type, link state, maximum rates and current utilization."},
		{name: "GetTotalPacketsSent", summary: "Packets sent to the internet."},
		{name: "GetTotalPacketsReceived", summary: "Packets received from the internet."},
		{name: "X_AVM-DE_GetAddonInfos", summary: "Synchronized, gross and tariff data rates of the line."},
		{name: "X_AVM-DE_GetActiveProvider", summary: "Internet provider set in the box."},
		{name: "X_AVM-DE_GetFallbackProtectionInfo", summary: "Backup internet connection and whether it is in use."},
		{name: "X_AVM-DE_GetOnlineMonitor", summary: "Recent up and down rates of the online monitor.", args: index("NewSyncGroupIndex", "sync group, usually 0")},
	}},
	{APITR064, "WANIPConnection", "urn:dslforum-org:service:WANIPConnection:1", "/upnp/control/wanipconnection1", []string{"line", "wan"}, []action{
		{name: "GetInfo", summary: "Internet connection: state, last error, uptime, NAT, external address, DNS servers."},
		{name: "GetPortMappingNumberOfEntries", summary: "Number of port forwardings."},
		{name: "GetGenericPortMappingEntry", summary: "One port forwarding.", args: index("NewPortMappingIndex", "port forwarding")},
	}},
	{APITR064, "WANEthernetLinkConfig", "urn:dslforum-org:service:WANEthernetLinkConfig:1", "/upnp/control/wanethlinkconfig1", []string{"line", "wan"}, []action{
		{name: "GetEthernetLinkStatus", summary: "Link state of the WAN port."},
	}},

	{APIIGD, "WANCommonInterfaceConfig", "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/igdupnp/control/WANCommonIFC1", []string{"line", "wan"}, []action{
		{name: "GetCommonLinkProperties", summary: "Access type, link state and maximum rates."},
		{name: "GetAddonInfos", summary: "Current rates, total traffic and DNS servers."},
		{name: "X_AVM_DE_GetDsliteStatus", summary: "Whether the connection uses DS-Lite."},
	}},
	{APIIGD, "WANIPConnection", "urn:schemas-upnp-org:service:WANIPConnection:1", "/igdupnp/control/WANIPConn1", []string{"line", "wan"}, []action{
		{name: "GetStatusInfo", summary: "Connection state, last error and uptime."},
		{name: "GetExternalIPAddress", summary: "External IPv4 address."},
		{name: "X_AVM_DE_GetExternalIPv6Address", summary: "External IPv6 address."},
		{name: "X_AVM_DE_GetIPv6Prefix", summary: "IPv6 prefix of the home network."},
	}},
	{APIIGD, "WANIPv6FirewallControl", "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1", "/igd2upnp/control/WANIPv6Firewall1", []string{"exposure"}, []action{
		{name: "GetFirewallStatus", summary: "IPv6 firewall state."},
	}},
}

// pages are the only pages asked of data.lua, always with the same form fields.
var pages = []Endpoint{
	{ID: "web.docInfo", API: APIWeb, Page: "docInfo", NeedsLogin: true, Tags: []string{"line", "cable", "docsis"},
		Summary: "Raw DOCSIS channel data, only on cable models. fritz_cable_signal normalises it."},
	{ID: "web.log", API: APIWeb, Page: "log", NeedsLogin: true, Tags: []string{"system", "log"}, ReturnsList: true,
		Summary: "Raw event log with categories, newest first. fritz_event_log normalises it."},
}

var (
	endpoints    []Endpoint
	endpointByID = map[string]Endpoint{}
)

func init() {
	for _, s := range services {
		for _, a := range s.actions {
			endpoints = append(endpoints, Endpoint{
				ID: fmt.Sprintf("%s.%s.%s", s.api, s.name, a.name), API: s.api, Service: s.urn, Action: a.name,
				NeedsLogin: s.api == APITR064, Summary: a.summary, Tags: s.tags, Args: a.args, ReturnsList: a.list,
				controlPath: s.path, drop: a.drop,
			})
		}
	}
	endpoints = append(endpoints, pages...)
	for _, ep := range endpoints {
		endpointByID[ep.ID] = ep
	}
}

func cloneEndpoint(ep Endpoint) Endpoint {
	ep.Tags = slices.Clone(ep.Tags)
	ep.Args = slices.Clone(ep.Args)
	return ep
}

// AllEndpoints returns a copy of every endpoint in the catalogue.
func AllEndpoints() []Endpoint {
	return SearchEndpoints("", "", "")
}

// LookupEndpoint finds an endpoint by its exact catalogue ID.
func LookupEndpoint(id string) (Endpoint, bool) {
	ep, ok := endpointByID[strings.TrimSpace(id)]
	return cloneEndpoint(ep), ok
}

// SearchEndpoints filters the catalogue by free-text query tokens, optional API
// ("tr064", "igd", "web") and optional tag.
func SearchEndpoints(query, apiFilter, tagFilter string) []Endpoint {
	apiFilter = strings.ToLower(strings.TrimSpace(apiFilter))
	tagFilter = strings.ToLower(strings.TrimSpace(tagFilter))
	tokens := strings.Fields(strings.ToLower(query))

	matches := []Endpoint{}
	for _, ep := range endpoints {
		if apiFilter != "" && string(ep.API) != apiFilter {
			continue
		}
		if tagFilter != "" && !slices.Contains(ep.Tags, tagFilter) {
			continue
		}
		haystack := strings.ToLower(ep.ID + " " + ep.Summary + " " + strings.Join(ep.Tags, " "))
		if slices.ContainsFunc(tokens, func(tok string) bool { return !strings.Contains(haystack, tok) }) {
			continue
		}
		matches = append(matches, cloneEndpoint(ep))
	}
	return matches
}

var macRE = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)

// checkArgs accepts exactly the declared arguments, in their declared form.
func checkArgs(ep Endpoint, args map[string]string) error {
	for name := range args {
		if !slices.ContainsFunc(ep.Args, func(p Param) bool { return p.Name == name }) {
			return fmt.Errorf("%w: %s has no argument %q", ErrInvalidParam, ep.ID, name)
		}
	}
	for _, p := range ep.Args {
		val, valid := args[p.Name], false
		switch p.Kind {
		case "index":
			_, err := strconv.ParseUint(val, 10, 16)
			valid = err == nil
		case "ip":
			addr, err := netip.ParseAddr(val)
			valid = err == nil && addr.Zone() == ""
		case "mac":
			valid = macRE.MatchString(val)
		}
		if !valid {
			return fmt.Errorf("%w: %s needs the argument %q (%s)", ErrInvalidParam, ep.ID, p.Name, p.Kind)
		}
	}
	return nil
}
