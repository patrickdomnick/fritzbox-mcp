package fritz

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxHosts    = 512
	maxChannels = 256

	// Rules of thumb, not the provider's limits.
	maxDownPower = 10.0
	maxUpPower   = 50.0
	minQuality   = 32.0
)

// clip bounds text that other devices or people control.
func clip(s string, limit int) string {
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}

func text(m map[string]any, key string) string { return asText(m[key]) }

func asText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return ""
	}
}

var numberRE = regexp.MustCompile(`-?\d+(?:\.\d+)?`)

// number reads the first number of a field that may be text or a number.
func number(m map[string]any, keys ...string) *float64 {
	for _, key := range keys {
		if f, err := strconv.ParseFloat(numberRE.FindString(text(m, key)), 64); err == nil {
			return &f
		}
	}
	return nil
}

func value(m map[string]any, keys ...string) float64 {
	if f := number(m, keys...); f != nil {
		return *f
	}
	return 0
}

func mbit(bitsPerSecond float64) float64 { return math.Round(bitsPerSecond/1e4) / 100 }

// LineResult describes the internet connection as the box sees it.
type LineResult struct {
	Connected      bool    `json:"connected"`
	State          string  `json:"state"`
	LastError      string  `json:"last_error"`
	UptimeSec      int64   `json:"uptime_sec"`
	ConnectedSince string  `json:"connected_since,omitempty"`
	AccessType     string  `json:"access_type"`
	PhysicalLink   string  `json:"physical_link"`
	MaxDownMbit    float64 `json:"max_down_mbit"`
	MaxUpMbit      float64 `json:"max_up_mbit"`
	DownMbit       float64 `json:"current_down_mbit"`
	UpMbit         float64 `json:"current_up_mbit"`
	TotalDownBytes int64   `json:"total_down_bytes"`
	TotalUpBytes   int64   `json:"total_up_bytes"`
}

// Line uses only the status interface that needs no login.
func (c *Client) Line(ctx context.Context) (*LineResult, error) {
	status, err := c.fields(ctx, "igd.WANIPConnection.GetStatusInfo", nil)
	if err != nil {
		return nil, err
	}
	link, err := c.fields(ctx, "igd.WANCommonInterfaceConfig.GetCommonLinkProperties", nil)
	if err != nil {
		return nil, err
	}
	addon, err := c.fields(ctx, "igd.WANCommonInterfaceConfig.GetAddonInfos", nil)
	if err != nil {
		return nil, err
	}
	out := &LineResult{
		State:          text(status, "NewConnectionStatus"),
		LastError:      text(status, "NewLastConnectionError"),
		UptimeSec:      int64(value(status, "NewUptime")),
		AccessType:     text(link, "NewWANAccessType"),
		PhysicalLink:   text(link, "NewPhysicalLinkStatus"),
		MaxDownMbit:    mbit(value(link, "NewLayer1DownstreamMaxBitRate")),
		MaxUpMbit:      mbit(value(link, "NewLayer1UpstreamMaxBitRate")),
		DownMbit:       mbit(8 * value(addon, "NewByteReceiveRate")),
		UpMbit:         mbit(8 * value(addon, "NewByteSendRate")),
		TotalDownBytes: int64(value(addon, "NewX_AVM_DE_TotalBytesReceived64", "NewTotalBytesReceived")),
		TotalUpBytes:   int64(value(addon, "NewX_AVM_DE_TotalBytesSent64", "NewTotalBytesSent")),
	}
	out.Connected = out.State == "Connected"
	if out.Connected {
		out.ConnectedSince = c.ago(out.UptimeSec)
	}
	return out, nil
}

func (c *Client) ago(seconds int64) string {
	return c.now().Add(-time.Duration(seconds) * time.Second).UTC().Truncate(time.Minute).Format(time.RFC3339)
}

// Channel is one DOCSIS channel in a form common to 3.0 and 3.1.
type Channel struct {
	Direction    string   `json:"direction"`
	Docsis       string   `json:"docsis"`
	ID           string   `json:"id"`
	FrequencyMHz string   `json:"frequency_mhz"`
	Modulation   string   `json:"modulation"`
	PowerDBmV    *float64 `json:"power_dbmv,omitempty"`
	QualityDB    *float64 `json:"quality_db,omitempty"`
	LatencyMs    *float64 `json:"latency_ms,omitempty"`
	Corrected    *float64 `json:"corrected_errors,omitempty"`
	Uncorrected  *float64 `json:"uncorrected_errors,omitempty"`
}

// DirectionSummary sums up all channels of one direction.
type DirectionSummary struct {
	Channels       int      `json:"channels"`
	MinPowerDBmV   *float64 `json:"min_power_dbmv,omitempty"`
	MaxPowerDBmV   *float64 `json:"max_power_dbmv,omitempty"`
	WorstQualityDB *float64 `json:"worst_quality_db,omitempty"`
	Corrected      *float64 `json:"corrected_errors,omitempty"`
	Uncorrected    *float64 `json:"uncorrected_errors,omitempty"`
}

// CableResult is the cable signal at one moment.
type CableResult struct {
	ReadAt   string           `json:"read_at"`
	Down     DirectionSummary `json:"down"`
	Up       DirectionSummary `json:"up"`
	Unusual  []string         `json:"unusual"`
	Note     string           `json:"note"`
	Channels []Channel        `json:"channels"`
}

const cableNote = "Unusual values are judged by rules of thumb. Error counters only grow until they are reset, usually by a restart: " +
	"compare two readings to see whether errors are happening now."

// CableSignal reads and normalises all DOCSIS channels.
func (c *Client) CableSignal(ctx context.Context) (*CableResult, error) {
	data, err := c.fields(ctx, "web.docInfo", nil)
	if err != nil {
		return nil, err
	}
	out := &CableResult{ReadAt: c.now().UTC().Format(time.RFC3339), Unusual: []string{}, Note: cableNote}
	measured := false
	for _, dir := range []struct {
		name, key string
		sum       *DirectionSummary
	}{{"down", "channelDs", &out.Down}, {"up", "channelUs", &out.Up}} {
		kinds, _ := data[dir.key].(map[string]any)
		for _, kind := range sortedMapKeys(kinds) {
			version, isDocsis := strings.CutPrefix(kind, "docsis3")
			list, isList := kinds[kind].([]any)
			if !isDocsis || !isList {
				continue
			}
			for _, item := range list {
				m, ok := item.(map[string]any)
				if !ok || len(out.Channels) == maxChannels {
					continue
				}
				ch := newChannel(dir.name, "3."+clip(version, 5), m)
				measured = measured || ch.PowerDBmV != nil || ch.QualityDB != nil
				out.Channels = append(out.Channels, ch)
				dir.sum.add(ch)
				out.Unusual = append(out.Unusual, unusual(ch)...)
			}
		}
	}
	if !measured {
		return nil, shapeError("web.docInfo", data)
	}
	if out.Down.Channels == 0 || out.Up.Channels == 0 {
		out.Unusual = append(out.Unusual, "channels were found for one direction only")
	}
	return out, nil
}

func newChannel(direction, docsis string, m map[string]any) Channel {
	ch := Channel{
		Direction: direction, Docsis: docsis, ID: clip(text(m, "channelID"), 20),
		FrequencyMHz: clip(text(m, "frequency"), 40), Modulation: clip(text(m, "modulation"), 40),
		PowerDBmV: number(m, "powerLevel"), QualityDB: number(m, "mse", "mer"), LatencyMs: number(m, "latency"),
		Corrected: number(m, "corrErrors"), Uncorrected: number(m, "nonCorrErrors"),
	}
	if ch.Modulation == "" {
		ch.Modulation = clip(text(m, "type"), 40)
	}
	if ch.QualityDB != nil {
		// MSE is reported as a negative number, MER as a positive one.
		*ch.QualityDB = math.Abs(*ch.QualityDB)
	}
	return ch
}

func (s *DirectionSummary) add(ch Channel) {
	s.Channels++
	merge := func(into **float64, v *float64, with func(a, b float64) float64) {
		if v == nil {
			return
		}
		merged := *v
		if *into != nil {
			merged = with(**into, *v)
		}
		*into = &merged
	}
	sum := func(a, b float64) float64 { return a + b }
	merge(&s.MinPowerDBmV, ch.PowerDBmV, math.Min)
	merge(&s.MaxPowerDBmV, ch.PowerDBmV, math.Max)
	merge(&s.WorstQualityDB, ch.QualityDB, math.Min)
	merge(&s.Corrected, ch.Corrected, sum)
	merge(&s.Uncorrected, ch.Uncorrected, sum)
}

func unusual(ch Channel) []string {
	var out []string
	down := ch.Direction == "down"
	if p := ch.PowerDBmV; p != nil && ((down && math.Abs(*p) > maxDownPower) || (!down && *p > maxUpPower)) {
		out = append(out, fmt.Sprintf("%s channel %s: power %g dBmV", ch.Direction, ch.ID, *p))
	}
	if q := ch.QualityDB; down && q != nil && *q < minQuality {
		out = append(out, fmt.Sprintf("down channel %s: quality %g dB", ch.ID, *q))
	}
	return out
}

// Event is one line of the event log. The message is untrusted text.
type Event struct {
	Date     string `json:"date"`
	Time     string `json:"time"`
	Category string `json:"category,omitempty"`
	Message  string `json:"message"`
}

// EventOptions filters the event log.
type EventOptions struct {
	Category string
	Search   string
	Offset   int
	Limit    int
}

// EventResult is one page of matching events, newest first.
type EventResult struct {
	TotalCount int     `json:"total_count"`
	Offset     int     `json:"offset"`
	HasMore    bool    `json:"has_more"`
	Note       string  `json:"note,omitempty"`
	Events     []Event `json:"events"`
}

var categoryNames = []string{"system", "internet", "telephony", "wifi", "usb"}

// categoryOf maps the names and older numbers used by the web interface.
var categoryOf = map[string]string{
	"sys": "system", "net": "internet", "fon": "telephony", "wlan": "wifi", "usb": "usb",
	"1": "system", "2": "internet", "3": "telephony", "4": "wifi", "5": "usb",
}

// EventLog reads the log of the web interface, which has categories, and falls
// back to the plain text of the official API if its format is unknown.
func (c *Client) EventLog(ctx context.Context, opts EventOptions) (*EventResult, error) {
	category := strings.ToLower(strings.TrimSpace(opts.Category))
	if category != "" && !slices.Contains(categoryNames, category) {
		return nil, fmt.Errorf("%w: category must be one of %s", ErrInvalidParam, strings.Join(categoryNames, ", "))
	}
	out := &EventResult{Offset: max(opts.Offset, 0)}
	events, err := c.webEvents(ctx)
	if errors.Is(err, ErrShape) && category == "" {
		out.Note = "Categories are not available: " + err.Error()
		events, err = c.plainEvents(ctx)
	}
	if err != nil {
		return nil, err
	}
	search := strings.ToLower(strings.TrimSpace(opts.Search))
	events = slices.DeleteFunc(events, func(e Event) bool {
		return (category != "" && e.Category != category) || !strings.Contains(strings.ToLower(e.Message), search)
	})
	out.TotalCount = len(events)
	out.Events, _ = page(events, opts.Offset, opts.Limit, DefaultMaxBytes)
	out.HasMore = out.Offset+len(out.Events) < len(events)
	return out, nil
}

func newEvent(date, clock, group, message string) Event {
	category, ok := categoryOf[group]
	if !ok {
		category = clip(group, 20)
	}
	return Event{Date: clip(date, 10), Time: clip(clock, 10), Category: category, Message: clip(message, 500)}
}

func (c *Client) webEvents(ctx context.Context) ([]Event, error) {
	raw, err := c.fetch(ctx, "web.log", nil)
	if err != nil {
		return nil, err
	}
	list, _ := raw.([]any)
	var events []Event
	for _, item := range list {
		var e Event
		switch v := item.(type) {
		case map[string]any:
			e = newEvent(text(v, "date"), text(v, "time"), text(v, "group"), text(v, "msg"))
		case []any: // older FRITZ!OS: date, time, message, ID, category number
			if len(v) >= 5 {
				e = newEvent(asText(v[0]), asText(v[1]), asText(v[4]), asText(v[2]))
			}
		}
		if e.Message != "" {
			events = append(events, e)
		}
	}
	if len(events) == 0 && len(list) > 0 {
		return nil, fmt.Errorf("%w from web.log: unknown entry format", ErrShape)
	}
	return events, nil
}

func (c *Client) plainEvents(ctx context.Context) ([]Event, error) {
	raw, err := c.fetch(ctx, "tr064.DeviceInfo.GetDeviceLog", nil)
	if err != nil {
		return nil, err
	}
	var events []Event
	lines, _ := raw.([]any)
	for _, line := range lines {
		if parts := strings.SplitN(asText(line), " ", 3); len(parts) == 3 {
			events = append(events, newEvent(parts[0], parts[1], "", parts[2]))
		}
	}
	return events, nil
}

// Host is a device the box knows. Its name is untrusted text.
type Host struct {
	Name          string `json:"name"`
	IP            string `json:"ip"`
	MAC           string `json:"mac"`
	Interface     string `json:"interface"`
	Active        bool   `json:"active"`
	AddressSource string `json:"address_source"`
}

// HostsOptions filters the device list.
type HostsOptions struct {
	State  string
	Search string
	Offset int
	Limit  int
}

// HostsResult is one page of matching devices.
type HostsResult struct {
	Known      int    `json:"known"`
	Active     int    `json:"active"`
	TotalCount int    `json:"total_count"`
	Offset     int    `json:"offset"`
	HasMore    bool   `json:"has_more"`
	Hosts      []Host `json:"hosts"`
}

// Hosts lists the devices known to the box, active ones first.
func (c *Client) Hosts(ctx context.Context, opts HostsOptions) (*HostsResult, error) {
	state := strings.ToLower(strings.TrimSpace(opts.State))
	if !slices.Contains([]string{"", "all", "active", "inactive"}, state) {
		return nil, fmt.Errorf("%w: state must be all, active or inactive", ErrInvalidParam)
	}
	hosts, err := c.allHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := &HostsResult{Known: len(hosts), Offset: max(opts.Offset, 0)}
	search := strings.ToLower(strings.TrimSpace(opts.Search))
	var active, inactive []Host
	for _, h := range hosts {
		if h.Active {
			out.Active++
		}
		switch {
		case !strings.Contains(strings.ToLower(h.Name+" "+h.IP+" "+h.MAC), search):
		case h.Active && state != "inactive":
			active = append(active, h)
		case !h.Active && state != "active":
			inactive = append(inactive, h)
		}
	}
	matches := append(active, inactive...)
	out.TotalCount = len(matches)
	out.Hosts, _ = page(matches, opts.Offset, opts.Limit, DefaultMaxBytes)
	out.HasMore = out.Offset+len(out.Hosts) < len(matches)
	return out, nil
}

func (c *Client) allHosts(ctx context.Context) ([]Host, error) {
	count, err := c.fields(ctx, "tr064.Hosts.GetHostNumberOfEntries", nil)
	if err != nil {
		return nil, err
	}
	var hosts []Host
	for i := range min(int(value(count, "NewHostNumberOfEntries")), maxHosts) {
		m, err := c.fields(ctx, "tr064.Hosts.GetGenericHostEntry", map[string]string{"NewIndex": strconv.Itoa(i)})
		var ue *UpstreamError
		if errors.As(err, &ue) && ue.Code == "713" {
			break // index out of range: the list got shorter meanwhile
		}
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, Host{
			Name: clip(text(m, "NewHostName"), 100), IP: text(m, "NewIPAddress"), MAC: text(m, "NewMACAddress"),
			Interface: text(m, "NewInterfaceType"), Active: text(m, "NewActive") == "1", AddressSource: text(m, "NewAddressSource"),
		})
	}
	return hosts, nil
}

// Radio is one Wi-Fi network of the box. Its SSID is untrusted text.
type Radio struct {
	Radio    int    `json:"radio"`
	Enabled  bool   `json:"enabled"`
	Status   string `json:"status"`
	SSID     string `json:"ssid"`
	Channel  string `json:"channel"`
	BandMHz  string `json:"band_mhz,omitempty"`
	Standard string `json:"standard"`
	Security string `json:"security"`
	Devices  int    `json:"devices"`
}

// WiFiResult lists the radios of the box.
type WiFiResult struct {
	Radios []Radio `json:"radios"`
}

// WiFi reads all radios. Keys are not in the catalogue and cannot be read.
func (c *Client) WiFi(ctx context.Context) (*WiFiResult, error) {
	out := &WiFiResult{}
	for n := 1; n <= 3; n++ {
		id := fmt.Sprintf("tr064.WLANConfiguration%d.", n)
		info, err := c.fields(ctx, id+"GetInfo", nil)
		if err != nil {
			return nil, err
		}
		r := Radio{
			Radio: n, Enabled: text(info, "NewEnable") == "1", Status: text(info, "NewStatus"),
			SSID: clip(text(info, "NewSSID"), 64), Channel: text(info, "NewChannel"), BandMHz: text(info, "NewX_AVM-DE_FrequencyBand"),
			Standard: text(info, "NewStandard"), Security: text(info, "NewBeaconType"),
		}
		if r.Enabled {
			devices, err := c.fields(ctx, id+"GetTotalAssociations", nil)
			if err != nil {
				return nil, err
			}
			r.Devices = int(value(devices, "NewTotalAssociations"))
		}
		out.Radios = append(out.Radios, r)
	}
	return out, nil
}

// HealthItem is one line of the health view.
type HealthItem struct {
	Area   string `json:"area"`
	Status string `json:"status" jsonschema:"ok, attention or unknown"`
	Detail string `json:"detail"`
}

// OverviewResult is the state of the box at a glance.
type OverviewResult struct {
	Model           string       `json:"model,omitempty"`
	Firmware        string       `json:"firmware,omitempty"`
	UpdateAvailable *bool        `json:"update_available,omitempty"`
	UptimeSec       int64        `json:"uptime_sec,omitempty"`
	RunningSince    string       `json:"running_since,omitempty"`
	Line            *LineResult  `json:"line,omitempty"`
	KnownHosts      *int         `json:"known_hosts,omitempty"`
	ActiveHosts     *int         `json:"active_hosts,omitempty"`
	Health          []HealthItem `json:"health"`
}

// Overview collects what it can: a part that fails shows up as unknown.
func (c *Client) Overview(ctx context.Context) (*OverviewResult, error) {
	out := &OverviewResult{}
	add := func(area string, ok bool, detail string) {
		status := "ok"
		if !ok {
			status = "attention"
		}
		out.Health = append(out.Health, HealthItem{area, status, detail})
	}
	unknown := func(area string, err error) {
		out.Health = append(out.Health, HealthItem{area, "unknown", err.Error()})
	}

	line, lineErr := c.Line(ctx)
	if lineErr != nil {
		unknown("internet", lineErr)
	} else {
		out.Line = line
		add("internet", line.Connected, fmt.Sprintf("%s, last error %s", line.State, line.LastError))
	}

	info, infoErr := c.fields(ctx, "tr064.DeviceInfo.GetInfo", nil)
	if lineErr != nil && infoErr != nil {
		return nil, errors.Join(lineErr, infoErr)
	}
	if infoErr != nil {
		unknown("box", infoErr)
		if errors.Is(infoErr, ErrLogin) {
			// The other login uses the same password, so spare the box a second failure.
			return out, nil
		}
	} else {
		out.Model, out.Firmware = text(info, "NewModelName"), text(info, "NewSoftwareVersion")
		out.UptimeSec = int64(value(info, "NewUpTime"))
		out.RunningSince = c.ago(out.UptimeSec)
	}

	if update, err := c.fields(ctx, "tr064.UserInterface.GetInfo", nil); err != nil {
		unknown("firmware", err)
	} else {
		available := text(update, "NewUpgradeAvailable") == "1"
		out.UpdateAvailable = &available
		detail := "no update available"
		if available {
			detail = "an update is available"
		}
		add("firmware", !available, detail)
	}

	if hosts, err := c.Hosts(ctx, HostsOptions{Limit: 1}); err != nil {
		unknown("hosts", err)
	} else {
		out.KnownHosts, out.ActiveHosts = &hosts.Known, &hosts.Active
	}

	if cable, err := c.CableSignal(ctx); err != nil {
		unknown("cable", err)
	} else {
		detail := fmt.Sprintf("%d down and %d up channels, %d unusual values", cable.Down.Channels, cable.Up.Channels, len(cable.Unusual))
		if n := cable.Down.Uncorrected; n != nil {
			detail += fmt.Sprintf(", %.0f uncorrected errors counted so far", *n)
		}
		add("cable", len(cable.Unusual) == 0, detail)
	}
	return out, nil
}
