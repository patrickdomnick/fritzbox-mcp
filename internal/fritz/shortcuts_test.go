package fritz

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/patrickdomnick/fritzbox-mcp/internal/fritz/fritztest"
)

func TestLine(t *testing.T) {
	box := &fritztest.Box{}
	got, err := newTestClient(t, box, wrongPassword).Line(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Connected || got.UptimeSec != 3600 || got.MaxDownMbit != 1000 || got.MaxUpMbit != 50 || got.DownMbit != 10 || got.UpMbit != 1 ||
		got.TotalDownBytes != 6000000000 || got.TotalUpBytes != 5000000000 {
		t.Errorf("unexpected line: %+v", got)
	}
	if box.Refused != 0 {
		t.Error("the line status must not need a login")
	}
}

func TestCableSignal(t *testing.T) {
	got, err := newTestClient(t, &fritztest.Box{}, nil).CableSignal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Down.Channels != 3 || got.Up.Channels != 1 || *got.Down.MinPowerDBmV != -14 || *got.Down.MaxPowerDBmV != 1.5 ||
		*got.Down.WorstQualityDB != 29 || *got.Down.Uncorrected != 10 || got.Up.Uncorrected != nil {
		t.Errorf("unexpected summary: %+v %+v", got.Down, got.Up)
	}
	if len(got.Unusual) != 2 {
		t.Errorf("unexpected findings: %v", got.Unusual)
	}
	if ch := got.Channels[1]; ch.Modulation != "64QAM" || ch.Docsis != "3.0" {
		t.Errorf("the older modulation field was not used: %+v", ch)
	}
	if ch := got.Channels[2]; ch.Docsis != "3.1" || ch.FrequencyMHz != "750.975 - 860.975" || *ch.QualityDB != 40 || ch.Corrected != nil {
		t.Errorf("unexpected 3.1 channel: %+v", ch)
	}
}

func TestCableSignalWrongShape(t *testing.T) {
	for name, page := range map[string]string{
		"html":          "<html></html>",
		"empty":         `{"sid":"$SID"}`,
		"list":          `{"sid":"$SID","data":[]}`,
		"other keys":    `{"sid":"$SID","data":{"channels":{"down":[1]}}}`,
		"no channels":   `{"sid":"$SID","data":{"channelDs":{"docsis30":[]},"channelUs":{}}}`,
		"other fields":  `{"sid":"$SID","data":{"channelDs":{"docsis30":[{"id":1,"level":2}]}}}`,
		"text channels": `{"sid":"$SID","data":{"channelDs":{"docsis30":["a"]},"channelUs":"x"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			box := &fritztest.Box{Pages: map[string]string{"docInfo": page}}
			_, err := newTestClient(t, box, nil).CableSignal(t.Context())
			if !errors.Is(err, ErrShape) {
				t.Errorf("err = %v, want ErrShape", err)
			}
			if box.Logins != 1 {
				t.Errorf("%d logins, want 1", box.Logins)
			}
			if name == "other keys" && !strings.Contains(err.Error(), "found: channels") {
				t.Errorf("the error does not name the keys: %v", err)
			}
		})
	}
}

func TestEventLog(t *testing.T) {
	c := newTestClient(t, &fritztest.Box{}, nil)
	got, err := c.EventLog(t.Context(), EventOptions{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if got.TotalCount != 3 || len(got.Events) != 2 || !got.HasMore || got.Events[0].Category != "internet" {
		t.Errorf("unexpected events: %+v", got)
	}
	if m := got.Events[1].Message; strings.Contains(m, fritztest.Password) {
		t.Errorf("the password was not scrubbed: %s", m)
	}
	for name, opts := range map[string]EventOptions{"category": {Category: "System"}, "search": {Search: "RESTART"}} {
		if got, err := c.EventLog(t.Context(), opts); err != nil || got.TotalCount != 1 || got.Events[0].Message != "Restarted" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := c.EventLog(t.Context(), EventOptions{Category: "nonsense"}); !errors.Is(err, ErrInvalidParam) {
		t.Errorf("err = %v, want ErrInvalidParam", err)
	}
}

func TestEventLogOlderFormAndFallback(t *testing.T) {
	older := `{"sid":"$SID","data":{"log":[["02.01.26","12:00:00","Joined","23","4",""]]}}`
	c := newTestClient(t, &fritztest.Box{Pages: map[string]string{"log": older}}, nil)
	if got, err := c.EventLog(t.Context(), EventOptions{Category: "wifi"}); err != nil || got.TotalCount != 1 {
		t.Errorf("older form: %+v, %v", got, err)
	}
	for _, page := range []string{`{"sid":"$SID","data":{"events":[]}}`, `{"sid":"$SID","data":{"log":[{"text":"x"}]}}`} {
		c = newTestClient(t, &fritztest.Box{Pages: map[string]string{"log": page}}, nil)
		got, err := c.EventLog(t.Context(), EventOptions{})
		if err != nil || got.TotalCount != 2 || got.Note == "" || got.Events[1].Message != "Restarted" {
			t.Errorf("fallback: %+v, %v", got, err)
		}
		if _, err := c.EventLog(t.Context(), EventOptions{Category: "wifi"}); !errors.Is(err, ErrShape) {
			t.Errorf("err = %v, want ErrShape when the category cannot be known", err)
		}
	}
}

func TestHosts(t *testing.T) {
	c := newTestClient(t, &fritztest.Box{}, nil)
	got, err := c.Hosts(t.Context(), HostsOptions{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got.Known != 2 || got.Active != 1 || !got.HasMore || got.Hosts[0].Name != "Gateway" {
		t.Errorf("unexpected hosts: %+v", got)
	}
	got, err = c.Hosts(t.Context(), HostsOptions{State: "inactive", Search: "53:20"})
	if err != nil || got.TotalCount != 1 || got.Hosts[0].Active {
		t.Errorf("unexpected hosts: %+v, %v", got, err)
	}
}

func TestWiFiHasNoKeys(t *testing.T) {
	box := &fritztest.Box{}
	got, err := newTestClient(t, box, nil).WiFi(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Radios) != 3 || !got.Radios[0].Enabled || got.Radios[0].SSID != "Example" || got.Radios[0].Channel != "6" || got.Radios[0].Devices != 2 {
		t.Errorf("unexpected radios: %+v", got)
	}
	if slices.Contains(box.Requests, "WLANConfiguration#GetSecurityKeys") {
		t.Error("the keys were read")
	}
}

func TestOverview(t *testing.T) {
	got, err := newTestClient(t, &fritztest.Box{}, nil).Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "FRITZ!Box 6660 Cable" || got.UptimeSec != 7200 || *got.UpdateAvailable || *got.ActiveHosts != 1 || !got.Line.Connected {
		t.Errorf("unexpected overview: %+v", got)
	}
	status := map[string]string{}
	for _, h := range got.Health {
		status[h.Area] = h.Status
	}
	if status["internet"] != "ok" || status["firmware"] != "ok" || status["cable"] != "attention" {
		t.Errorf("unexpected health: %+v", got.Health)
	}
}

func TestShapeResponse(t *testing.T) {
	ep, _ := LookupEndpoint("web.log")
	raw := make([]any, 10)
	for i := range raw {
		raw[i] = map[string]any{"id": i, "blob": strings.Repeat("a", 300)}
	}
	res := ShapeResponse(raw, ep, CallOptions{Offset: 2, Limit: 6, MaxBytes: 1024})
	if res.TotalCount != 10 || !res.Truncated || !res.HasMore || res.ReturnedCount == 0 || res.ReturnedCount >= 6 {
		t.Errorf("unexpected paging: %+v", res)
	}
	res = ShapeResponse(raw, ep, CallOptions{Offset: 8, Fields: []string{"id"}})
	if res.ReturnedCount != 2 || res.HasMore || len(res.Data.([]any)[0].(map[string]any)) != 1 {
		t.Errorf("unexpected projection: %+v", res)
	}
	if res = ShapeResponse(raw, ep, CallOptions{Offset: 99}); res.ReturnedCount != 0 || res.HasMore {
		t.Errorf("unexpected page behind the end: %+v", res)
	}
	res = ShapeResponse(map[string]any{"a": strings.Repeat("x", 2000)}, ep, CallOptions{MaxBytes: 1024})
	if summary, ok := res.Data.(map[string]any); !ok || summary["_truncated"] != true || res.ReturnedCount != 0 {
		t.Errorf("oversized object was not cut: %+v", res)
	}
}

func TestSanitize(t *testing.T) {
	const madeUp = "made-up-value"
	in := map[string]any{
		"NewKeyPassphrase": "x", "NewPreSharedKey": "x", "NewWEPKey0": "x", "NewX_AVM-DE_UrlSID": "x", "sid": "x", "NewUsername": "x",
		"psk": "x", "NewToken": "x", "NewSSID": "Example", "NewBSSID": "00:00:5e:00:53:01", "password_set": true,
		"nested": []any{map[string]any{"secret": "x", "note": "echo " + madeUp + " /a?sid=00000000000000aa&b"}},
	}
	got := Sanitize(in, madeUp).(map[string]any)
	for _, k := range []string{"NewKeyPassphrase", "NewPreSharedKey", "NewWEPKey0", "NewX_AVM-DE_UrlSID", "sid", "NewUsername", "psk", "NewToken"} {
		if got[k] != redactedValue {
			t.Errorf("%s = %v, want it redacted", k, got[k])
		}
	}
	if got["NewSSID"] != "Example" || got["NewBSSID"] != in["NewBSSID"] || got["password_set"] != true {
		t.Errorf("harmless fields were altered: %+v", got)
	}
	nested := got["nested"].([]any)[0].(map[string]any)
	if nested["secret"] != redactedValue || nested["note"] != "echo [redacted] /a?sid=[redacted]&b" {
		t.Errorf("unexpected nested result: %+v", nested)
	}
	if in["sid"] != "x" {
		t.Error("input map was mutated in place")
	}
}
