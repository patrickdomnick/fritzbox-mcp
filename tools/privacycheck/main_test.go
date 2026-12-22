package main

import "testing"

// Values that must be caught are split so this file passes its own check.
func TestCheckFinds(t *testing.T) {
	for name, line := range map[string]string{
		"mac":           "mac: a4:b1:c2" + ":d3:e4:f5",
		"mac dashes":    "A4-B1-C2" + "-D3-E4-F5",
		"private ip":    "host 10.1" + ".2.3",
		"lan ip in url": "https://192.168" + ".1.1/api",
		"public ip":     "wan=8.8" + ".4.4",
		"ipv6":          "addr fe80:" + ":1234:5678",
		"ipv6 prefix":   "route 2a02:1234" + ":5678::/48",
		"email":         "someone" + "@gmail.com",
		"nas hostname":  "https://mynas.synology" + ".me:5001",
	} {
		if len(check(line)) == 0 {
			t.Errorf("%s: not found", name)
		}
	}
}

func TestCheckAllows(t *testing.T) {
	for _, line := range []string{
		"https://192.0.2.10:5001",
		"127.0.0.1:8080 0.0.0.0 ::1 2001:db8::1",
		"00:00:5e:00:53:01",
		"someone@example.com",
		"github.com/modelcontextprotocol/go-sdk@v1.9.1",
		"time 10:48:08, version 7.4.1",
		"[RandomNumberGenerator]::Create() Type::Add std::dec",
	} {
		if kinds := check(line); len(kinds) > 0 {
			t.Errorf("%q: unexpected %v", line, kinds)
		}
	}
}
