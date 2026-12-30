// Command privacycheck fails if git content holds details of a real network:
// MAC addresses, IP addresses, e-mail addresses or personal NAS hostnames.
// Secret scanners look for credentials and usually miss these.
//
// Findings show the place and kind but never the value, as CI logs may be public.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

var (
	macRE  = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	ipv4RE = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	// Matches whole words, so that code such as Type::Add is not cut down to an address.
	ipv6RE  = regexp.MustCompile(`(?i)[0-9a-z]*:[0-9a-z]*:[0-9a-z:]*`)
	emailRE = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)
	hostRE  = regexp.MustCompile(`(?i)\b[a-z0-9-]+\.(?:synology\.me|myds\.me|diskstation\.me|quickconnect\.to|ui\.direct)\b|\bquickconnect\.to/[a-z0-9-]+`)

	// Ranges reserved for documentation, plus local-only and placeholder ones.
	allowedNets = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("::/127"),
	}
	allowedMACPrefixes  = []string{"00:00:5e:00:53:", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
	allowedEmailDomains = []string{"users.noreply.github.com", "example.com", "example.org", "example.net"}
	allowedEmails       = []string{"noreply@github.com", "noreply@anthropic.com", "git@github.com", "support@github.com"}
)

// check returns the kinds of private detail found in a line.
func check(line string) []string {
	var kinds []string
	for _, m := range macRE.FindAllString(line, -1) {
		if !allowedMAC(m) {
			kinds = append(kinds, "MAC address")
		}
	}
	for _, re := range []*regexp.Regexp{ipv4RE, ipv6RE} {
		for _, m := range re.FindAllString(line, -1) {
			if addr, err := netip.ParseAddr(m); err == nil && !allowedIP(addr) {
				kinds = append(kinds, "IP address")
			}
		}
	}
	for _, m := range emailRE.FindAllString(line, -1) {
		if !allowedEmail(m) {
			kinds = append(kinds, "e-mail address")
		}
	}
	if hostRE.MatchString(line) {
		kinds = append(kinds, "personal hostname")
	}
	return kinds
}

func allowedMAC(mac string) bool {
	mac = strings.ToLower(strings.ReplaceAll(mac, "-", ":"))
	for _, p := range allowedMACPrefixes {
		if strings.HasPrefix(mac, p) {
			return true
		}
	}
	return false
}

func allowedIP(addr netip.Addr) bool {
	for _, p := range allowedNets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func allowedEmail(email string) bool {
	email = strings.ToLower(email)
	for _, e := range allowedEmails {
		if email == e {
			return true
		}
	}
	_, domain, _ := strings.Cut(email, "@")
	for _, d := range allowedEmailDomains {
		if domain == d {
			return true
		}
	}
	return false
}

func git(args ...string) ([]byte, error) {
	// #nosec G204 -- invokes git with fixed subcommands from this CLI
	cmd := exec.Command("git", args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

// scanIndex checks file contents as git will commit them, not the working copy.
func scanIndex(stagedOnly bool) (int, error) {
	args := []string{"ls-files", "-z"}
	if stagedOnly {
		args = []string{"diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"}
	}
	list, err := git(args...)
	if err != nil {
		return 0, err
	}
	found := 0
	for _, path := range strings.Split(strings.TrimRight(string(list), "\x00"), "\x00") {
		if path == "" || path == "go.sum" {
			continue
		}
		content, err := git("show", ":"+path)
		if err != nil {
			return 0, err
		}
		if bytes.IndexByte(content, 0) >= 0 {
			fmt.Printf("%s: binary file, check it by hand\n", path)
			found++
			continue
		}
		for i, line := range strings.Split(string(content), "\n") {
			for _, kind := range check(line) {
				fmt.Printf("%s:%d: %s\n", path, i+1, kind)
				found++
			}
		}
	}
	return found, nil
}

// scanHistory checks every commit's author, message and added lines.
func scanHistory() (int, error) {
	const marker = "\x01"
	out, err := git("log", "--all", "-p", "--no-color", "--format="+marker+"%h%n%an <%ae>%n%cn <%ce>%n%B", "--", ".", ":(exclude)go.sum")
	if err != nil {
		return 0, err
	}
	commit, found, inDiff := "", 0, false
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, marker); ok {
			commit, inDiff = rest, false
			continue
		}
		if strings.HasPrefix(line, "diff --git ") {
			inDiff = true
		}
		if inDiff && !strings.HasPrefix(line, "+") {
			continue
		}
		for _, kind := range check(line) {
			fmt.Printf("commit %s: %s\n", commit, kind)
			found++
		}
	}
	return found, nil
}

func main() {
	staged := flag.Bool("staged", false, "check only staged files")
	history := flag.Bool("history", false, "check every commit instead of the current files")
	flag.Parse()

	var found int
	var err error
	if *history {
		found, err = scanHistory()
	} else {
		found, err = scanIndex(*staged)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "privacycheck:", err)
		os.Exit(2)
	}
	if found > 0 {
		fmt.Fprintf(os.Stderr, "privacycheck: %d finding(s). Use documentation addresses instead, see CLAUDE.md.\n", found)
		os.Exit(1)
	}
}
