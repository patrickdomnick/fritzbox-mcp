// Command dependabotcheck reads a GitHub pull request JSON object from stdin and
// outputs a JSON decision indicating whether a Dependabot PR is safe to auto-merge.
// Major version bumps are held for human review; security updates and verified
// minor/patch updates are allowed.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// PRInput represents the subset of GitHub Pull Request fields needed for classification.
type PRInput struct {
	Title  string `json:"title"`
	Body   string `json:"body"`
	Labels []any  `json:"labels"`
}

// Decision describes whether CI-passed Dependabot PR auto-merge is permitted.
type Decision struct {
	AllowAutoMerge bool     `json:"allow_auto_merge"`
	Reason         string   `json:"reason"`
	MajorBumps     []string `json:"major_bumps"`
}

type versionBump struct {
	fromMajor int
	toMajor   int
	fromRaw   string
	toRaw     string
	isMajor   bool
}

var (
	detailsRe = regexp.MustCompile(`(?is)<details\b.*?</details>`)
	fromToRe  = regexp.MustCompile(`(?i)\bfrom\s+` + "`?" + `v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-[0-9A-Za-z.-]+)?` + "`?" + `\s+to\s+` + "`?" + `v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-[0-9A-Za-z.-]+)?` + "`?")
	tableRe   = regexp.MustCompile(`(?i)\|\s*\[?[^|\]]+?\]?(?:\([^)]+\))?\s*\|\s*` + "`?" + `v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-[0-9A-Za-z.-]+)?` + "`?" + `\s*\|\s*` + "`?" + `v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-[0-9A-Za-z.-]+)?` + "`?" + `\s*\|`)
	secIDRe   = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b`)
	secTextRe = regexp.MustCompile(`(?i)fixes?\s+a\s+security\s+vulnerability`)
	groupRe   = regexp.MustCompile(`(?i)\b(?:gomod|actions|docker)-minor-and-patch\b`)
)

func joinVersion(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, ".")
}

func extractVersionBumps(title, body string) []versionBump {
	var bumps []versionBump
	seen := make(map[string]struct{})

	// Strip collapsible release-note/changelog blocks so upstream changelogs
	// never false-positive as major bumps.
	summaryBody := detailsRe.ReplaceAllString(body, "")

	record := func(fromMajorStr, fromRaw, toMajorStr, toRaw string) {
		key := fromRaw + "->" + toRaw
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		fromMajor, err1 := strconv.Atoi(fromMajorStr)
		toMajor, err2 := strconv.Atoi(toMajorStr)
		if err1 != nil || err2 != nil {
			return
		}
		bumps = append(bumps, versionBump{
			fromMajor: fromMajor,
			toMajor:   toMajor,
			fromRaw:   fromRaw,
			toRaw:     toRaw,
			isMajor:   toMajor > fromMajor,
		})
	}

	for _, text := range []string{title, summaryBody} {
		for _, m := range fromToRe.FindAllStringSubmatch(text, -1) {
			fromRaw := joinVersion(m[1], m[2], m[3])
			toRaw := joinVersion(m[4], m[5], m[6])
			record(m[1], fromRaw, m[4], toRaw)
		}
	}

	for _, tm := range tableRe.FindAllStringSubmatch(summaryBody, -1) {
		fromRaw := joinVersion(tm[1], tm[2], tm[3])
		toRaw := joinVersion(tm[4], tm[5], tm[6])
		record(tm[1], fromRaw, tm[4], toRaw)
	}

	return bumps
}

func extractLabelNames(labels []any) []string {
	names := make([]string, 0, len(labels))
	for _, l := range labels {
		switch v := l.(type) {
		case string:
			names = append(names, strings.ToLower(v))
		case map[string]any:
			if name, ok := v["name"].(string); ok {
				names = append(names, strings.ToLower(name))
			}
		}
	}
	return names
}

func classify(pr PRInput) Decision {
	labelNames := extractLabelNames(pr.Labels)
	isSecurityLabel := false
	for _, name := range labelNames {
		if name == "security" {
			isSecurityLabel = true
			break
		}
	}

	combined := pr.Title + "\n" + pr.Body
	if isSecurityLabel || secIDRe.MatchString(combined) || secTextRe.MatchString(combined) {
		return Decision{
			AllowAutoMerge: true,
			Reason:         "security_update",
			MajorBumps:     []string{},
		}
	}

	bumps := extractVersionBumps(pr.Title, pr.Body)
	majorBumps := make([]string, 0)
	for _, b := range bumps {
		if b.isMajor {
			majorBumps = append(majorBumps, b.fromRaw+" -> "+b.toRaw)
		}
	}

	if len(majorBumps) > 0 {
		return Decision{
			AllowAutoMerge: false,
			Reason:         "major_version_bump",
			MajorBumps:     majorBumps,
		}
	}

	if len(bumps) > 0 {
		return Decision{
			AllowAutoMerge: true,
			Reason:         "minor_or_patch",
			MajorBumps:     []string{},
		}
	}

	if groupRe.MatchString(pr.Title) {
		return Decision{
			AllowAutoMerge: true,
			Reason:         "grouped_minor_or_patch",
			MajorBumps:     []string{},
		}
	}

	return Decision{
		AllowAutoMerge: false,
		Reason:         "unrecognized_version_format",
		MajorBumps:     []string{},
	}
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		fmt.Fprintf(os.Stderr, "dependabotcheck: read stdin: %v\n", err)
		os.Exit(2)
	}

	var pr PRInput
	if err := json.Unmarshal(raw, &pr); err != nil {
		fmt.Fprintf(os.Stderr, "dependabotcheck: parse JSON: %v\n", err)
		os.Exit(2)
	}

	decision := classify(pr)
	out, err := json.Marshal(decision)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dependabotcheck: marshal JSON: %v\n", err)
		os.Exit(2)
	}
	fmt.Println(string(out))
}
