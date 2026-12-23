// Command dependabotcheck reads a GitHub pull request JSON payload from stdin
// and prints a JSON auto-merge classification decision to stdout.
// It allows patch, minor and grouped minor-and-patch PRs, holds major version bumps for
// human review, and fails closed on unknown formats. Security fixes get no exception: release
// notes are written by others, so a word in them must not decide about a merge.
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

const versionPattern = "`?v?(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(?:-[0-9A-Za-z._-]+)?`?"

var (
	detailsRE      = regexp.MustCompile(`(?is)<details\b.*?</details>`)
	fromToRE       = regexp.MustCompile(`(?i)\bfrom\s+` + versionPattern + `\s+to\s+` + versionPattern)
	tableRowRE     = regexp.MustCompile(`(?i)\|\s*\[?[^|\]]+?\]?(?:\([^)]+\))?\s*\|\s*` + versionPattern + `\s*\|\s*` + versionPattern + `\s*\|`)
	groupedTitleRE = regexp.MustCompile(`(?i)\b(?:npm|pip|docker|actions|go|gomod)-minor-and-patch\b`)
)

type prInput struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// Decision describes whether a CI-passing Dependabot PR is safe to auto-merge.
type Decision struct {
	AllowAutoMerge bool     `json:"allow_auto_merge"`
	Reason         string   `json:"reason"`
	MajorBumps     []string `json:"major_bumps"`
}

type versionBump struct {
	fromRaw string
	toRaw   string
	isMajor bool
}

func joinVersionParts(p1, p2, p3 string) string {
	parts := make([]string, 0, 3)
	for _, p := range []string{p1, p2, p3} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ".")
}

// extractVersionBumps extracts deduplicated version transitions from a Dependabot PR title and body.
func extractVersionBumps(title, body string) []versionBump {
	// Strip collapsible release-note / commit-log blocks so upstream changelogs never false-positive as major bumps.
	summaryBody := detailsRE.ReplaceAllString(body, "")

	var bumps []versionBump
	seen := make(map[string]struct{})

	record := func(m []string) {
		if len(m) < 7 {
			return
		}
		fromMajor, err1 := strconv.Atoi(m[1])
		toMajor, err2 := strconv.Atoi(m[4])
		if err1 != nil || err2 != nil {
			return
		}
		fromRaw := joinVersionParts(m[1], m[2], m[3])
		toRaw := joinVersionParts(m[4], m[5], m[6])
		key := fromRaw + "->" + toRaw
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		bumps = append(bumps, versionBump{
			fromRaw: fromRaw,
			toRaw:   toRaw,
			isMajor: toMajor > fromMajor,
		})
	}

	for _, text := range []string{title, summaryBody} {
		for _, m := range fromToRE.FindAllStringSubmatch(text, -1) {
			record(m)
		}
	}
	for _, m := range tableRowRE.FindAllStringSubmatch(summaryBody, -1) {
		record(m)
	}

	return bumps
}

// classifyDependabotPR decides whether a Dependabot PR (that already passed CI) is safe to auto-merge.
func classifyDependabotPR(title, body string) Decision {
	bumps := extractVersionBumps(title, body)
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
		return Decision{AllowAutoMerge: true, Reason: "minor_or_patch", MajorBumps: []string{}}
	}

	if groupedTitleRE.MatchString(title) {
		return Decision{AllowAutoMerge: true, Reason: "grouped_minor_or_patch", MajorBumps: []string{}}
	}

	return Decision{AllowAutoMerge: false, Reason: "unrecognized_version_format", MajorBumps: []string{}}
}

func run(r io.Reader, w io.Writer) error {
	var pr prInput
	dec := json.NewDecoder(r)
	if err := dec.Decode(&pr); err != nil {
		return fmt.Errorf("decode PR JSON: %w", err)
	}
	decision := classifyDependabotPR(pr.Title, pr.Body)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(decision); err != nil {
		return fmt.Errorf("encode decision JSON: %w", err)
	}
	return nil
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "dependabotcheck: %v\n", err)
		os.Exit(1)
	}
}
