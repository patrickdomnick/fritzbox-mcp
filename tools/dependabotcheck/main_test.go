package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestClassifyDependabotPR(t *testing.T) {
	tests := []struct {
		name       string
		title      string
		body       string
		wantAllow  bool
		wantReason string
		wantMajors []string
	}{
		{
			name:       "patch go module bump",
			title:      "chore(deps): bump github.com/modelcontextprotocol/go-sdk from 1.9.1 to 1.9.2",
			wantAllow:  true,
			wantReason: "minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:       "minor go module bump with v prefix",
			title:      "chore(deps): bump golang.org/x/oauth2 from v0.38.0 to v0.39.0",
			wantAllow:  true,
			wantReason: "minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:       "major go module bump",
			title:      "chore(deps): bump github.com/modelcontextprotocol/go-sdk from 1.9.1 to 2.0.0",
			wantAllow:  false,
			wantReason: "major_version_bump",
			wantMajors: []string{"1.9.1 -> 2.0.0"},
		},
		{
			name:       "major github action bump",
			title:      "chore(ci): bump actions/setup-go from 6 to 7",
			wantAllow:  false,
			wantReason: "major_version_bump",
			wantMajors: []string{"6 -> 7"},
		},
		{
			name:       "minor docker tag bump",
			title:      "chore(deps): bump golang from 1.26-alpine to 1.27-alpine",
			wantAllow:  true,
			wantReason: "minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:       "major docker tag bump",
			title:      "chore(deps): bump golang from 1.27-alpine to 2.0-alpine",
			wantAllow:  false,
			wantReason: "major_version_bump",
			wantMajors: []string{"1.27 -> 2.0"},
		},
		{
			name:  "grouped minor and patch table allowed",
			title: "chore(deps): bump the npm-minor-and-patch group with 2 updates",
			body: strings.Join([]string{
				"Updates 2 dependencies:",
				"",
				"| Package | From | To |",
				"| --- | --- | --- |",
				"| [golang.org/x/sync](https://example.com) | `0.24.0` | `0.25.0` |",
				"| [golang.org/x/sys](https://example.com) | `0.50.0` | `0.51.0` |",
			}, "\n"),
			wantAllow:  true,
			wantReason: "minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:  "grouped table containing major bump held",
			title: "chore(deps): bump the npm-minor-and-patch group with 2 updates",
			body: strings.Join([]string{
				"| Package | From | To |",
				"| --- | --- | --- |",
				"| [golang.org/x/sync](https://example.com) | `0.24.0` | `0.25.0` |",
				"| [github.com/example/pkg](https://example.com) | `1.9.1` | `2.0.0` |",
			}, "\n"),
			wantAllow:  false,
			wantReason: "major_version_bump",
			wantMajors: []string{"1.9.1 -> 2.0.0"},
		},
		{
			name:       "grouped title fallback without table",
			title:      "chore(deps): bump the npm-minor-and-patch group with 2 updates",
			body:       "See Dependabot logs for details.",
			wantAllow:  true,
			wantReason: "grouped_minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:       "security fix with a major bump is held",
			title:      "chore(deps): bump github.com/example/pkg from 1.0.0 to 2.0.0",
			body:       "Addresses CVE-2026-12345 and GHSA-abcd-1234-ef56. Fixes a security vulnerability.",
			wantAllow:  false,
			wantReason: "major_version_bump",
			wantMajors: []string{"1.0.0 -> 2.0.0"},
		},
		{
			name:       "security fix with a patch bump",
			title:      "chore(deps): bump github.com/example/pkg from 1.0.0 to 1.0.1",
			body:       "Addresses CVE-2026-12345.",
			wantAllow:  true,
			wantReason: "minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:       "a security word doesn't open an unknown format",
			title:      "chore(deps): update dependencies",
			body:       "Addresses CVE-2026-12345.",
			wantAllow:  false,
			wantReason: "unrecognized_version_format",
			wantMajors: []string{},
		},
		{
			name:  "major bump inside details changelog ignored",
			title: "chore(deps): bump github.com/example/pkg from 1.2.0 to 1.3.0",
			body: strings.Join([]string{
				"Bumps `github.com/example/pkg` from 1.2.0 to 1.3.0.",
				"<details>",
				"<summary>Release notes</summary>",
				"Mentions migration from 1.0.0 to 2.0.0 in another tool.",
				"</details>",
			}, "\n"),
			wantAllow:  true,
			wantReason: "minor_or_patch",
			wantMajors: []string{},
		},
		{
			name:       "unrecognized format fails closed",
			title:      "chore(deps): update dependencies",
			body:       "No version numbers here.",
			wantAllow:  false,
			wantReason: "unrecognized_version_format",
			wantMajors: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyDependabotPR(tc.title, tc.body)
			if got.AllowAutoMerge != tc.wantAllow {
				t.Errorf("AllowAutoMerge = %v, want %v (reason=%s)", got.AllowAutoMerge, tc.wantAllow, got.Reason)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.wantReason)
			}
			if !reflect.DeepEqual(got.MajorBumps, tc.wantMajors) {
				t.Errorf("MajorBumps = %v, want %v", got.MajorBumps, tc.wantMajors)
			}
		})
	}
}

func TestRunCLI(t *testing.T) {
	input := `{"title":"chore(deps): bump foo from 1.0.0 to 2.0.0","body":"","labels":[{"name":"dependencies"}]}`
	var out bytes.Buffer
	if err := run(strings.NewReader(input), &out); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	var got Decision
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal output: %v (raw=%q)", err, out.String())
	}
	if got.AllowAutoMerge || got.Reason != "major_version_bump" || len(got.MajorBumps) != 1 || got.MajorBumps[0] != "1.0.0 -> 2.0.0" {
		t.Fatalf("unexpected decision: %+v", got)
	}
}
