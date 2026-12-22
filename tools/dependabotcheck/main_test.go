package main

import (
	"reflect"
	"testing"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name     string
		input    PRInput
		expected Decision
	}{
		{
			name: "minor go module bump",
			input: PRInput{
				Title: "chore(deps): bump github.com/modelcontextprotocol/go-sdk from 1.9.1 to 1.10.0",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "minor_or_patch",
				MajorBumps:     []string{},
			},
		},
		{
			name: "patch docker tag bump with suffix",
			input: PRInput{
				Title: "chore(deps): bump golang from 1.27.5-alpine to 1.27.6-alpine",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "minor_or_patch",
				MajorBumps:     []string{},
			},
		},
		{
			name: "major docker tag bump",
			input: PRInput{
				Title: "chore(deps): bump golang from 1.27.5-alpine to 2.0.0-alpine",
			},
			expected: Decision{
				AllowAutoMerge: false,
				Reason:         "major_version_bump",
				MajorBumps:     []string{"1.27.5 -> 2.0.0"},
			},
		},
		{
			name: "major github action bump single digit",
			input: PRInput{
				Title: "chore(ci): bump actions/checkout from 6 to 7",
			},
			expected: Decision{
				AllowAutoMerge: false,
				Reason:         "major_version_bump",
				MajorBumps:     []string{"6 -> 7"},
			},
		},
		{
			name: "major bump mentioned only inside details changelog is ignored",
			input: PRInput{
				Title: "chore(deps): bump golang.org/x/sys from 0.51.0 to 0.52.0",
				Body:  "Bumps `golang.org/x/sys` from 0.51.0 to 0.52.0.\n<details>\n<summary>Changelog</summary>\nUpgraded foo from 1.0.0 to 2.0.0\n</details>",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "minor_or_patch",
				MajorBumps:     []string{},
			},
		},
		{
			name: "grouped minor and patch table without major",
			input: PRInput{
				Title: "chore(deps): bump the gomod-minor-and-patch group with 2 updates",
				Body: "| Package | Change |\n| --- | --- |\n| golang.org/x/oauth2 | `0.38.0` to `0.39.0` |\n\n" +
					"| Package | From | To |\n| --- | --- | --- |\n| golang.org/x/sys | 0.51.0 | 0.51.1 |",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "minor_or_patch",
				MajorBumps:     []string{},
			},
		},
		{
			name: "grouped table containing a major bump is held",
			input: PRInput{
				Title: "chore(deps): bump the actions-minor-and-patch group",
				Body:  "| Package | From | To |\n| --- | --- | --- |\n| [actions/checkout](https://example.com) | `v7.0.1` | `v8.0.0` |",
			},
			expected: Decision{
				AllowAutoMerge: false,
				Reason:         "major_version_bump",
				MajorBumps:     []string{"7.0.1 -> 8.0.0"},
			},
		},
		{
			name: "grouped title fallback without explicit versions",
			input: PRInput{
				Title: "chore(deps): bump the docker-minor-and-patch group with 1 update",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "grouped_minor_or_patch",
				MajorBumps:     []string{},
			},
		},
		{
			name: "security label allows major bump",
			input: PRInput{
				Title:  "chore(deps): bump example/pkg from 1.0.0 to 2.0.0",
				Labels: []any{map[string]any{"name": "Security"}},
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "security_update",
				MajorBumps:     []string{},
			},
		},
		{
			name: "CVE in body allows major bump",
			input: PRInput{
				Title: "chore(deps): bump example/pkg from 1.0.0 to 2.0.0",
				Body:  "Fixes CVE-2026-12345.",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "security_update",
				MajorBumps:     []string{},
			},
		},
		{
			name: "GHSA in body allows major bump",
			input: PRInput{
				Title: "chore(deps): bump example/pkg from 1.0.0 to 2.0.0",
				Body:  "Resolves GHSA-abcd-1234-ef56.",
			},
			expected: Decision{
				AllowAutoMerge: true,
				Reason:         "security_update",
				MajorBumps:     []string{},
			},
		},
		{
			name: "unrecognized format fails closed",
			input: PRInput{
				Title: "chore(deps): update dependencies",
				Body:  "Miscellaneous updates.",
			},
			expected: Decision{
				AllowAutoMerge: false,
				Reason:         "unrecognized_version_format",
				MajorBumps:     []string{},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classify(tc.input)
			if !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("classify() = %+v, want %+v", got, tc.expected)
			}
		})
	}
}
