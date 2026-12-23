//go:build tools

// Package ci makes the scanners direct dependencies, since Dependabot leaves indirect ones alone.
package ci

import (
	_ "github.com/securego/gosec/v2/cmd/gosec"
	_ "github.com/zricethezav/gitleaks/v8"
	_ "golang.org/x/vuln/cmd/govulncheck"
)
