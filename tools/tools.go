//go:build tools

// Package tools pins the lint tools that make lint runs. Importing them
// makes them direct requirements in go.mod, which Dependabot updates. A
// go.mod tool line alone leaves them // indirect, and Dependabot skips
// those.
package tools

import (
	_ "golang.org/x/vuln/cmd/govulncheck"
	_ "honnef.co/go/tools/cmd/staticcheck"
)
