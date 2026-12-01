// Package buildinfo reports the version and revision embedded in release binaries.
package buildinfo

import (
	_ "embed"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

//go:embed VERSION
var versionFile string

// Commit is set by the release build. Local builds may carry VCS metadata.
var Commit string

func Version() string {
	return strings.TrimSpace(versionFile)
}

// PrintVersion handles a standalone version request before command setup.
func PrintVersion(args []string, output io.Writer) bool {
	if len(args) != 1 || (args[0] != "-version" && args[0] != "--version") {
		return false
	}
	revision := Commit
	if revision == "" {
		revision = "unknown"
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" {
					revision = setting.Value
				}
			}
		}
	}
	fmt.Fprintf(output, "HomeVPN Monitor %s (%s)\n", Version(), revision)
	return true
}
