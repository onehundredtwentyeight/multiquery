package version

import "fmt"

var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

func String() string {
	return fmt.Sprintf("multiquery %s (commit: %s, built: %s)", Version, Commit, Date)
}
