package version

// Build-time version metadata populated via -ldflags.
var (
	Version    string
	GIT_COMMIT string
	GIT_BUILD  string
	GIT_BRANCH string
)
