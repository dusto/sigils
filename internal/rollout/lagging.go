package rollout

import "github.com/blang/semver/v4"

// IsLagging reports whether observed is more than one minor behind target (same major), i.e.
// the machine needs a catch-up hop chain rather than a single step (S-0015 R6).
func IsLagging(observed, target semver.Version) bool {
	return observed.Major == target.Major && int64(target.Minor)-int64(observed.Minor) > 1
}
