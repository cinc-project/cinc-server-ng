package chefobj

import (
	"strconv"
	"strings"
)

// CanonicalVersion returns a cookbook version as erchef lists it, in three
// parts: 1.0 and 01.0.0 are both 1.0.0 (chef_cookbook_version:parse_version and
// version_to_binary). Anything erchef would not accept as a version is returned
// unchanged.
func CanonicalVersion(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) > 3 {
		return version
	}
	out := [3]string{"0", "0", "0"}
	for i, p := range parts {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil || n < 0 {
			return version
		}
		out[i] = strconv.FormatInt(n, 10)
	}
	return strings.Join(out[:], ".")
}
