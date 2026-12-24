package chefobj

import "testing"

func TestCanonicalVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3": "1.2.3", "1.0": "1.0.0", "1": "1.0.0", "01.2.03": "1.2.3",
		"1.2.3.4": "1.2.3.4", "1.x": "1.x", "1.0.0-rc1": "1.0.0-rc1", "-1.0": "-1.0", "": "",
		"9223372036854775808.0": "9223372036854775808.0",
	} {
		if got := CanonicalVersion(in); got != want {
			t.Errorf("CanonicalVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
