//go:build conformance

package conformance

import "testing"

// knife signs with SHA-1 (protocol 1.1) unless told otherwise, and the list of
// how clients sign shows which of the two it used: the line DEPLOYMENT.md has
// people add, and the command it has them check it with.
func TestKnifeSigningVersions(t *testing.T) {
	h := setup(t)
	version := func(args ...string) string {
		t.Helper()
		out := decodeObject(t, "signing", h.run(t, append([]string{"raw", "/_cinc/signing"}, args...)...))
		users, _ := out["users"].([]any)
		for _, u := range users {
			if m, _ := u.(map[string]any); m["name"] == "alice" {
				v, _ := m["version"].(string)
				return v
			}
		}
		t.Fatalf("alice is not listed: %v", out)
		return ""
	}
	if v := version(); v != "1.1" {
		t.Errorf("by default knife signs with %q, want 1.1", v)
	}
	if v := version("--config-option", "authentication_protocol_version=1.3"); v != "1.3" {
		t.Errorf("set to 1.3, knife signs with %q", v)
	}
}
