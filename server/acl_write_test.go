package server

import (
	"net/http"
	"slices"
	"testing"
)

// The admins constraint applies to an ACL that has never been written: its
// grant ACE is the fallback, which is built in memory rather than decoded.
func TestACLGrantKeepsAdminsOnFirstWrite(t *testing.T) {
	f := newOrgMembershipFixture(t)
	for _, aclURL := range []string{
		f.acme + "/organizations/_acl",
		f.acme + "/containers/nodes/_acl",
		f.acme + "/groups/admins/_acl",
	} {
		if !slices.Contains(grantGroups(t, f.srv, aclURL), "admins") {
			t.Fatalf("%s: grant ACE lacks admins before any change", aclURL)
		}
		if code := f.as(t, "boss", f.bossKey, "PUT", aclURL+"/grant", `{"grant":{"actors":["boss"],"groups":[]}}`); code != http.StatusForbidden {
			t.Errorf("%s: admin removes admins from grant = %d, want 403", aclURL, code)
		}
		if !slices.Contains(grantGroups(t, f.srv, aclURL), "admins") {
			t.Errorf("%s: refused write still removed admins from grant", aclURL)
		}
	}
}
