package api

import (
	"reflect"
	"slices"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// These cases cover routes that previously fell through classifyRequest to
// allow-through even though they mutate credentials, deployed policy, org
// membership, or the org itself. Each one is a privilege-escalation path when
// ACL enforcement is on, so each must now resolve to a concrete check.

func TestClassifyActorKeyRoutes(t *testing.T) {
	cases := []struct {
		method, path string
		want         authzCheck
	}{
		// A user's keys are its credential: superuser-only, but a user may
		// rotate its own.
		{"GET", "/users/bob/keys", authzCheck{superuserOnly: true, perm: "read", allowSelf: "bob", serverAdmins: true, serverAdminTarget: "bob"}},
		{"POST", "/users/bob/keys", authzCheck{superuserOnly: true, perm: "create", allowSelf: "bob", serverAdmins: true, serverAdminTarget: "bob"}},
		{"GET", "/users/bob/keys/default", authzCheck{superuserOnly: true, perm: "read", allowSelf: "bob", serverAdmins: true, serverAdminTarget: "bob"}},
		{"PUT", "/users/bob/keys/default", authzCheck{superuserOnly: true, perm: "update", allowSelf: "bob", serverAdmins: true, serverAdminTarget: "bob"}},
		{"DELETE", "/users/bob/keys/default", authzCheck{superuserOnly: true, perm: "delete", allowSelf: "bob", serverAdmins: true, serverAdminTarget: "bob"}},
		// Reading keys through an org takes membership of its
		// public_key_read_access group; changing a client's is governed by the
		// client object's own ACL.
		{"GET", "/organizations/acme/clients/node1/keys", authzCheck{memberOf: "public_key_read_access", perm: "read",
			existColl: "clients", existKey: "node1", existMsg: "Cannot load client node1"}},
		{"HEAD", "/organizations/acme/clients/node1/keys/default", authzCheck{memberOf: "public_key_read_access", perm: "read",
			existColl: "clients", existKey: "node1", existMsg: "Cannot load client node1"}},
		{"GET", "/organizations/acme/users/bob/keys", authzCheck{memberOf: "public_key_read_access", perm: "read",
			existColl: "users", existKey: "bob", existMsg: "Could not find user bob", existGlobal: true}},
		{"GET", "/organizations/acme/users/bob/keys/default", authzCheck{memberOf: "public_key_read_access", perm: "read",
			existColl: "users", existKey: "bob", existMsg: "Could not find user bob", existGlobal: true}},
		{"POST", "/organizations/acme/clients/node1/keys", authzCheck{aclType: "clients", aclName: "node1", perm: "update"}},
		{"PUT", "/organizations/acme/clients/node1/keys/default", authzCheck{aclType: "clients", aclName: "node1", perm: "update"}},
		{"DELETE", "/organizations/acme/clients/node1/keys/default", authzCheck{aclType: "clients", aclName: "node1", perm: "update"}},
	}
	for _, c := range cases {
		got, ok := classifyRequest(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: allow-through, want %+v", c.method, c.path, c.want)
			continue
		}
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s %s:\n got %+v\nwant %+v", c.method, c.path, *got, c.want)
		}
	}
}

func TestClassifyPolicyfileWriteRoutes(t *testing.T) {
	cases := []struct {
		method, path string
		want         authzCheck
	}{
		// Policy revisions are governed by the policy object.
		{"GET", "/organizations/acme/policies/base/revisions/abc123", authzCheck{aclType: "policies", aclName: "base", perm: "read"}},
		// The first revision creates the policy.
		{"POST", "/organizations/acme/policies/base/revisions", authzCheck{aclType: "policies", aclName: "base", perm: "update", createIn: "policies"}},
		{"DELETE", "/organizations/acme/policies/base/revisions/abc123", authzCheck{aclType: "policies", aclName: "base", perm: "delete"}},
		// A policy in a group is checked on the group and on the policy:
		// deploying is an update of both (or creates either), reading needs
		// read on both, removing needs delete on both.
		{"GET", "/organizations/acme/policy_groups/prod/policies/base", authzCheck{aclType: "policy_groups", aclName: "prod", perm: "read",
			also: &authzCheck{aclType: "policies", aclName: "base", perm: "read"}}},
		{"PUT", "/organizations/acme/policy_groups/prod/policies/base", authzCheck{aclType: "policy_groups", aclName: "prod", perm: "update", createIn: "policy_groups",
			also: &authzCheck{aclType: "policies", aclName: "base", perm: "update", createIn: "policies"}}},
		{"DELETE", "/organizations/acme/policy_groups/prod/policies/base", authzCheck{aclType: "policy_groups", aclName: "prod", perm: "delete",
			also: &authzCheck{aclType: "policies", aclName: "base", perm: "delete"}}},
	}
	for _, c := range cases {
		got, ok := classifyRequest(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: allow-through, want %+v", c.method, c.path, c.want)
			continue
		}
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s %s:\n got %+v\nwant %+v", c.method, c.path, *got, c.want)
		}
	}
}

func TestClassifyOrgMembershipRoutes(t *testing.T) {
	// As on erchef: force-associating is superuser-only, and every other change
	// to who belongs to an org needs update on the organization, which only the
	// admins group holds (fallbackACL). A user may always remove themself, and
	// a missing membership is a 404 before it is a 403.
	orgUpdate := authzCheck{aclType: "organizations", aclName: "acme", perm: "update"}
	orgRead := authzCheck{aclType: "organizations", aclName: "acme", perm: "read"}
	cases := []struct {
		method, path string
		want         authzCheck
	}{
		{"POST", "/organizations/acme/users", authzCheck{superuserOnly: true, perm: "create"}},
		{"DELETE", "/organizations/acme/users/bob", authzCheck{
			aclType: "organizations", aclName: "acme", perm: "update", allowSelf: "bob",
			existColl: assocColl, existKey: "bob", existMsg: "Cannot find user bob in organization acme",
		}},
		{"POST", "/organizations/acme/association_requests", orgUpdate},
		{"DELETE", "/organizations/acme/association_requests/bob-acme", orgUpdate},
		{"PUT", "/organizations/acme/users/bob", orgUpdate},
		// Reading them needs read on the organization.
		{"GET", "/organizations/acme/users", orgRead},
		{"HEAD", "/organizations/acme/users", orgRead},
		{"GET", "/organizations/acme/association_requests", orgRead},
		{"GET", "/organizations/acme/users/bob", authzCheck{
			aclType: "organizations", aclName: "acme", perm: "read",
			existColl: assocColl, existKey: "bob", existMsg: "Cannot find user bob in organization acme",
		}},
	}
	for _, c := range cases {
		got, ok := classifyRequest(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: allow-through, want %+v", c.method, c.path, c.want)
			continue
		}
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s %s:\n got %+v\nwant %+v", c.method, c.path, *got, c.want)
		}
	}
}

// The organization, every group and the groups container must not fall back to
// defaultACL, which grants update to every member: update on the organization
// is what manages membership, and group membership is what carries a grant.
// No member holds update on any of them; the users group reads only what
// erchef's org policy lets it (the org, the groups container and a group
// created in it, not the default groups).
func TestFallbackACLReservesOrgAuthorityToAdmins(t *testing.T) {
	org, err := store.New().CreateOrg("acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		typ, name  string
		usersRead  bool
		adminsHold bool
	}{
		{"organizations", "acme", true, true},
		{"groups", "admins", false, true},
		{"groups", "users", false, true},
		{"groups", "clients", false, true},
		{"groups", "billing-admins", false, false},
		{"groups", "ops", true, true},
		{"containers", "groups", true, true},
	} {
		acl, err := fallbackACL(org, c.typ, c.name)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"create", "update", "delete", "grant"} {
			got := anyStrings(acl[p].(map[string]any)["groups"])
			if slices.Contains(got, "users") || slices.Contains(got, "clients") {
				t.Errorf("%s/%s %s groups = %v, want no member group", c.typ, c.name, p, got)
			}
			if c.adminsHold && !slices.Equal(got, []string{"admins"}) {
				t.Errorf("%s/%s %s groups = %v, want [admins]", c.typ, c.name, p, got)
			}
		}
		read := anyStrings(acl["read"].(map[string]any)["groups"])
		if slices.Contains(read, "users") != c.usersRead {
			t.Errorf("%s/%s read groups = %v, users read want %v", c.typ, c.name, read, c.usersRead)
		}
		if slices.Contains(read, "clients") {
			t.Errorf("%s/%s read groups = %v, want no clients read", c.typ, c.name, read)
		}
	}
	// An object in a container reports its container's ACL: the nodes
	// container gives the users group update, the clients container doesn't.
	for _, c := range []struct {
		typ, name   string
		usersUpdate bool
	}{{"nodes", "web01", true}, {"containers", "nodes", true}, {"clients", "web01", false}} {
		acl, err := fallbackACL(org, c.typ, c.name)
		if err != nil {
			t.Fatal(err)
		}
		if got := anyStrings(acl["update"].(map[string]any)["groups"]); slices.Contains(got, "users") != c.usersUpdate {
			t.Errorf("%s/%s update groups = %v, users update want %v", c.typ, c.name, got, c.usersUpdate)
		}
	}
}

func TestClassifyOrganizationLifecycleRoutes(t *testing.T) {
	cases := []struct {
		method, path string
		want         authzCheck
	}{
		// Reading an org's metadata is governed by its ACL, so a member can see
		// the org it belongs to. Changing or destroying one is a server-level
		// operation like provisioning it: no ACL is ever stored for the
		// organization object, so anything else would fall back to defaultACL(),
		// which grants update and delete to the org's own "users" group.
		{"GET", "/organizations/acme", authzCheck{aclType: "organizations", aclName: "acme", perm: "read"}},
		{"PUT", "/organizations/acme", authzCheck{superuserOnly: true, perm: "update"}},
		{"DELETE", "/organizations/acme", authzCheck{superuserOnly: true, perm: "delete"}},
		{"POST", "/organizations", authzCheck{superuserOnly: true, perm: "create", serverAdmins: true}},
		// Listing every org names every tenant: the superuser and server-admins
		// only, as erchef holds it to read on the global organizations container.
		{"GET", "/organizations", authzCheck{superuserOnly: true, perm: "read", serverAdmins: true}},
	}
	for _, c := range cases {
		got, ok := classifyRequest(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: allow-through, want %+v", c.method, c.path, c.want)
			continue
		}
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s %s:\n got %+v\nwant %+v", c.method, c.path, *got, c.want)
		}
	}
}
