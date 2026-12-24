package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

const inviteInvalid = "This invitation is no longer valid. Please notify an administrator and request to be re-invited to the organization."

// inviteAnswer sends invitee's answer to its invitation to acme and returns
// the status and the error, if any.
func inviteAnswer(t *testing.T, srv *Server, key []byte) (int, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(signedAs(t, "invitee", key, "PUT",
		srv.URL()+"/users/invitee/association_requests/invitee-acme", `{"response":"accept"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var e struct {
		Error string `json:"error"`
	}
	if resp.StatusCode >= 400 {
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatalf("%d body %s: %v", resp.StatusCode, raw, err)
		}
	}
	return resp.StatusCode, e.Error
}

// inviteFixture is acme with the user member in the group leads, and leads
// nested in admins, plus the user invitee, in no org.
func inviteFixture(t *testing.T) (srv *Server, acme string, memberKey, inviteeKey []byte) {
	t.Helper()
	srv = startServer(t, Options{Orgs: []string{"acme"}, EnforceACL: true})
	acme = srv.URL() + "/organizations/acme"
	memberKey = []byte(createUser(t, srv, `{"name":"member"}`))
	inviteeKey = []byte(createUser(t, srv, `{"name":"invitee"}`))
	for _, s := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/users", `{"username":"member"}`, 201},
		{"POST", "/groups", `{"groupname":"leads"}`, 201},
		{"PUT", "/groups/leads", `{"groupname":"leads","actors":{"users":["member"],"clients":[],"groups":[]}}`, 200},
		{"PUT", "/groups/admins", `{"groupname":"admins","actors":{"users":["pivotal"],"clients":[],"groups":["leads"]}}`, 200},
	} {
		if code := statusOf(t, signed(t, srv, s.method, acme+s.path, s.body)); code != s.want {
			t.Fatalf("%s %s = %d, want %d", s.method, s.path, code, s.want)
		}
	}
	return srv, acme, memberKey, inviteeKey
}

func memberInvites(t *testing.T, srv *Server, acme string, key []byte) int {
	t.Helper()
	return statusOf(t, signedAs(t, "member", key, "POST", acme+"/association_requests", `{"user":"invitee"}`))
}

func inviteeInOrg(t *testing.T, srv *Server, acme string) bool {
	t.Helper()
	return statusOf(t, signed(t, srv, "GET", acme+"/users/invitee", "")) == http.StatusOK
}

// An inviter who is an admin by way of a nested group may invite, so its
// invitation can be accepted: erchef creates the new member's group as the
// inviter, an ordinary authz check.
func TestInviteFromNestedAdminAccepted(t *testing.T) {
	srv, acme, memberKey, inviteeKey := inviteFixture(t)
	if code := memberInvites(t, srv, acme, memberKey); code != 201 {
		t.Fatalf("invite = %d, want 201", code)
	}
	if code, msg := inviteAnswer(t, srv, inviteeKey); code != 200 {
		t.Fatalf("accept = %d %q, want 200", code, msg)
	}
	if !inviteeInOrg(t, srv, acme) {
		t.Error("invitee is not in the org after accepting")
	}
}

// An invitation whose inviter lost its authority is refused and deleted, so
// the user can be invited again.
func TestInviteFromFormerAdminIsDeleted(t *testing.T) {
	srv, acme, memberKey, inviteeKey := inviteFixture(t)
	if code := memberInvites(t, srv, acme, memberKey); code != 201 {
		t.Fatalf("invite = %d, want 201", code)
	}
	if code := statusOf(t, signed(t, srv, "PUT", acme+"/groups/leads",
		`{"groupname":"leads","actors":{"users":[],"clients":[],"groups":[]}}`)); code != 200 {
		t.Fatalf("empty leads = %d, want 200", code)
	}
	if code, msg := inviteAnswer(t, srv, inviteeKey); code != 403 || msg != inviteInvalid {
		t.Fatalf("accept = %d %q, want 403 %q", code, msg, inviteInvalid)
	}
	if inviteeInOrg(t, srv, acme) {
		t.Fatal("invitee joined on an invalid invitation")
	}
	if code, _ := inviteAnswer(t, srv, inviteeKey); code != 404 {
		t.Errorf("accept again = %d, want 404 (the invitation is deleted)", code)
	}
	if code := statusOf(t, signed(t, srv, "POST", acme+"/association_requests", `{"user":"invitee"}`)); code != 201 {
		t.Errorf("invite again = %d, want 201", code)
	}
}

// Accepting once already in the org is a conflict, which also deletes the
// invitation.
func TestInviteAcceptedWhenAlreadyAssociated(t *testing.T) {
	srv, acme, memberKey, inviteeKey := inviteFixture(t)
	if code := memberInvites(t, srv, acme, memberKey); code != 201 {
		t.Fatalf("invite = %d, want 201", code)
	}
	if code := statusOf(t, signed(t, srv, "POST", acme+"/users", `{"username":"invitee"}`)); code != 201 {
		t.Fatalf("associate = %d, want 201", code)
	}
	const want = "The association already exists."
	if code, msg := inviteAnswer(t, srv, inviteeKey); code != 409 || msg != want {
		t.Fatalf("accept = %d %q, want 409 %q", code, msg, want)
	}
	if !inviteeInOrg(t, srv, acme) {
		t.Error("the conflict removed invitee from the org")
	}
	if code, _ := inviteAnswer(t, srv, inviteeKey); code != 404 {
		t.Errorf("accept again = %d, want 404 (the invitation is deleted)", code)
	}
}

// What counts when an invitation is accepted is the inviter's create on the
// groups container, as in erchef, not the update on the organization that
// sending it took.
func TestInviteAcceptChecksInviterAuthority(t *testing.T) {
	const noAdmins = `{"groupname":"admins","actors":{"users":["pivotal"],"clients":[],"groups":[]}}`
	type step struct{ method, path, body string }
	leaveAdmins := step{"PUT", "/groups/admins", noAdmins}
	for _, tc := range []struct {
		name  string
		steps []step // what the superuser does once member has invited
		// invites and accepted are the statuses of another invitation by
		// member, and of accepting the first, after the steps.
		invites, accepted int
	}{
		{"unchanged", nil, 201, 200},
		{"lost update on the org, kept create on groups", []step{
			{"PUT", "/organizations/_acl/update", `{"update":{"actors":["pivotal"],"groups":[]}}`},
		}, 403, 200},
		{"removed from admins", []step{leaveAdmins}, 403, 403},
		{"removed from the org", []step{leaveAdmins, {"DELETE", "/users/member", ""}}, 403, 403},
		// The container's ACL still names the ex-member, which grants nothing.
		{"removed from the org, still in the ACL", []step{
			{"PUT", "/containers/groups/_acl/create", `{"create":{"actors":["pivotal","member"],"groups":["admins"]}}`},
			leaveAdmins, {"DELETE", "/users/member", ""},
		}, 403, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, acme, memberKey, inviteeKey := inviteFixture(t)
			createUser(t, srv, `{"name":"second"}`)
			if code := statusOf(t, signed(t, srv, "PUT", acme+"/groups/admins",
				`{"groupname":"admins","actors":{"users":["pivotal","member"],"clients":[],"groups":[]}}`)); code != 200 {
				t.Fatalf("add member to admins = %d, want 200", code)
			}
			if code := memberInvites(t, srv, acme, memberKey); code != 201 {
				t.Fatalf("invite = %d, want 201", code)
			}
			for _, s := range tc.steps {
				if code := statusOf(t, signed(t, srv, s.method, acme+s.path, s.body)); code != 200 {
					t.Fatalf("%s %s = %d, want 200", s.method, s.path, code)
				}
			}
			if code := statusOf(t, signedAs(t, "member", memberKey, "POST", acme+"/association_requests", `{"user":"second"}`)); code != tc.invites {
				t.Fatalf("member invites another user = %d, want %d", code, tc.invites)
			}
			code, msg := inviteAnswer(t, srv, inviteeKey)
			if code != tc.accepted || (code == 403 && msg != inviteInvalid) {
				t.Errorf("accept = %d %q, want %d", code, msg, tc.accepted)
			}
			if in := inviteeInOrg(t, srv, acme); in != (tc.accepted == 200) {
				t.Errorf("invitee in the org = %v after accept = %d", in, code)
			}
		})
	}
}
