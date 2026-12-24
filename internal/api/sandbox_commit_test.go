package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// chef_wm_named_sandbox:validate_request: a commit says so, in JSON.
func TestSandboxCommitValidatesBody(t *testing.T) {
	_, base, _ := newSweepAPI(t, store.New())
	uploadBlob(t, base, "x")
	id := openSandbox(t, base, md5hex("x"))
	const notTrue = `{"error":["JSON body must contain key '\"complete\"' with value 'true'."]}`
	const invalid = `{"error":["invalid JSON"]}`
	for body, want := range map[string]string{
		`{"is_completed":false}`:  notTrue,
		`{"is_completed":"true"}`: notTrue,
		`{}`:                      notTrue,
		`[]`:                      notTrue,
		`garbage`:                 invalid,
		``:                        invalid,
	} {
		resp, got := doAt(t, "2", "PUT", base+"/sandboxes/"+id, body)
		if resp.StatusCode != 400 || strings.TrimSpace(got) != want {
			t.Errorf("commit with %q = %d %s, want 400 %s", body, resp.StatusCode, got, want)
		}
	}
	// None of those committed it.
	if got := commitStatus(t, base, id); got != 200 {
		t.Fatalf("commit = %d, want 200", got)
	}
}

// chef_wm_named_sandbox:from_json answers 503 naming every file still missing,
// and the sandbox stays open for the client to finish.
func TestSandboxCommitIncompleteIs503(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			_, base, _ := newSweepAPI(t, open(t))
			uploadBlob(t, base, "here")
			missing := []string{md5hex("a"), md5hex("b")}
			slices.Sort(missing)
			id := openSandbox(t, base, md5hex("here"), missing[1], missing[0])

			want := `{"error":["Cannot update sandbox ` + id + `: the following checksums have not been uploaded: ` +
				strings.Join(missing, ", ") + `"]}`
			resp, body := doAt(t, "2", "PUT", base+"/sandboxes/"+id, `{"is_completed":true}`)
			if resp.StatusCode != 503 || strings.TrimSpace(body) != want {
				t.Fatalf("incomplete commit = %d %s, want 503 %s", resp.StatusCode, body, want)
			}
			uploadBlob(t, base, "a")
			uploadBlob(t, base, "b")
			if got := commitStatus(t, base, id); got != 200 {
				t.Fatalf("commit after uploading the rest = %d, want 200", got)
			}
		})
	}
}

// A commit answers the sandbox with a create_time, and ends it: erchef deletes
// a committed sandbox, so committing it again finds none.
func TestSandboxCommitEndsTheSandbox(t *testing.T) {
	st := store.New()
	_, base, clock := newSweepAPI(t, st)
	sum := uploadBlob(t, base, "x")
	id := openSandbox(t, base, sum)

	resp, body := doAt(t, "2", "PUT", base+"/sandboxes/"+id, `{"is_completed":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("commit = %d: %s", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if want := clock.now().Format("2006-01-02T15:04:05") + "+00:00"; got["create_time"] != want {
		t.Errorf("create_time = %v, want %s", got["create_time"], want)
	}
	if got["guid"] != id || got["name"] != id || got["is_completed"] != true || len(got) != 5 {
		t.Errorf("commit answered %s", body)
	}

	gone := func(id string) {
		t.Helper()
		resp, body := doAt(t, "2", "PUT", base+"/sandboxes/"+id, `{"is_completed":true}`)
		if want := `{"error":["No such sandbox '` + id + `'."]}`; resp.StatusCode != 404 || strings.TrimSpace(body) != want {
			t.Errorf("commit of %s = %d %s, want 404 %s", id, resp.StatusCode, body, want)
		}
	}
	gone(id)
	gone("never-existed")

	// One committed by an older version, which kept no commit time.
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := org.Put("sandboxes", "old", []byte(`{"guid":"old","checksums":["`+sum+`"],"is_completed":true}`)); err != nil {
		t.Fatal(err)
	}
	gone("old")
}

// Two clients uploading the same files at once each have a sandbox of their
// own, so one's commit does not end the other's.
func TestSandboxesForTheSameFilesAreSeparate(t *testing.T) {
	_, base, clock := newSweepAPI(t, store.New())
	sum := uploadBlob(t, base, "x")
	first := openSandbox(t, base, sum)
	clock.advance(time.Second)
	second := openSandbox(t, base, sum)
	if first == second || !isMD5Hex(first) || !isMD5Hex(second) {
		t.Fatalf("sandbox ids %q and %q, want two different 32-digit hex ids", first, second)
	}
	for _, id := range []string{first, second} {
		if got := commitStatus(t, base, id); got != 200 {
			t.Errorf("commit of %s = %d, want 200", id, got)
		}
	}
}
