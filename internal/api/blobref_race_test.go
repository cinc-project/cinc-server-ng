package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// duringBlobGC runs req once, concurrently, while a blob GC sits between
// finding what is still referenced and deleting the rest, and lets the GC go on
// once req has finished or has been held back for a while. Without ordering
// between the two, req completes inside that window and the GC then deletes a
// blob req just came to depend on. It returns req's status and body.
func duringBlobGC(t *testing.T, req func() (int, string)) (wait func() (int, string)) {
	t.Helper()
	var once sync.Once
	done := make(chan struct{})
	var code int
	var body string
	testHookBlobGC = func() {
		once.Do(func() {
			go func() {
				code, body = req()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
			}
		})
	}
	t.Cleanup(func() { testHookBlobGC = nil })
	return func() (int, string) {
		<-done
		return code, body
	}
}

// A sandbox announced while a sweep is collecting an expired sandbox's files
// either keeps a file it is told needs no upload, or is told to upload it.
func TestSandboxCreateDuringSweepKeepsTheBlob(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			a, base, clock := newSweepAPI(t, open(t))
			sum := md5hex("announced again")
			openSandbox(t, base, sum)
			uploadBlob(t, base, "announced again")
			clock.advance(sandboxTTL + time.Minute)

			// Baseline: with nothing announcing it again, the sweep takes it.
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			if got := fileStatus(t, base, sum); got != 404 {
				t.Fatalf("baseline: swept file = %d, want 404", got)
			}
			uploadBlob(t, base, "announced again")
			openSandbox(t, base, sum)
			clock.advance(sandboxTTL + time.Minute)

			wait := duringBlobGC(t, func() (int, string) {
				resp, body := doAt(t, "2", "POST", base+"/sandboxes", `{"checksums":{"`+sum+`":null}}`)
				return resp.StatusCode, body
			})
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			code, body := wait()
			if code != 201 {
				t.Fatalf("create sandbox = %d: %s", code, body)
			}
			var sb struct {
				Checksums map[string]struct {
					NeedsUpload bool `json:"needs_upload"`
				} `json:"checksums"`
			}
			if err := json.Unmarshal([]byte(body), &sb); err != nil {
				t.Fatal(err)
			}
			if !sb.Checksums[sum].NeedsUpload && fileStatus(t, base, sum) != 200 {
				t.Fatal("sandbox was told the file needs no upload, then the sweep deleted it")
			}
		})
	}
}

// A manifest written while a sweep is collecting an expired sandbox's files
// either is refused or keeps every file it references.
func TestManifestPutDuringSweepKeepsTheBlob(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			a, base, clock := newSweepAPI(t, open(t))
			sum := md5hex("referenced late")
			openSandbox(t, base, sum)
			uploadBlob(t, base, "referenced late")
			clock.advance(sandboxTTL + time.Minute)

			wait := duringBlobGC(t, func() (int, string) {
				resp, body := doAt(t, "2", "PUT", base+"/cookbooks/late/1.0.0", manifest("late", "1.0.0", sum))
				return resp.StatusCode, body
			})
			if err := a.SweepSandboxes(); err != nil {
				t.Fatal(err)
			}
			assertManifestConsistent(t, base, sum, wait)
		})
	}
}

// A manifest written while overwriting another cookbook version collects that
// version's old files either is refused or keeps every file it references.
func TestManifestPutDuringOverwriteGCKeepsTheBlob(t *testing.T) {
	for name, open := range sweepBackends {
		t.Run(name, func(t *testing.T) {
			_, base, _ := newSweepAPI(t, open(t))
			old := uploadBlob(t, base, "old content")
			fresh := uploadBlob(t, base, "new content")
			if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/web/1.0.0", manifest("web", "1.0.0", old)); resp.StatusCode != 201 {
				t.Fatalf("put v1 = %d: %s", resp.StatusCode, b)
			}

			wait := duringBlobGC(t, func() (int, string) {
				resp, body := doAt(t, "2", "PUT", base+"/cookbooks/other/1.0.0", manifest("other", "1.0.0", old))
				return resp.StatusCode, body
			})
			// Overwrite v1 so it no longer references old; its GC runs the hook.
			if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/web/1.0.0", manifest("web", "1.0.0", fresh)); resp.StatusCode != 200 {
				t.Fatalf("overwrite v1 = %d: %s", resp.StatusCode, b)
			}
			assertManifestConsistent(t, base, old, wait)
		})
	}
}

// assertManifestConsistent fails if the concurrent manifest PUT was stored
// while the blob it references is gone.
func assertManifestConsistent(t *testing.T, base, sum string, wait func() (int, string)) {
	t.Helper()
	code, body := wait()
	switch code {
	case http.StatusCreated:
		if got := fileStatus(t, base, sum); got != 200 {
			t.Fatalf("manifest stored (201) but its file = %d: GETs hand out a URL to a missing file", got)
		}
	case http.StatusBadRequest:
		if !strings.Contains(body, "hasn't been uploaded") {
			t.Fatalf("manifest refused for another reason: %s", body)
		}
	default:
		t.Fatalf("manifest PUT = %d: %s", code, body)
	}
}
