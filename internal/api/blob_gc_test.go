package api

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// A file an open sandbox told its client needs no upload is not collected when
// the last manifest referencing it goes: the client was promised it, and will
// not send it again. The sweep reclaims it once the sandbox has expired.
func TestBlobGCKeepsFilesOfOpenSandboxes(t *testing.T) {
	const artifact = "1111111111111111111111111111111111111111"
	drops := map[string]func(t *testing.T, base, x, y string) int{
		"overwrite": func(t *testing.T, base, _, y string) int {
			resp, _ := doAt(t, "2", "PUT", base+"/cookbooks/a/1.0.0", manifest("a", "1.0.0", y))
			return resp.StatusCode
		},
		"delete": func(t *testing.T, base, _, _ string) int {
			resp, _ := doAt(t, "2", "DELETE", base+"/cookbooks/a/1.0.0", "")
			return resp.StatusCode
		},
	}
	for backend, open := range sweepBackends {
		for how, drop := range drops {
			for _, commit := range []bool{true, false} {
				state := "uncommitted"
				if commit {
					state = "committed"
				}
				t.Run(backend+"/"+how+"/"+state, func(t *testing.T) {
					a, base, clock := newSweepAPI(t, open(t))
					x, y := uploadBlob(t, base, "x"), uploadBlob(t, base, "y")
					if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/a/1.0.0", manifest("a", "1.0.0", x)); resp.StatusCode != 201 {
						t.Fatalf("put a = %d: %s", resp.StatusCode, b)
					}
					id := openSandbox(t, base, x, y)
					if commit {
						if got := commitStatus(t, base, id); got != 200 {
							t.Fatalf("commit = %d", got)
						}
					}
					if got := drop(t, base, x, y); got != 200 {
						t.Fatalf("%s a = %d", how, got)
					}
					if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/b/1.0.0", manifest("b", "1.0.0", x)); resp.StatusCode != 201 {
						t.Fatalf("put b with a file its sandbox said needs no upload = %d: %s", resp.StatusCode, b)
					}

					// The same again, with nothing coming to use the file.
					if resp, _ := doAt(t, "2", "DELETE", base+"/cookbooks/b/1.0.0", ""); resp.StatusCode != 200 {
						t.Fatalf("delete b = %d", resp.StatusCode)
					}
					if got := fileStatus(t, base, x); got != 200 {
						t.Fatalf("file of an open sandbox = %d, want 200", got)
					}
					clock.advance(sandboxTTL + time.Minute)
					if err := a.SweepSandboxes(); err != nil {
						t.Fatal(err)
					}
					if got := fileStatus(t, base, x); got != 404 {
						t.Fatalf("file after its sandbox expired = %d, want 404", got)
					}
				})
			}
		}
		// A sandbox that has expired but is not swept yet protects nothing.
		t.Run(backend+"/expired", func(t *testing.T) {
			_, base, clock := newSweepAPI(t, open(t))
			x := uploadBlob(t, base, "x")
			openSandbox(t, base, x)
			body := `{"name":"a","identifier":"` + artifact + `","all_files":[{"name":"f","path":"f","checksum":"` + x + `","specificity":"default"}]}`
			if resp, b := doAt(t, "2", "PUT", base+"/cookbook_artifacts/a/"+artifact, body); resp.StatusCode != 201 {
				t.Fatalf("put artifact = %d: %s", resp.StatusCode, b)
			}
			clock.advance(sandboxTTL + time.Minute)
			if resp, _ := doAt(t, "2", "DELETE", base+"/cookbook_artifacts/a/"+artifact, ""); resp.StatusCode != 200 {
				t.Fatalf("delete artifact = %d", resp.StatusCode)
			}
			if got := fileStatus(t, base, x); got != 404 {
				t.Fatalf("file of an expired sandbox = %d, want 404", got)
			}
		})
	}
}

// An overwrite that drops no file has nothing to collect, so it must not read
// every other manifest in the org to find that out.
func TestOverwriteDroppingNoFilesScansNoManifests(t *testing.T) {
	st := store.New()
	_, base, _ := newSweepAPI(t, st)
	x, y := uploadBlob(t, base, "x"), uploadBlob(t, base, "y")
	put := func(name string, want int, sums ...string) {
		t.Helper()
		if resp, b := do(t, "PUT", base+"/cookbooks/"+name+"/1.0.0", cookbookChecksumManifest(name, "1.0.0", sums...)); resp.StatusCode != want {
			t.Fatalf("put %s = %d: %s", name, resp.StatusCode, b)
		}
	}
	for i := range 50 {
		put(fmt.Sprintf("other%d", i), 201, x)
	}
	put("web", 201, x)
	for _, sums := range [][]string{{x}, {x, y}} { // unchanged, then one added
		before := st.Counts().Reads.Load()
		put("web", 200, sums...)
		if got := st.Counts().Reads.Load() - before; got > 10 {
			t.Errorf("overwrite to %d files read %d documents, want no scan of the other 50 manifests", len(sums), got)
		}
	}
	// Baseline: dropping a file still collects it.
	put("web", 200, x)
	if got := fileStatus(t, base, y); got != 404 {
		t.Fatalf("dropped file = %d, want 404", got)
	}
}

// bodyCounter counts the document bodies Range hands out.
type bodyCounter struct {
	store.Backend
	bodies atomic.Int64
}

func (b *bodyCounter) Range(ctx context.Context, org, coll string, fn func(string, []byte) bool) error {
	return b.Backend.Range(ctx, org, coll, func(k string, raw []byte) bool {
		b.bodies.Add(1)
		return fn(k, raw)
	})
}

// Listing one cookbook's versions, and asking whether a cookbook has any, need
// only the keys: on SQLite reading the bodies too costs a copy of each manifest.
func TestCookbookVersionLookupsReadNoManifests(t *testing.T) {
	be := &bodyCounter{Backend: store.NewMemoryBackend()}
	st := store.NewWithBackend(be)
	_, base, _ := newSweepAPI(t, st)
	x := uploadBlob(t, base, "x")
	for _, v := range []string{"1.0.0", "1.10.0", "1.9.0"} {
		if resp, b := doAt(t, "2", "PUT", base+"/cookbooks/web/"+v, manifest("web", v, x)); resp.StatusCode != 201 {
			t.Fatalf("put %s = %d: %s", v, resp.StatusCode, b)
		}
	}
	org, _, err := st.Org("acme")
	if err != nil {
		t.Fatal(err)
	}
	be.bodies.Store(0)
	vers, err := cookbookVersionsFor(org, "web")
	if err != nil || !slices.Equal(vers, []string{"1.10.0", "1.9.0", "1.0.0"}) {
		t.Fatalf("versions = %v, %v", vers, err)
	}
	for name, want := range map[string]bool{"web": true, "we": false, "webs": false} {
		if got, err := hasVersion(org, "cookbooks", name); err != nil || got != want {
			t.Errorf("hasVersion(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
	if got := be.bodies.Load(); got != 0 {
		t.Errorf("read %d manifests, want 0", got)
	}
}
