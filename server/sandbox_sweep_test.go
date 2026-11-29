package server

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// The running server reclaims a file whose sandbox expired without any
// manifest referencing it, without a request asking it to.
func TestServerSweepsExpiredSandboxes(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	srv := startServer(t, Options{
		Orgs:              []string{"acme"},
		EnforceACL:        true,
		Now:               clock,
		sandboxSweepEvery: 10 * time.Millisecond,
	})
	base := srv.URL() + "/organizations/acme"

	content := "never referenced"
	sum := md5Hex(content)
	sb := adminSandbox(t, srv, base, sum)
	req, _ := http.NewRequest("PUT", sb.Checksums[sum].URL, strings.NewReader(content))
	if code, raw := doJSON(t, req); code != http.StatusOK {
		t.Fatalf("upload = %d: %s", code, raw)
	}
	org, _, _ := srv.store.Org("acme")

	// Baseline: an open sandbox keeps its file through many sweeps.
	time.Sleep(50 * time.Millisecond)
	if ok, _ := org.HasBlob(sum); !ok {
		t.Fatal("file of an open sandbox was swept")
	}

	mu.Lock()
	now = now.Add(3 * time.Hour)
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if ok, _ := org.HasBlob(sum); !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("file of an expired sandbox was never swept")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
