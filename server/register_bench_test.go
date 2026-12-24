package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/auth"
)

// Registration throughput while a fleet bootstraps: many nodes at once, each
// created by the org's validator with a key of its own, as chef-client does.
func benchRegister(b *testing.B, opts Options) {
	opts.Orgs, opts.EnforceACL = []string{"acme"}, true
	srv, err := New(opts)
	if err != nil {
		b.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		b.Fatal(err)
	}
	defer srv.Stop(b.Context())
	key, err := auth.ParsePrivateKey(srv.ValidatorKey("acme"))
	if err != nil {
		b.Fatal(err)
	}
	pub, _ := json.Marshal(benchPubPEM())
	const path = "/organizations/acme/clients"
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}}
	defer client.CloseIdleConnections()
	var n atomic.Int64
	b.SetParallelism(4)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			body := fmt.Sprintf(`{"name":"node%d","public_key":%s}`, n.Add(1), pub)
			req, err := http.NewRequest("POST", srv.URL()+path, strings.NewReader(body))
			if err != nil {
				b.Error(err)
				return
			}
			if err := auth.SignRequest(req, "acme-validator", time.Now().UTC().Format(time.RFC3339), []byte(body), key); err != nil {
				b.Error(err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				b.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				b.Errorf("register = %d", resp.StatusCode)
				return
			}
		}
	})
}

func BenchmarkRegister(b *testing.B) { benchRegister(b, Options{}) }

func BenchmarkRegisterSQLite(b *testing.B) {
	benchRegister(b, Options{Storage: "sqlite", DB: filepath.Join(b.TempDir(), "x.db")})
}

func BenchmarkRegisterSQLiteGroupCommit(b *testing.B) {
	benchRegister(b, Options{Storage: "sqlite", DB: filepath.Join(b.TempDir(), "x.db"), SQLiteGroupCommit: true})
}
