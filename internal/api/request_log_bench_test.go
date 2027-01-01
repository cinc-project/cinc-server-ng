package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// BenchmarkInstrument is what measuring a request, and being ready to log it,
// costs every request that succeeds.
func BenchmarkInstrument(b *testing.B) {
	a := New(store.New())
	h := a.Instrument(a.Handler())
	r := httptest.NewRequest("GET", LivePath, nil)
	b.ReportAllocs()
	for b.Loop() {
		h.ServeHTTP(discardWriter{http.Header{}}, r)
	}
}
