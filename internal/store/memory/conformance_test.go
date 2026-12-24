package memory_test

import (
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
	"github.com/cinc-project/cinc-server-ng/internal/store/backendtest"
	"github.com/cinc-project/cinc-server-ng/internal/store/memory"
)

// TestConformance runs the connector conformance suite. It is in an external
// test package because the suite imports store, which imports memory.
func TestConformance(t *testing.T) {
	backendtest.Run(t, func(t *testing.T) store.Backend { return memory.New() })
}
