package store

import (
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/internal/store/memory"
)

// The contract with a storage system is package connector's. These are the
// parts of it the rest of the server uses.
type (
	Backend = connector.Backend
	Tx      = connector.Tx
	Write   = connector.Write
	Meta    = connector.Meta
	Stamp   = connector.Stamp
)

var (
	ErrConflict    = connector.ErrConflict
	ErrNotFound    = connector.ErrNotFound
	ErrOrgNotFound = connector.ErrOrgNotFound
	ErrRetry       = connector.ErrRetry
	ErrNotOwner    = connector.ErrNotOwner
	ErrNotApplied  = connector.ErrNotApplied

	NotApplied = connector.NotApplied
)

// NewMemoryBackend returns an empty in-memory Backend.
func NewMemoryBackend() Backend { return memory.New() }
