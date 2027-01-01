package sqlite

import (
	"path/filepath"
	"testing"
	"time"
)

// Closing the store while writes are queued behind a running batch finishes
// them: the loop must see the end of the queue, not take a closed channel for
// an endless supply of writes.
func TestCloseDrainsQueuedWrites(t *testing.T) {
	b, err := Open(filepath.Join(t.TempDir(), "x.db"), WithGroupCommit())
	if err != nil {
		t.Fatal(err)
	}
	running, release := make(chan struct{}), make(chan struct{})
	const queued = 5
	results := make(chan error, queued+1)
	go func() {
		results <- b.cw.submit("put", func(*Backend) error {
			close(running)
			<-release
			return nil
		})
	}()
	<-running
	for range queued {
		go func() { results <- b.cw.submit("put", func(*Backend) error { return nil }) }()
	}
	for len(b.cw.ch) < queued {
		time.Sleep(time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() { closed <- b.Close() }()
	for { // until the queue is closed behind the running batch
		b.cw.mu.RLock()
		done := b.cw.closed
		b.cw.mu.RUnlock()
		if done {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	timeout := time.After(10 * time.Second)
	for range queued + 1 {
		select {
		case err := <-results:
			if err != nil {
				t.Errorf("queued write = %v", err)
			}
		case <-timeout:
			t.Fatal("a queued write never got its result")
		}
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close = %v", err)
		}
	case <-timeout:
		t.Fatal("Close did not return")
	}
}
