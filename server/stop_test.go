package server

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// syncBuffer is a log the server writes from its own goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// A listener that fails leaves a process that serves nothing. It has to say
// so, and tell its caller.
func TestListenerFailureIsReported(t *testing.T) {
	var log syncBuffer
	s, err := New(Options{Logger: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	_ = s.listener.Close()
	select {
	case err := <-s.Failed():
		if err == nil {
			t.Error("Failed delivered no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the failure was not delivered")
	}
	if !strings.Contains(log.String(), "stopped serving") {
		t.Errorf("log = %q, want the failure", log.String())
	}
	stopServer(t, s)
}

func TestStopIsNotAFailure(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	stopServer(t, s)
	select {
	case err := <-s.Failed():
		t.Fatalf("Stop was reported as a failure: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
}

// slowSweep holds the sandbox sweep in the store.
type slowSweep struct {
	store.Backend
	in, out chan struct{}
}

func (s *slowSweep) Range(ctx context.Context, org, coll string, fn func(string, []byte) bool) error {
	if coll == "sandboxes" {
		select {
		case s.in <- struct{}{}:
			<-s.out
		default:
		}
	}
	return s.Backend.Range(ctx, org, coll, fn)
}

// Stop keeps its deadline whatever the sweep is waiting for.
func TestStopDoesNotOutwaitASweep(t *testing.T) {
	b := &slowSweep{Backend: store.NewMemoryBackend(), in: make(chan struct{}), out: make(chan struct{})}
	s, err := New(Options{Backend: b, sandboxSweepEvery: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	<-b.in
	defer close(b.out)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Stop(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Stop hid that its deadline passed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop waited for the sweep past its deadline")
	}
}
