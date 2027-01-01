package server

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/api"
	"github.com/cinc-project/cinc-server-ng/internal/metrics"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// The states of a Runner, besides stateSuspended.
const (
	stateStarting = "starting"
	// stateStandby is waiting for another server to give up the store.
	stateStandby  = "standby"
	stateDraining = "draining"
	stateServing  = "serving"
)

// WaitForever is a RunnerOptions.StorageWait without end.
const WaitForever time.Duration = -1

// RunnerOptions configures a Runner.
type RunnerOptions struct {
	// StorageWait is how long to go on trying to open a store at first that
	// another server owns or that cannot be reached: WaitForever, for a standby,
	// or zero not to wait. Once the store has been open, a Runner that loses it
	// waits for it forever.
	StorageWait time.Duration
	// Ready is called with each server that has opened the store, before it gets
	// any requests. An error stops the Runner.
	Ready func(*Server) error
	// Serving is called with each of those once it does get requests.
	Serving func(*Server)
}

// Runner keeps a Server running. It binds the address before it opens the store
// and answers 503 until the store is open, because Chef clients retry a 503 for
// minutes but a refused connection only for seconds. If another process takes
// the store over, it drops everything it derived from the store, waits for it
// to be free, and starts again from the beginning, without exiting: that is as
// safe as a restart, and does not run into a supervisor's restart limits.
type Runner struct {
	opts    Options
	run     RunnerOptions
	certs   *certLoader
	httpSrv *http.Server
	url     string

	cur      atomic.Pointer[Server] // nil while not serving
	state    atomic.Value           // string, while not serving
	draining atomic.Bool
	losses   atomic.Int64
	stats    *metrics.Registry // what /_stats has to say while not serving
	waiting  http.Handler      // notServing, with a server's limits on bodies and its log

	ctx     context.Context // ends with Stop
	cancel  context.CancelFunc
	stopped chan struct{} // closed when the loop has ended
	failed  chan error

	mu     sync.Mutex
	last   *Server // the one the loop left for Stop to close
	stopIt sync.Once
}

// NewRunner checks opts and returns a Runner for them.
func NewRunner(opts Options, run RunnerOptions) (*Runner, error) {
	opts.withDefaults()
	certs, err := opts.loadCerts()
	if err != nil {
		return nil, err
	}
	opts.certs = certs
	// Generated here, or every server would have another one.
	if opts.StatsPassword == "" {
		if opts.StatsPassword, err = generateStatsPassword(); err != nil {
			return nil, err
		}
	}
	// A mistake in the options is not worth binding a port for.
	if opts.Backend == nil {
		if _, _, err := opts.storage(); err != nil {
			return nil, err
		}
	}
	r := &Runner{opts: opts, run: run, certs: certs, stopped: make(chan struct{}), failed: make(chan error, 2)}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.opts.ctx = r.ctx
	r.state.Store(stateStarting)
	r.stats = metrics.NewRegistry()
	r.measure(r.stats)
	requests := &api.RequestLog{Logger: r.opts.Logger, Access: r.opts.AccessLog}
	r.waiting = (&Server{opts: r.opts}).limitBody(requests.Wrap(http.HandlerFunc(r.notServing)))
	return r, nil
}

// measure adds the Runner's own metrics to a registry.
func (r *Runner) measure(reg *metrics.Registry) {
	reg.Gauge("cinc_server_ng_serving", "1 while requests are served, 0 while they are answered 503", func() float64 {
		if r.State() == stateServing {
			return 1
		}
		return 0
	})
	reg.CounterFunc("cinc_server_ng_store_losses_total", "Times another process took the store over from this one",
		func() float64 { return float64(r.losses.Load()) })
}

// Start binds the address and returns. The store is opened after that.
func (r *Runner) Start() error {
	var err error
	if r.httpSrv, _, r.url, err = listen(&r.opts, r.certs, r, r.failed); err != nil {
		return err
	}
	go r.loop()
	return nil
}

// ServeHTTP passes a request to the server that has the store.
func (r *Runner) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if s := r.cur.Load(); s != nil {
		s.handler.ServeHTTP(w, req)
		return
	}
	r.waiting.ServeHTTP(w, req)
}

// notServing answers a request while there is no server to pass it to.
func (r *Runner) notServing(w http.ResponseWriter, req *http.Request) {
	switch req.URL.Path {
	case api.LivePath:
		api.WriteLive(w)
	case statsPath:
		// A Server that has only its options is enough to check the password.
		if !r.opts.DisableAuth && !(&Server{opts: r.opts}).statsAuthorized(req) {
			statsUnauthorized(w)
			return
		}
		api.WriteStats(w, req, r.stats)
	default:
		api.WriteUnavailable(w, req, r.State())
	}
}

// State is "serving", or why it is not.
func (r *Runner) State() string {
	switch s := r.cur.Load(); {
	case r.draining.Load():
		return stateDraining
	case s == nil:
		return r.state.Load().(string)
	case !s.store.Held():
		return stateSuspended
	}
	return stateServing
}

func (r *Runner) loop() {
	defer close(r.stopped)
	log := r.opts.Logger
	for first := true; ; first = false {
		s, err := r.open(first)
		if err != nil {
			if r.ctx.Err() == nil {
				r.failed <- err
			}
			return
		}
		s.httpSrv, s.url = r.httpSrv, r.url
		if r.run.Ready != nil {
			if err := r.run.Ready(s); err != nil {
				_ = s.store.Close() // the error to report is Ready's
				r.failed <- err
				return
			}
		}
		if r.draining.Load() {
			s.api.Drain()
		}
		r.measure(s.api.Metrics())
		s.startSweep()
		r.cur.Store(s)
		if r.draining.Load() {
			s.api.Drain() // it began between the check above and the Store
		}
		s.prewarm()
		if r.run.Serving != nil {
			r.run.Serving(s)
		}

		select {
		case <-r.ctx.Done():
			r.mu.Lock()
			r.last = s
			r.mu.Unlock()
			return
		case <-s.store.Lost():
		}
		r.losses.Add(1)
		log.Error("lost the store: another process has taken it over; waiting to get it back")
		r.state.Store(stateStandby)
		r.cur.Store(nil)
		// Nothing derived from the store may be used again. Its requests are
		// refused by whileHeld already; closing it fails what they still do.
		ctx, cancel := context.WithTimeout(context.Background(), closeGrace)
		if err := s.stop(ctx, nil); err != nil {
			log.Warn("closing the lost store", "error", err)
		}
		cancel()
	}
}

// How long to wait between attempts to open the store, doubling from the first
// to the second.
const (
	retryFirst = 250 * time.Millisecond
	retryMax   = 5 * time.Second
)

// open makes a server, retrying while the store is owned or out of reach.
// After the first time it retries whatever the error: the configuration has
// worked before, and an outage can look like anything.
func (r *Runner) open(first bool) (*Server, error) {
	begin, pause, logged := time.Now(), retryFirst, ""
	for {
		s, err := New(r.opts)
		if err == nil {
			return s, nil
		}
		if r.ctx.Err() != nil {
			return nil, err
		}
		var owned *connector.OwnedError
		isOwned := errors.As(err, &owned)
		if isOwned {
			r.state.Store(stateStandby)
		} else {
			r.state.Store(stateStarting)
		}
		if first {
			if !isOwned && !connector.IsUnavailable(err) {
				return nil, err
			}
			if r.run.StorageWait != WaitForever && time.Since(begin)+pause > r.run.StorageWait {
				return nil, err
			}
		}
		if err.Error() != logged {
			logged = err.Error()
			r.opts.Logger.Warn("the store is not available yet; will keep trying", "error", err)
		}
		select {
		case <-r.ctx.Done():
			return nil, err
		case <-time.After(pause/2 + rand.N(pause)):
		}
		pause = min(2*pause, retryMax)
	}
}

// Failed delivers the error that ended the Runner: the store could not be
// opened at first, or the listener failed. The caller should call Stop and
// exit. Nothing is delivered for a Stop.
func (r *Runner) Failed() <-chan error { return r.failed }

// URL is the base URL, valid after Start.
func (r *Runner) URL() string { return r.url }

// ReloadTLS is Server.ReloadTLS, whether or not the store is open.
func (r *Runner) ReloadTLS() error {
	return (&Server{certs: r.certs, opts: r.opts}).ReloadTLS()
}

// Drain is Server.Drain.
func (r *Runner) Drain() {
	r.draining.Store(true)
	if s := r.cur.Load(); s != nil {
		s.api.Drain()
	}
	if r.httpSrv != nil {
		r.httpSrv.SetKeepAlivesEnabled(false)
	}
}

// Stop ends the Runner, as Server.Stop does a Server.
func (r *Runner) Stop(ctx context.Context) error {
	var err error
	r.stopIt.Do(func() { err = r.stop(ctx) })
	return err
}

func (r *Runner) stop(ctx context.Context) error {
	r.cancel()
	if r.httpSrv == nil {
		return nil // never started
	}
	select {
	case <-r.stopped:
	case <-ctx.Done():
		_ = r.httpSrv.Close() // the deadline is what to report
		return ctx.Err()
	}
	r.mu.Lock()
	s := r.last
	r.mu.Unlock()
	if s != nil {
		return s.stop(ctx, r.httpSrv)
	}
	err := r.httpSrv.Shutdown(ctx)
	if err != nil {
		_ = r.httpSrv.Close() // the deadline is what to report
	}
	return err
}
