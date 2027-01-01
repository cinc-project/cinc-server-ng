package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"
)

// A response has no limit on how long it may take, since a cookbook file can be
// hundreds of megabytes over a slow link. But a client that stops reading must
// not keep it in memory, with its connection and goroutine, for good. It is
// therefore cut off once it has taken nothing at all for Options.SendTimeout.
//
// For HTTP/1 that is judged where the bytes leave, in the listener's
// connections: under TLS, under net/http's own buffers, and whatever wraps a
// handler's ResponseWriter. HTTP/2 needs more, because a client can stop one
// response with flow control while it keeps the connection going.

// sendTimeoutListener has the connections it accepts give up on a client that
// takes nothing for timeout.
type sendTimeoutListener struct {
	net.Listener
	timeout time.Duration
}

func (l sendTimeoutListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// A write on Windows is cancelled in the kernel, and how much of it had been
	// sent by then is not certain, so it cannot be resumed.
	return &sendTimeoutConn{Conn: c, timeout: l.timeout, resumes: runtime.GOOS != "windows"}, nil
}

type sendTimeoutConn struct {
	net.Conn
	timeout time.Duration
	resumes bool // whether a write that ran out of time can be taken up again
	mu      sync.Mutex
	until   time.Time // the write deadline its user set, which stands too
}

func (c *sendTimeoutConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *sendTimeoutConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.until = t
	return c.Conn.SetWriteDeadline(t)
}

// CloseWrite is there for net/http, which ends a connection with it so that the
// client gets to read the last response.
func (c *sendTimeoutConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// allow gives the next write d, or less if the user's deadline is sooner.
func (c *sendTimeoutConn) allow(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := time.Now().Add(d)
	if !c.until.IsZero() && c.until.Before(t) {
		t = c.until
	}
	_ = c.Conn.SetWriteDeadline(t) // if it fails, so does the write
}

// restore puts the user's deadline back. One left over from Write, passing while
// the connection is idle, would fail the next response.
func (c *sendTimeoutConn) restore() {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.Conn.SetWriteDeadline(c.until)
}

// mayResume reports whether err ended a write only because this connection gave
// it no longer.
func (c *sendTimeoutConn) mayResume(err error) bool {
	if !errors.Is(err, os.ErrDeadlineExceeded) || !c.resumes {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.until.IsZero() || time.Now().Before(c.until)
}

// Write writes p in as many stretches of timeout as it takes, as long as the
// client takes some of it in each.
func (c *sendTimeoutConn) Write(p []byte) (n int, err error) {
	defer c.restore()
	// net/http may pass a whole cookbook file at once. Where the write cannot be
	// resumed, a client must take each chunk of it in time, not all of it.
	for !c.resumes && len(p)-n > streamChunk {
		c.allow(c.timeout)
		m, err := c.Conn.Write(p[n : n+streamChunk])
		n += m
		if err != nil {
			return n, err
		}
	}
	for {
		c.allow(c.timeout)
		m, err := c.Conn.Write(p[n:])
		n += m
		if !c.mayResume(err) {
			return n, err
		}
		if m > 0 {
			continue
		}
		// Nothing more fitted in the socket's buffer, or so it seems: the kernel
		// reports room only once a good part of it is free, which a slow client
		// may take longer than timeout to do. Trying again finds any at all.
		c.allow(time.Second)
		m, err = c.Conn.Write(p[n:])
		n += m
		if m == 0 || !c.mayResume(err) {
			return n, err
		}
	}
}

// streamChunk is how much of a response a client must take within
// Options.SendTimeout where it is not enough to take any: 1 kbit/s, by default.
const streamChunk = 16 << 10

// boundStreams gives each chunk of an HTTP/2 response Options.SendTimeout to be
// taken. The deadline is the stream's own, and resets only that.
func (s *Server) boundStreams(next http.Handler) http.Handler {
	timeout := s.opts.SendTimeout
	if timeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor < 2 {
			next.ServeHTTP(w, r)
			return
		}
		sw := &streamWriter{ResponseWriter: w, rc: http.NewResponseController(w), timeout: timeout}
		next.ServeHTTP(sw, r)
		// For what is still buffered. The stream ends with it, and the deadline
		// with the stream.
		sw.allow()
	})
}

type streamWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
}

func (w *streamWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *streamWriter) allow() { _ = w.rc.SetWriteDeadline(time.Now().Add(w.timeout)) }

func (w *streamWriter) Write(p []byte) (n int, err error) {
	// It would reset the stream of a handler that takes long between writes.
	defer func() { _ = w.rc.SetWriteDeadline(time.Time{}) }()
	for {
		w.allow()
		m, err := w.ResponseWriter.Write(p[n:min(len(p), n+streamChunk)])
		n += m
		if err != nil || n == len(p) {
			return n, err
		}
		if m == 0 {
			return n, io.ErrShortWrite
		}
	}
}
