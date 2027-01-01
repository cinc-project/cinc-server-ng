package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"testing"
	"time"
)

// sendTimeoutClient returns a client of srv speaking proto over one connection,
// whose socket holds little that it has not read.
func sendTimeoutClient(t *testing.T, cert testCert, proto string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(cert.leaf)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: proto == "HTTP/2.0",
		MaxConnsPerHost:   1,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := new(net.Dialer).DialContext(ctx, network, addr)
			if err == nil {
				// More than a loopback packet (64 kB): Linux sends into a smaller
				// window only when a timer runs out, some 5 times a second.
				_ = c.(*net.TCPConn).SetReadBuffer(256 << 10)
			}
			return c, err
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// A client that reads nothing is cut off, whatever the response is sent over,
// and one that reads slowly gets all of it, however long that takes.
func TestSendTimeout(t *testing.T) {
	const timeout = time.Second                             // a busy machine must get 16 kB across in it
	file := bytes.Repeat([]byte("0123456789abcdef"), 1<<20) // 16 MB, past every buffer between
	checksum := md5hex(string(file))
	for _, tc := range []struct {
		name, proto string
		tls         bool
	}{{"http", "HTTP/1.1", false}, {"https", "HTTP/1.1", true}, {"h2", "HTTP/2.0", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cert := writeTestCert(t, t.TempDir(), "a")
			opts := Options{Orgs: []string{"acme"}, DisableAuth: true, SendTimeout: timeout}
			if tc.tls {
				opts.TLSCertFile, opts.TLSKeyFile = cert.certFile, cert.keyFile
			}
			srv := startServer(t, opts)
			org, _, err := srv.Store().Org("acme")
			if err != nil {
				t.Fatal(err)
			}
			if err := org.PutBlob(checksum, file); err != nil {
				t.Fatal(err)
			}
			get := func(c *http.Client, path string) *http.Response {
				t.Helper()
				resp, err := c.Get(srv.URL() + path)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != http.StatusOK || resp.Proto != tc.proto {
					t.Fatalf("GET %s = %d over %s, want 200 over %s", path, resp.StatusCode, resp.Proto, tc.proto)
				}
				return resp
			}
			filePath := "/organizations/acme/file_store/" + checksum

			t.Run("slow", func(t *testing.T) {
				t.Parallel()
				c := sendTimeoutClient(t, cert, tc.proto)
				resp := get(c, filePath)
				defer resp.Body.Close()
				var got bytes.Buffer
				start := time.Now()
				for got.Len() < len(file) {
					if _, err := io.CopyN(&got, resp.Body, int64(min(256<<10, len(file)-got.Len()))); err != nil {
						t.Fatalf("cut off after %d bytes and %v: %v", got.Len(), time.Since(start), err)
					}
					time.Sleep(40 * time.Millisecond)
				}
				if !bytes.Equal(got.Bytes(), file) {
					t.Error("the file arrived changed")
				}
				if d := time.Since(start); d < 2*timeout {
					t.Errorf("read in %v, too fast to show anything", d)
				}
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					t.Fatal(err)
				}

				// The connection outlives an idle time longer than the timeout.
				time.Sleep(2 * timeout)
				reused := false
				req, _ := http.NewRequest("GET", srv.URL()+"/organizations/acme/nodes", nil)
				req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
					GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
				next, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				next.Body.Close()
				if next.StatusCode != http.StatusOK || !reused {
					t.Errorf("next request = %d, on the same connection: %v", next.StatusCode, reused)
				}
			})
			t.Run("stalled", func(t *testing.T) {
				t.Parallel()
				c := sendTimeoutClient(t, cert, tc.proto)
				// Longer each time, for a machine too busy to have got anywhere.
				for wait := 4 * timeout; wait < time.Minute; wait *= 2 {
					resp := get(c, filePath)
					time.Sleep(wait)
					n, err := io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if err != nil && n < int64(len(file)) {
						if tc.proto == "HTTP/2.0" {
							get(c, "/organizations/acme/nodes").Body.Close() // only the stream was
						}
						return
					}
				}
				t.Error("a client that read nothing was never cut off")
			})
		})
	}
}

// Between its writes a handler may take as long as it needs.
func TestSendTimeoutSparesSlowHandler(t *testing.T) {
	const timeout = 100 * time.Millisecond
	s := &Server{opts: Options{SendTimeout: timeout}}
	srv := httptest.NewUnstartedServer(s.boundStreams(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 50<<10))
		time.Sleep(4 * timeout)
		_, _ = w.Write(make([]byte, 50<<10))
	})))
	srv.EnableHTTP2 = true
	srv.Listener = sendTimeoutListener{srv.Listener, timeout}
	srv.StartTLS()
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, resp.Body); n != 100<<10 || err != nil || resp.ProtoMajor != 2 {
		t.Errorf("read %d bytes over %s, %v; want all", n, resp.Proto, err)
	}
}

// scriptedConn takes as many bytes of each write as it is told, and then runs
// into the deadline if that is not all.
type scriptedConn struct {
	net.Conn
	takes    []int
	got      []byte
	deadline time.Time
}

func (c *scriptedConn) SetWriteDeadline(t time.Time) error { c.deadline = t; return nil }

func (c *scriptedConn) Write(p []byte) (int, error) {
	n := 0
	if len(c.takes) > 0 {
		n, c.takes = min(c.takes[0], len(p)), c.takes[1:]
	}
	c.got = append(c.got, p[:n]...)
	if n < len(p) {
		return n, os.ErrDeadlineExceeded
	}
	return n, nil
}

func TestSendTimeoutConnWrite(t *testing.T) {
	for _, tc := range []struct {
		name  string
		takes []int
		until time.Duration // the user's own deadline, from now
		want  int
	}{
		{"at once", []int{10}, 0, 10},
		{"a little in each stretch", []int{3, 1, 2, 4}, 0, 10},
		{"room found only on trying again", []int{3, 0, 1, 0, 6}, 0, 10},
		{"nothing for a whole stretch", []int{3, 0, 0, 7}, 0, 3},
		{"past the user's deadline", []int{3, 7}, -time.Second, 3},
	} {
		inner := &scriptedConn{takes: tc.takes}
		c := &sendTimeoutConn{Conn: inner, timeout: time.Minute, resumes: true}
		var until time.Time
		if tc.until != 0 {
			until = time.Now().Add(tc.until)
			_ = c.SetWriteDeadline(until)
		}
		n, err := c.Write([]byte("0123456789"))
		if n != tc.want || string(inner.got) != "0123456789"[:tc.want] || (err == nil) != (n == 10) {
			t.Errorf("%s: wrote %d (%q), %v; want %d", tc.name, n, inner.got, err, tc.want)
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: error = %v", tc.name, err)
		}
		if !inner.deadline.Equal(until) {
			t.Errorf("%s: leaves the deadline at %v, want %v", tc.name, inner.deadline, until)
		}
	}
}

// Where a write cannot be resumed, as on Windows, a large one goes out in
// chunks, each with the whole of the timeout, and ends at the first that fails.
func TestSendTimeoutConnWriteUnresumed(t *testing.T) {
	const chunk = streamChunk
	for _, tc := range []struct {
		name  string
		takes []int
		want  int
	}{
		{"every chunk taken", []int{chunk, chunk, 10}, 2*chunk + 10},
		{"a chunk not taken in time", []int{chunk, 5, chunk, 10}, chunk + 5},
	} {
		inner := &scriptedConn{takes: tc.takes}
		c := &sendTimeoutConn{Conn: inner, timeout: time.Minute}
		n, err := c.Write(make([]byte, 2*chunk+10))
		if n != tc.want || len(inner.got) != n || (err == nil) != (n == 2*chunk+10) {
			t.Errorf("%s: wrote %d (%d passed on), %v; want %d", tc.name, n, len(inner.got), err, tc.want)
		}
	}
}

func TestSendTimeoutDefault(t *testing.T) {
	o := Options{}
	o.withDefaults()
	if o.SendTimeout != DefaultSendTimeout || DefaultSendTimeout < time.Minute {
		t.Errorf("default SendTimeout = %v, want a generous positive default", o.SendTimeout)
	}
	// A negative one leaves connections and responses alone.
	srv := startServer(t, Options{SendTimeout: -1})
	if _, ok := srv.listener.(sendTimeoutListener); ok {
		t.Error("a negative SendTimeout does not disable it")
	}
}
