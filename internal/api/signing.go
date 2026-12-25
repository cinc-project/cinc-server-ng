package api

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// Which version of the signing protocol each client and user signs with, so an
// operator can tell who still uses SHA-1 (versions 1.0 and 1.1, and Cinc
// Client's default) before refusing it (server.Options.MinSignVersion).
//
// It is kept in memory only: writing it down would make a store write of every
// read. So it covers the time since the server started, and the list names the
// actors not heard from since, which may still use SHA-1.

// SigningVersions are the versions of the signing protocol the server accepts,
// oldest first.
var SigningVersions = []string{"1.0", "1.1", "1.3"}

// signingSHA256 is the first version that signs with SHA-256.
const signingSHA256 = "1.3"

// signingLog is what each actor last signed with. It holds an entry per client
// and per org member that has signed, and drops it with the client or the
// membership.
type signingLog struct {
	since time.Time
	mu    sync.RWMutex
	// orgs is org -> actor -> entry. A user has one in each of its orgs, for
	// its requests to that org alone: what it does elsewhere is not theirs to
	// know.
	orgs map[string]map[signer]*signingEntry
}

type signer struct {
	name   string
	client bool
}

// signingEntry is written on every request its actor signs, and so without
// the log's lock. Its fields are independent: a reader may see one request's
// version with another's time.
type signingEntry struct {
	version atomic.Pointer[string]
	last    atomic.Int64 // Unix seconds
	sha1    atomic.Int64 // Unix seconds, or 0 for never
}

func newSigningLog(since time.Time) *signingLog {
	return &signingLog{since: since, orgs: map[string]map[signer]*signingEntry{}}
}

func (l *signingLog) entry(org string, who signer) *signingEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.orgs[org][who]
}

// add returns the actor's entry, made if there is none.
func (l *signingLog) add(org string, who signer) *signingEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.orgs[org] == nil {
		l.orgs[org] = map[signer]*signingEntry{}
	}
	e := l.orgs[org][who]
	if e == nil {
		e = &signingEntry{}
		l.orgs[org][who] = e
	}
	return e
}

func (e *signingEntry) record(version string, at time.Time) {
	e.last.Store(at.Unix())
	if version < signingSHA256 {
		e.sha1.Store(at.Unix())
	}
	e.version.Store(&version)
}

// observe is a store.Watch observer. It forgets a client that is deleted and a
// user that leaves, so that nothing is said of a new one by the name, and
// everything about an org that is reset, as a dropped one is.
func (l *signingLog) observe(ev store.Event) {
	if ev.Org == "" || !ev.Reset && (!ev.Deleted || ev.Collection != "clients" && ev.Collection != assocColl) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Reset {
		delete(l.orgs, ev.Org)
		return
	}
	delete(l.orgs[ev.Org], signer{ev.Key, ev.Collection == "clients"})
}

// RecordSigning notes that actor signed a request with the given version of
// the protocol. org is the one the request names, "" for none. Call it only
// once the signature has verified: until then anyone may claim to be the
// actor. A request the web UI signed for a user is counted, but says nothing
// about how that user signs.
func (a *API) RecordSigning(org string, actor Actor, version string) {
	a.stats.signed.With(version).Inc()
	if org == "" || actor.ViaWebUI {
		return
	}
	who := signer{actor.Name, actor.IsClient}
	e := a.signing.entry(org, who)
	if e == nil {
		// A client was found in the org to verify it, but a user may name any
		// org, one that does not exist included. Only a member gets an entry,
		// or anyone with an account could fill the memory.
		if !actor.IsClient && !a.isMember(org, actor.Name) {
			return
		}
		e = a.signing.add(org, who)
	}
	e.record(version, a.now())
}

// isMember reports whether the user is associated with the org. If the store
// cannot say, it is taken not to be: this only decides what is listed.
func (a *API) isMember(org, user string) bool {
	o, ok, err := a.store.Org(org)
	if err != nil || !ok {
		return false
	}
	_, ok, err = o.View(assocColl, user)
	return err == nil && ok
}

// signingView is one actor in the list. All but the name are left out for an
// actor not heard from since the server started.
type signingView struct {
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	LastSigned string `json:"last_signed,omitempty"`
	LastSHA1   string `json:"last_sha1,omitempty"`
}

func (l *signingLog) view(org string, who signer) signingView {
	v := signingView{Name: who.name}
	e := l.entry(org, who)
	if e == nil {
		return v
	}
	version := e.version.Load()
	if version == nil {
		return v // its first request is being recorded
	}
	stamp := func(sec int64) string { return time.Unix(sec, 0).UTC().Format(time.RFC3339) }
	v.Version, v.LastSigned = *version, stamp(e.last.Load())
	if sec := e.sha1.Load(); sec != 0 {
		v.LastSHA1 = stamp(sec)
	}
	return v
}

func (a *API) registerSigningRoutes(mux *recordingMux) {
	mux.HandleFunc("GET /organizations/{org}/_cinc/signing", a.listSigning)
}

// listSigning answers with every client of the org and every user in it, and
// how each last signed. Chef has no such route: like /_cinc/server_admins it is
// cinc-server-ng's own.
func (a *API) listSigning(w http.ResponseWriter, r *http.Request) {
	org := a.org(w, r)
	if org == nil {
		return
	}
	out := struct {
		Since   string        `json:"since"`
		Clients []signingView `json:"clients"`
		Users   []signingView `json:"users"`
	}{a.signing.since.UTC().Format(time.RFC3339), []signingView{}, []signingView{}}
	for _, c := range []struct {
		coll   string
		client bool
		into   *[]signingView
	}{{"clients", true, &out.Clients}, {assocColl, false, &out.Users}} {
		names, err := org.Keys(c.coll)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, name := range names {
			*c.into = append(*c.into, a.signing.view(org.Name(), signer{name, c.client}))
		}
	}
	writeJSON(w, http.StatusOK, out)
}
