package api

import (
	"encoding/json"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// sandboxTTL is how long a sandbox, committed or not, keeps the files it
// announced. A file reaches the store only through the upload grant a sandbox
// hands out, so once every sandbox naming a file has expired and no cookbook or
// artifact manifest references it, nothing can use it and SweepSandboxes
// deletes it. It outlasts the upload grant (fileStoreGrantTTL), so a file
// cannot be uploaded after its sandbox stopped protecting it, and leaves the
// client time to commit and PUT the manifest. Committing restarts it.
//
// erchef keeps an uncommitted sandbox, and the files uploaded for it, forever,
// and keeps a committed checksum until a cookbook or artifact that referenced
// it is deleted; bookshelf reaps only uploads that never completed. With the
// memory backend that would let one org member hold any amount of the server's
// memory with files nothing uses, so these expire.
const sandboxTTL = 2 * fileStoreGrantTTL

// storedSandbox is the stored form of a sandbox, as createSandbox and
// commitSandbox write it.
type storedSandbox struct {
	Checksums   []string `json:"checksums"`
	IsCompleted bool     `json:"is_completed"`
	CreateTime  string   `json:"create_time"`
	CommitTime  string   `json:"commit_time"`
}

// expired reports whether the sandbox stopped protecting its files by now. A
// sandbox with no readable timestamp (one committed by a version that did not
// keep it) has expired.
func (s storedSandbox) expired(now time.Time) bool {
	stamp := s.CommitTime
	if stamp == "" {
		stamp = s.CreateTime
	}
	t, err := time.Parse(time.RFC3339, stamp)
	return err != nil || !now.Before(t.Add(sandboxTTL))
}

// SweepSandboxes removes every org's expired sandboxes and the files they
// announced that no manifest references and no open sandbox still names. The
// server runs it periodically; a library user serving the API directly calls
// it on a schedule of their own.
func (a *API) SweepSandboxes() error {
	names, err := a.store.ListOrgs()
	if err != nil {
		return err
	}
	now := a.now()
	for _, name := range names {
		org, ok, err := a.store.Org(name)
		if err != nil {
			return err
		}
		if !ok {
			continue // deleted since it was listed
		}
		if err := a.sweepSandboxes(org, now); err != nil {
			return err
		}
	}
	return nil
}

// sweepSandboxes holds org's blob-reference lock exclusively from reading the
// sandboxes through the deletes, so no sandbox, commit or manifest that comes
// to depend on a file can land in between (see blobRefLocks).
func (a *API) sweepSandboxes(org *store.Org, now time.Time) error {
	l := a.blobRefs.org(org.Name())
	l.Lock()
	defer l.Unlock()
	var expired []string
	candidates := map[string]bool{}
	open := map[string]bool{}
	if err := eachSandbox(org, func(id string, sb storedSandbox) {
		into := open
		if sb.expired(now) {
			expired = append(expired, id)
			into = candidates
		}
		for _, sum := range sb.Checksums {
			into[sum] = true
		}
	}); err != nil {
		return err
	}
	if len(expired) == 0 {
		return nil
	}
	var orphans []string
	for sum := range candidates {
		if !open[sum] {
			orphans = append(orphans, sum)
		}
	}
	// Files first: a sweep that fails part way leaves the sandboxes, and the
	// next one finishes the job.
	if err := collectOrphanedBlobs(org, orphans); err != nil {
		return err
	}
	for _, id := range expired {
		if _, _, err := org.Delete("sandboxes", id); err != nil {
			return err
		}
	}
	return nil
}

// openSandboxChecksums returns every checksum an unexpired sandbox of org names.
func openSandboxChecksums(org *store.Org, now time.Time) (map[string]bool, error) {
	open := map[string]bool{}
	err := eachSandbox(org, func(_ string, sb storedSandbox) {
		if sb.expired(now) {
			return
		}
		for _, sum := range sb.Checksums {
			open[sum] = true
		}
	})
	return open, err
}

// eachSandbox calls fn for every sandbox stored in org. One that cannot be read
// is passed with no timestamp, so it counts as expired.
func eachSandbox(org *store.Org, fn func(id string, sb storedSandbox)) error {
	return org.Range("sandboxes", func(id string, raw []byte) bool {
		var sb storedSandbox
		_ = json.Unmarshal(raw, &sb)
		fn(id, sb)
		return true
	})
}

// testHookBlobGC, when set, runs inside a blob GC after it has found which
// checksums are still referenced and before it deletes the rest.
var testHookBlobGC func()
