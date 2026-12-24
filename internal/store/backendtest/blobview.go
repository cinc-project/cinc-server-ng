package backendtest

import (
	"sync"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

func viewBlob(t *testing.T, s *store.Store, org, sum string) ([]byte, func(), bool) {
	t.Helper()
	data, release, ok, err := view(s, org, sum)
	if err != nil {
		t.Fatalf("BlobView(%q, %q): %v", org, sum, err)
	}
	if release == nil {
		t.Fatalf("BlobView(%q, %q) returned a nil release", org, sum)
	}
	return data, release, ok
}

func org(s *store.Store, name string) *store.Org {
	o, ok, err := s.Org(name)
	if err != nil || !ok {
		panic("no org " + name)
	}
	return o
}

func view(s *store.Store, name, sum string) ([]byte, func(), bool, error) {
	return org(s, name).BlobView(sum)
}

func sameArray(a, b []byte) bool {
	return len(a) > 0 && len(b) > 0 && &a[0] == &b[0]
}

// testBlobViewShared pins that concurrent views of one blob share a single
// copy, so N downloads of a large file hold it in memory once, not N times.
func testBlobViewShared(t *testing.T, s *store.Store) {
	if _, release, ok := viewBlob(t, s, "acme", "big"); ok {
		t.Fatal("BlobView of a missing blob reported ok")
	} else {
		release()
	}
	if err := org(s, "acme").PutBlob("big", []byte("file content")); err != nil {
		t.Fatal(err)
	}

	const n = 8
	views := make([][]byte, n)
	releases := make([]func(), n)
	first, firstRelease, ok := viewBlob(t, s, "acme", "big")
	if !ok || string(first) != "file content" {
		t.Fatalf("ViewBlob = %q, ok=%v", first, ok)
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, release, _, err := view(s, "acme", "big")
			if err != nil {
				t.Error(err)
				return
			}
			views[i], releases[i] = data, release
		}()
	}
	wg.Wait()
	for i, data := range views {
		if string(data) != "file content" {
			t.Fatalf("view %d = %q", i, data)
		}
		if !sameArray(first, data) {
			t.Errorf("view %d holds its own copy of the blob; want one shared copy", i)
		}
	}
	for _, release := range releases {
		if release != nil {
			release()
		}
	}
	firstRelease()
}

// testBlobViewColdStart pins that views racing to read a blob nobody holds
// yet still end up with one copy between them.
func testBlobViewColdStart(t *testing.T, s *store.Store) {
	if err := org(s, "acme").PutBlob("cold", []byte("file content")); err != nil {
		t.Fatal(err)
	}
	const n = 8
	views := make([][]byte, n)
	releases := make([]func(), n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			data, release, _, err := view(s, "acme", "cold")
			if err != nil {
				t.Error(err)
				return
			}
			views[i], releases[i] = data, release
		}()
	}
	close(start)
	wg.Wait()
	for i, data := range views {
		if string(data) != "file content" {
			t.Fatalf("view %d = %q", i, data)
		}
		if !sameArray(views[0], data) {
			t.Errorf("view %d holds its own copy of the blob; want one shared copy", i)
		}
	}
	for _, release := range releases {
		if release != nil {
			release()
		}
	}
}

// testBlobViewFollowsWrites pins that a view held across a write does not
// keep serving what the write replaced: a later view sees the overwrite, the
// delete, or the dropped organization, while the held view keeps its bytes.
func testBlobViewFollowsWrites(t *testing.T, s *store.Store) {
	if err := org(s, "acme").PutBlob("c", []byte("one")); err != nil {
		t.Fatal(err)
	}
	held, release, _ := viewBlob(t, s, "acme", "c")
	defer release()

	if err := org(s, "acme").PutBlob("c", []byte("two")); err != nil {
		t.Fatal(err)
	}
	// Held across the write below, so a shared read of "two" is live when it is
	// overwritten.
	two, releaseTwo, ok := viewBlob(t, s, "acme", "c")
	defer releaseTwo()
	if !ok || string(two) != "two" {
		t.Fatalf("view after overwrite = %q, ok=%v; want \"two\"", two, ok)
	}

	if err := org(s, "acme").PutBlob("c", []byte("three")); err != nil {
		t.Fatal(err)
	}
	if got, rel, ok := viewBlob(t, s, "acme", "c"); !ok || string(got) != "three" {
		t.Fatalf("view after a second overwrite = %q, ok=%v; want \"three\"", got, ok)
	} else {
		rel()
	}

	held2, release2, _ := viewBlob(t, s, "acme", "c")
	defer release2()
	if err := org(s, "acme").DeleteBlob("c"); err != nil {
		t.Fatal(err)
	}
	if _, rel, ok := viewBlob(t, s, "acme", "c"); ok {
		t.Fatal("view after DeleteBlob reported ok")
	} else {
		rel()
	}

	if err := org(s, "acme").PutBlob("d", []byte("four")); err != nil {
		t.Fatal(err)
	}
	held3, release3, _ := viewBlob(t, s, "acme", "d")
	defer release3()
	if _, err := s.DeleteOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOrg("acme"); err != nil {
		t.Fatal(err)
	}
	if _, rel, ok := viewBlob(t, s, "acme", "d"); ok {
		t.Fatal("view after DeleteOrg reported ok")
	} else {
		rel()
	}

	if string(held) != "one" || string(held2) != "three" || string(held3) != "four" {
		t.Fatalf("held views changed under writes: %q %q %q", held, held2, held3)
	}
}
