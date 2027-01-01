//go:build unix

package sqlite

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const service, other = 990, 1000

func TestTrustedLink(t *testing.T) {
	for _, c := range []struct {
		link, dir int
		want      bool
	}{
		{0, 0, true}, {service, 0, false}, {0, service, false}, {service, service, false},
	} {
		if got := trustedLink(c.link, c.dir); got != c.want {
			t.Errorf("link of %d in directory of %d: %v, want %v", c.link, c.dir, got, c.want)
		}
	}
}

func TestTrustedFile(t *testing.T) {
	for _, c := range []struct {
		name      string
		file, dir int
		mode      fs.FileMode
		links     uint64
		change    bool
		want      bool
	}{
		{"the service's own", service, service, 0o700, 1, true, true},
		{"root's own", 0, 0, 0o755, 1, true, true},
		{"root's own, linked twice", 0, 0, 0o755, 2, true, true},
		{"the service's, in a directory of root's", service, 0, 0o755, 1, true, true},
		{"made by root beside the service's files", 0, service, 0o700, 1, false, true},
		{"root's, in the service's directory", 0, service, 0o700, 1, true, false},
		{"another user's, in the service's directory", other, service, 0o700, 1, true, false},
		{"a second name in the service's directory", 0, service, 0o700, 2, false, false},
		{"a second name in /tmp", 0, 0, 0o777 | fs.ModeSticky, 2, false, false},
	} {
		if got := trustedFile(c.file, c.dir, c.mode, c.links, c.change); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLockFileOwner(t *testing.T) {
	if uid, gid, change := lockFileOwner(0, service, 991); uid != service || gid != 991 || !change {
		t.Errorf("root on the service's database: %d %d %v", uid, gid, change)
	}
	if _, _, change := lockFileOwner(0, 0, 0); change {
		t.Error("root's own database: changed")
	}
	if _, _, change := lockFileOwner(service, service, 991); change {
		t.Error("not root: changed")
	}
}

// Files cannot be given to other users without being root, so the test says
// who owns what.
func TestResolveTrusted(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// var is the service's directory; etc and srv are root's.
	for _, d := range []string{"etc", "srv", "var"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"var/cinc.db": filepath.Join(root, "etc/passwd"), // the attack
		"var/new.db":  "../etc/nologin",                  // and one on a file that is not there
		"var/sub":     "../etc",                          // and by way of a directory
		"srv/cinc.db": "../etc/passwd",                   // an administrator's own
		"srv/dir":     filepath.Join(root, "etc"),
		"srv/planted": "../etc/passwd", // in root's directory (as /tmp is), but not root's
		"srv/loop":    "loop",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	uid := func(path string) (int, error) {
		if strings.HasPrefix(path, filepath.Join(root, "var")) || strings.HasSuffix(path, "planted") {
			return service, nil
		}
		return 0, nil
	}
	for name, want := range map[string]string{
		"var/cinc.db":            "",
		"var/new.db":             "",
		"var/sub/passwd":         "",
		"srv/planted":            "",
		"srv/loop":               "",
		"srv/cinc.db":            "etc/passwd",
		"srv/dir/passwd":         "etc/passwd",
		"srv/dir/../srv/cinc.db": "etc/passwd",
		"srv/missing/x.db":       "srv/missing/x.db",
		"var/plain.db":           "var/plain.db",
	} {
		got, err := resolveTrusted(root+"/"+name, uid)
		switch {
		case want == "" && err == nil:
			t.Errorf("%s was followed to %s", name, got)
		case want != "" && (err != nil || got != filepath.Join(root, want)):
			t.Errorf("%s = %s, %v, want %s", name, got, err, want)
		}
	}
	t.Chdir(filepath.Join(root, "srv"))
	if got, err := resolveTrusted("cinc.db", uid); err != nil || got != filepath.Join(root, "etc/passwd") {
		t.Errorf("a relative path = %s, %v", got, err)
	}
}

// A user other than root may keep the database elsewhere, by a link of its own.
func TestOpenFollowsAnOperatorsLink(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("about a user other than root")
	}
	disk, dir := t.TempDir(), t.TempDir()
	db := filepath.Join(dir, "cinc.db")
	if err := os.Symlink(filepath.Join(disk, "data.db"), db); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		b, err := Open(db)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := status(t.Context(), db); err != nil {
		t.Error(err)
	}
}

// As root, for a container or CI job that is: the whole of it, on real owners.
func TestOpenAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	if err := os.Chown(dir, service, service); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "cinc.db")
	if err := os.WriteFile(db, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(db, service, service); err != nil {
		t.Fatal(err)
	}
	b, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm", ".lock"} {
		if uid, err := pathUID(db + suffix); err != nil || uid != service {
			t.Errorf("cinc.db%s belongs to %d, %v", suffix, uid, err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if b, err := Open(link); err == nil {
		_ = b.Close()
		t.Error("a planted link was followed")
	}
	if fi, err := os.Stat(victim); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the link's target: %v, %v", fi.Mode(), err)
	}
	if _, err := os.Lstat(victim + ".lock"); err == nil {
		t.Error("a lock file was made beside the link's target")
	}
}
