//go:build unix

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// stranger is a user none of whose files are to be trusted.
var stranger = []int{-1}

func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // whatever the umask
		t.Fatal(err)
	}
}

func assertFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content || fi.Mode().Perm() != mode {
		t.Errorf("%s holds %q with mode %04o, want %q with %04o", filepath.Base(path), got, fi.Mode().Perm(), content, mode)
	}
}

// writeKeyAs is writeKeyFile for a process that trusts only owners.
func writeKeyAs(path string, owners []int) error {
	f, err := openKeyOutAs(path, owners)
	if err != nil {
		return err
	}
	return writeKeyTo(f, []byte("KEY"))
}

// Root may be told to write into a directory of the service's own, which could
// hold a link to any file of the host.
func TestKeyOutRefusesAnotherUsersLink(t *testing.T) {
	dir := t.TempDir()
	victim, link := filepath.Join(dir, "victim"), filepath.Join(dir, "pivotal.pem")
	mustWrite(t, victim, "important", 0o644)
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyAs(link, stranger); err == nil {
		t.Error("the link was followed")
	}
	assertFile(t, victim, "important", 0o644)

	missing, dangling := filepath.Join(dir, "missing"), filepath.Join(dir, "dangling.pem")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyAs(dangling, stranger); err == nil {
		t.Error("the dangling link was followed")
	}
	if _, err := os.Lstat(missing); err == nil {
		t.Error("a file was created through the link")
	}

	// A device is no file to overwrite, whoever made the link.
	device := filepath.Join(dir, "null")
	if err := os.Symlink("/dev/null", device); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyAs(device, stranger); err != nil {
		t.Errorf("a link to a device: %v", err)
	}
}

func TestKeyOutFollowsAnOwnLink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "real.pem"), filepath.Join(dir, "pivotal.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for range 2 { // creating the target, then replacing it
		if err := writeKeyFile(link, []byte("KEY")); err != nil {
			t.Fatal(err)
		}
		assertFile(t, target, "KEY", 0o600)
	}
}

// In a directory others can write to, a file of someone else's was put there to
// be read by them once it holds the key.
func TestKeyOutRefusesAPlantedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pivotal.pem")
	mustWrite(t, path, "theirs", 0o600)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file := fi.Sys().(*syscall.Stat_t)
	me := int(file.Uid)
	for name, c := range map[string]struct {
		dirMode         os.FileMode
		dirOwner, links int
		owners          []int
		refused         bool
	}{
		"own file":                           {0o777, 0, 1, []int{0, me}, false},
		"planted in a shared directory":      {0o777, 0, 1, []int{0}, true},
		"in a group's directory":             {0o770, 0, 1, []int{0}, true},
		"mounted into a closed directory":    {0o755, 0, 1, []int{0}, false},
		"in its owner's directory":           {0o700, me, 1, []int{0}, false},
		"hard link in another's directory":   {0o700, me, 2, []int{0}, true},
		"hard link in a shared directory":    {0o777, 0, 2, []int{0, me}, true},
		"hard link in a directory of theirs": {0o700, me, 2, []int{0, me}, false},
	} {
		err := checkKeyOut(int(file.Uid), c.links, c.dirOwner, c.dirMode, c.owners)
		if (err != nil) != c.refused {
			t.Errorf("%s: %v, want refused = %v", name, err, c.refused)
		}
	}

	// The same through the file system, and nothing is lost by the refusal.
	if err := os.Link(path, path+".other"); err != nil {
		t.Skip("no hard links here:", err)
	}
	if err := writeKeyAs(path, stranger); err == nil {
		t.Error("the file was written to")
	}
	assertFile(t, path, "theirs", 0o600)
}

func TestKeyOutToANamedPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skip("no named pipes here:", err)
	}
	got := make(chan string, 1)
	go func() {
		raw, _ := os.ReadFile(path)
		got <- string(raw)
	}()
	if err := writeKeyFile(path, []byte("KEY")); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != "KEY" {
		t.Errorf("read %q from the pipe", s)
	}
}

// The process is a real one, for its standard output to be a pipe or a file.
func TestKeyOutToStandardOutput(t *testing.T) {
	if os.Getenv("KEYOUT_HELPER") != "" {
		if err := writeKeyFile("/dev/stdout", []byte("KEY")); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	if _, err := os.Stat("/dev/stdout"); err != nil {
		t.Skip(err)
	}
	command := func() *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestKeyOutToStandardOutput$")
		cmd.Env = append(os.Environ(), "KEYOUT_HELPER=1")
		return cmd
	}
	if out, err := command().Output(); err != nil || string(out) != "KEY" {
		t.Errorf("through a pipe: %q, %v", out, err)
	}
	path := filepath.Join(t.TempDir(), "out")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := command()
	cmd.Stdout = f
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "KEY" {
		t.Errorf("redirected to a file: %q", got)
	}
}

// The old key stops working with the reset, so a file that cannot take the new
// one is found out before.
func TestResetCredentialsChecksTheKeyFileFirst(t *testing.T) {
	dir := t.TempDir()
	db, key := filepath.Join(dir, "x.db"), filepath.Join(dir, "admin.pem")
	args := []string{"--storage", "sqlite", "--db", db, "--key-out", key}
	if err := run(append([]string{"--init"}, args...), io.Discard); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(key)
	bad := []string{"storage", "reset-credentials", "--storage", "sqlite", "--db", db, "--key-out", filepath.Join(dir, "missing", "admin.pem")}
	if err := run(bad, io.Discard); err == nil {
		t.Fatal("a key file in a missing directory was accepted")
	}
	if err := run(append([]string{"--init"}, args...), io.Discard); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(key); !bytes.Equal(got, old) {
		t.Error("the refused reset replaced the superuser's key")
	}

	// And a reset that fails leaves the operator's file as it was.
	mustWrite(t, db+".broken", strings.Repeat("not a database", 100), 0o600)
	for path, want := range map[string]string{key: string(old), filepath.Join(dir, "new.pem"): ""} {
		if err := run([]string{"storage", "reset-credentials", "--storage", "sqlite", "--db", db + ".broken", "--key-out", path}, io.Discard); err == nil {
			t.Fatal("a broken database was accepted")
		}
		got, err := os.ReadFile(path)
		if string(got) != want || (want == "" && err == nil) {
			t.Errorf("%s after a failed reset: %.20q, %v", filepath.Base(path), got, err)
		}
	}
}
