package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The flag package stops at the first argument that is no flag, so whatever
// followed one was ignored: "--no-auth false" turned authentication off and
// dropped the rest.
func TestStrayArgumentsAreRefused(t *testing.T) {
	for _, c := range []struct {
		args []string
		hint string
	}{
		{[]string{"--no-auth", "false", "--min-sign-version", "1.3"}, "--no-auth=false"},
		{[]string{"--enforce-acls", "True", "--storage-key-file", "k"}, "--enforce-acls=True"},
		{[]string{"--addr", ":1", "x", "--min-sign-version", "1.3"}, "--addr"},
		{[]string{"serve", "--addr", ":1"}, `"serve"`},
	} {
		for _, cmd := range [][]string{nil, {"storage", "status"}, {"storage", "migrate"}, {"storage", "reset-credentials"}} {
			err := run(append(cmd, c.args...), io.Discard)
			if err == nil || !strings.Contains(err.Error(), c.hint) {
				t.Errorf("%q %q = %v, want a refusal naming %s", cmd, c.args, err, c.hint)
			}
		}
	}
	err := run([]string{"healthcheck", "--live", "true", "--addr", "127.0.0.1:1"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--live=true") {
		t.Errorf("healthcheck = %v, want a refusal naming --live=true", err)
	}
}

// A password with a space in it must not reach the log through the refusal.
func TestStrayArgumentIsNotRepeated(t *testing.T) {
	_, err := parseFlags([]string{"--stats-password", "hunter2", "swordfish"}, io.Discard)
	if err == nil {
		t.Fatal("accepted")
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "swordfish") {
		t.Errorf("the refusal repeats a secret: %v", err)
	}
}

// What we ship must start.
func TestShippedCommandsHaveNoStrayArguments(t *testing.T) {
	unit, err := os.ReadFile("../../packaging/cinc-server-ng.service")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ExecStart=\S+ (.*)$`).FindSubmatch(unit)
	if m == nil {
		t.Fatal("no ExecStart")
	}
	line := strings.NewReplacer("$CINC_SERVER_NG_WEBUI_OPTS", "", "$CINC_SERVER_NG_OPTS", "").Replace(string(m[1]))
	if _, err := parseFlags(strings.Fields(line), io.Discard); err != nil {
		t.Errorf("the packaged unit: %v", err)
	}
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	m = regexp.MustCompile(`(?m)^CMD \[(.*)\]$`).FindSubmatch(dockerfile)
	if m == nil {
		t.Fatal("no CMD")
	}
	var args []string
	for a := range strings.SplitSeq(string(m[1]), ",") {
		s, err := strconv.Unquote(strings.TrimSpace(a))
		if err != nil {
			t.Fatal(err)
		}
		args = append(args, s)
	}
	if _, err := parseFlags(args, io.Discard); err != nil {
		t.Errorf("the image: %v", err)
	}
}

func TestUnknownEnvironmentIsReported(t *testing.T) {
	got := unknownEnv([]string{
		"CINC_SERVER_NG_MIN_SIGN_VERSON=hunter2", "CINC_SERVER_NG_TLS_CRT=", "CINC_SERVER_NG_NO_AUTH=hunter2",
		"CINC_SERVER_NG_TLS_KEY=x", "CINC_SERVER_NG_OPTS=x", "CINC_SERVER_NG_STORAGE_OPT_PATH=x", "CINC_SERVER_NG_TO_OPT_PATH=x", "PATH=x",
	})
	text := strings.Join(got, "\n")
	if len(got) != 3 || strings.Contains(text, "hunter2") {
		t.Fatalf("warnings:\n%s", text)
	}
	for _, want := range []string{
		"CINC_SERVER_NG_MIN_SIGN_VERSON is not a setting, and is ignored (did you mean CINC_SERVER_NG_MIN_SIGN_VERSION?)",
		"CINC_SERVER_NG_TLS_CRT is not a setting, and is ignored (did you mean CINC_SERVER_NG_TLS_CERT?)",
		"CINC_SERVER_NG_NO_AUTH is not a setting",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

// Kubernetes sets these in every pod when a Service is named cinc-server-ng.
func TestKubernetesServiceVariablesAreNotReported(t *testing.T) {
	env := []string{
		"CINC_SERVER_NG_SERVICE_HOST=10.0.0.1", "CINC_SERVER_NG_SERVICE_PORT=443", "CINC_SERVER_NG_SERVICE_PORT_HTTPS=443",
		"CINC_SERVER_NG_PORT=tcp://10.0.0.1:443", "CINC_SERVER_NG_PORT_443_TCP_ADDR=10.0.0.1",
	}
	if got := unknownEnv(env); len(got) != 0 {
		t.Errorf("reported %q", got)
	}
	if got := unknownEnv([]string{"CINC_SERVER_NG_PORT=8443"}); len(got) != 1 {
		t.Errorf("a port set by hand: %q, want one warning", got)
	}
}

func TestUnknownEnvironmentWarnsAtStartup(t *testing.T) {
	t.Setenv("CINC_SERVER_NG_TLS_CRT", "hunter2")
	var out bytes.Buffer
	if err := run([]string{"--init"}, &out); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "CINC_SERVER_NG_TLS_CRT"); n != 1 || strings.Contains(out.String(), "hunter2") {
		t.Errorf("warned %d times, want once without the value:\n%s", n, out.String())
	}
}

// A variable the code reads and knownEnv lacks would be reported as a mistake
// to whoever sets it.
func TestEveryVariableReadIsKnown(t *testing.T) {
	name := regexp.MustCompile(`^CINC_SERVER_NG_[A-Z0-9_]+$`)
	found := 0
	check := func(where, v string) {
		found++
		if len(unknownEnv([]string{v + "=x"})) != 0 {
			t.Errorf("%s uses %s, which knownEnv lacks", where, v)
		}
	}
	for _, root := range []string{"../../cmd", "../../server", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || d.Name() == "envnames.go" {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if s, err := strconv.Unquote(lit.Value); err == nil && name.MatchString(s) {
						check(path, s)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"../../packaging/cinc-server-ng.service", "../../packaging/cinc-server-ng.env", "../../packaging/ensure-webui-key.sh"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range regexp.MustCompile(`CINC_SERVER_NG_[A-Z0-9_]+`).FindAllString(string(raw), -1) {
			check(path, v)
		}
	}
	if found < 20 {
		t.Errorf("found only %d uses; the search is broken", found)
	}
}

func TestWarnsOfOpenServerOffLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8889": false, "127.1.2.3:1": false, "[::1]:8889": false, "localhost:8889": false,
		":8889": true, "0.0.0.0:8889": true, "[::]:1": true, "192.0.2.1:1": true, "chef.example.com:1": true,
	} {
		if got := openToNetwork(addr); got != want {
			t.Errorf("openToNetwork(%q) = %v, want %v", addr, got, want)
		}
	}
}

// A mistyped --db made a new, empty store, and reported the reset as done.
func TestResetCredentialsNeedsAnExistingDatabase(t *testing.T) {
	dir := t.TempDir()
	db, key := filepath.Join(dir, "typo.db"), filepath.Join(dir, "admin.pem")
	if err := run([]string{"storage", "reset-credentials", "--storage", "sqlite", "--db", db, "--key-out", key}, io.Discard); err == nil {
		t.Error("a reset of a missing database succeeded")
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Errorf("it left %v", es)
	}
}
