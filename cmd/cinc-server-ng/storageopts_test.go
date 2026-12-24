package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

func TestStorageOptions(t *testing.T) {
	for _, c := range []struct {
		name string
		env  map[string]string
		args []string
		want string // the options shown, or
		err  string // part of the error
	}{
		{name: "memory", want: ""},
		{name: "db is short for path", args: []string{"--storage", "sqlite", "--db", "a.db"}, want: "path=a.db group_commit=true"},
		{name: "path", args: []string{"--storage", "sqlite", "--storage-opt", "path=a=b,c.db"}, want: "path=a=b,c.db group_commit=true"},
		{name: "group commit off", args: []string{"--storage", "sqlite", "--db", "a.db", "--sqlite-group-commit=false"}, want: "path=a.db group_commit=false"},
		{name: "environment", env: map[string]string{"CINC_SERVER_NG_STORAGE_OPT_PATH": "e.db", "CINC_SERVER_NG_DB": "d.db"},
			args: []string{"--storage", "sqlite"}, want: "path=e.db group_commit=true"},
		{name: "flags win", env: map[string]string{"CINC_SERVER_NG_STORAGE_OPT_PATH": "e.db"},
			args: []string{"--storage", "sqlite", "--db", "a.db"}, want: "path=a.db group_commit=true"},
		{name: "an inherited db is ignored by memory", env: map[string]string{"CINC_SERVER_NG_DB": "d.db"}, want: ""},
		{name: "a given db is not", args: []string{"--db", "a.db"}, err: "--db does not apply"},
		{name: "missing", args: []string{"--storage", "sqlite"}, err: `requires the option "path"`},
		{name: "disagreeing", args: []string{"--storage", "sqlite", "--db", "a.db", "--storage-opt", "path=b.db"}, err: "disagree"},
		{name: "twice", args: []string{"--storage", "sqlite", "--storage-opt", "path=a", "--storage-opt", "path=b"}, err: "given twice"},
		{name: "unknown storage", args: []string{"--storage", "sqlit"}, err: `unknown --storage "sqlit"`},
		{name: "misspelled", args: []string{"--storage", "sqlite", "--storage-opt", "pth=hunter2"}, err: `did you mean "path"?`},
		{name: "wrong type", args: []string{"--storage", "sqlite", "--db", "a", "--storage-opt", "group_commit=maybe"}, err: "true or false"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			f, err := parseFlags(c.args, io.Discard)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), "hunter2") {
					t.Fatalf("err = %v, want one with %q and no value", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.storageShown != c.want {
				t.Errorf("options = %q, want %q", f.storageShown, c.want)
			}
		})
	}
}

// A secret must not be taken from the command line, nor repeated in the error.
func TestStorageOptSecretRefused(t *testing.T) {
	f := &cliFlags{conn: connector.Connector{}}
	conn := connector.Connector{Name: "net", Options: []connector.OptionSpec{{Name: "password"}}}
	err := f.resolveFor(conn, optFlag{"password": "hunter2"}, "", false, false, false)
	if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "password_file") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("CINC_SERVER_NG_STORAGE_OPT_PASSWORD", "hunter2")
	if err := f.resolveFor(conn, optFlag{}, "", false, false, false); err != nil {
		t.Fatal(err)
	}
	if f.storageShown != "" || f.storageOpts["password"] != "hunter2" {
		t.Errorf("shown %q, options %v", f.storageShown, f.storageOpts)
	}
}

func TestInitNamesTheStore(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	var out strings.Builder
	if err := run([]string{"--storage", "sqlite", "--storage-opt", "path=" + db, "--init"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "initialized sqlite storage (path="+db) {
		t.Errorf("output = %s", out.String())
	}
}
