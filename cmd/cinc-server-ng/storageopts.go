package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store/all"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

// storageOptEnv prefixes the environment variable of each storage option.
const storageOptEnv = "CINC_SERVER_NG_STORAGE_OPT_"

// optFlag collects repeated --storage-opt name=value flags.
type optFlag map[string]string

func (o optFlag) String() string { return "" }

// Set does not quote what it was given: it may hold a secret.
func (o optFlag) Set(s string) error {
	name, value, ok := strings.Cut(s, "=")
	if !ok || name == "" {
		return errors.New("want name=value")
	}
	if _, dup := o[name]; dup {
		return fmt.Errorf("option %q is given twice", name)
	}
	o[name] = value
	return nil
}

// storageUsageText describes --storage and the options of each store.
func storageUsageText() string {
	var b strings.Builder
	b.WriteString("where to keep the server's data:")
	for _, c := range all.Connectors() {
		fmt.Fprintf(&b, "\n    \t  %s: %s", c.Name, c.Summary)
		for _, o := range c.Options {
			fmt.Fprintf(&b, "\n    \t    option %s", o.Name)
			if o.Required {
				b.WriteString(" (required)")
			} else if o.Default != "" {
				fmt.Fprintf(&b, " (default %s)", o.Default)
			}
			fmt.Fprintf(&b, ": %s", o.Doc)
		}
	}
	return b.String()
}

// resolveStorage finds the connector --storage names and settles its options.
// Flags win over the environment.
func (f *cliFlags) resolveStorage(flags optFlag, db string, dbSet, groupCommit, groupCommitSet bool) error {
	conn, ok := all.Find(f.storage)
	if !ok {
		return fmt.Errorf("unknown --storage %q; see --help for those there are", f.storage)
	}
	return f.resolveFor(conn, flags, db, dbSet, groupCommit, groupCommitSet)
}

func (f *cliFlags) resolveFor(conn connector.Connector, flags optFlag, db string, dbSet, groupCommit, groupCommitSet bool) error {
	spec := func(name string) (connector.OptionSpec, bool) {
		i := slices.IndexFunc(conn.Options, func(s connector.OptionSpec) bool { return s.Name == name })
		if i < 0 {
			return connector.OptionSpec{}, false
		}
		return conn.Options[i], true
	}
	opts, err := flagOptions(conn, flags, "storage-opt", storageOptEnv)
	if err != nil {
		return err
	}
	// The shorthands count as flags if they were given as flags.
	shorthand := func(flagName, name, value string) error {
		if v, dup := opts[name]; dup && v != value {
			return fmt.Errorf("--%s and --storage-opt %s disagree", flagName, name)
		}
		opts[name] = value
		return nil
	}
	_, hasPath := spec("path")
	if dbSet {
		if !hasPath {
			return fmt.Errorf("--db does not apply to --storage %s, which would not write to it (did you mean --storage sqlite?)", conn.Name)
		}
		if err := shorthand("db", "path", db); err != nil {
			return err
		}
	}
	if _, ok := spec("group_commit"); ok && groupCommitSet {
		if err := shorthand("sqlite-group-commit", "group_commit", strconv.FormatBool(groupCommit)); err != nil {
			return err
		}
	}
	addEnvOptions(opts, storageOptEnv)
	if _, set := opts["path"]; !set && hasPath && db != "" {
		opts["path"] = db // CINC_SERVER_NG_DB
	}
	parsed, err := conn.ParseOptions(opts)
	if err != nil {
		return err
	}
	f.conn, f.storageOpts, f.storageShown = conn, opts, parsed.Describe()
	return nil
}

// flagOptions returns the options given by a repeated flag, refusing secrets.
func flagOptions(conn connector.Connector, flags optFlag, flagName, envPrefix string) (map[string]string, error) {
	opts := map[string]string{}
	for name, value := range flags {
		i := slices.IndexFunc(conn.Options, func(s connector.OptionSpec) bool { return s.Name == name })
		if i >= 0 && !conn.Options[i].Public {
			return nil, fmt.Errorf("--%s %s: a secret on the command line can be read by every user of this host; "+
				"set %s%s, or --%s %s_file=<file holding it>", flagName, name, envPrefix, strings.ToUpper(name), flagName, name)
		}
		opts[name] = value
	}
	return opts, nil
}

// addEnvOptions adds the options that the environment sets and flags do not.
func addEnvOptions(opts map[string]string, prefix string) {
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		name, ok := strings.CutPrefix(k, prefix)
		if !ok || v == "" {
			continue
		}
		name = strings.ToLower(name)
		if _, set := opts[name]; !set {
			opts[name] = v
		}
	}
}
