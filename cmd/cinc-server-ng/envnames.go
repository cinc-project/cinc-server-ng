package main

import (
	"flag"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
)

const envPrefix = "CINC_SERVER_NG_"

// knownEnv are the variables that mean something, without envPrefix. A test
// finds any that the code or the packaging uses and this lacks.
var knownEnv = []string{
	"ACCESS_LOG", "BOOTSTRAP_PASSWORD", "DB", "EXTERNAL_URL", "LOG_FORMAT", "LOG_LEVEL", "MIN_SIGN_VERSION", "STATS_PASSWORD", "STATS_USER",
	"STORAGE", "STORAGE_KEY_FILE", "STORAGE_WAIT", "TLS_CERT", "TLS_KEY", "TLS_MIN_VERSION",
	"OPTS", "WEBUI_OPTS", // the packaged unit's
	"REQUIRE_CONFORMANCE", // the tests'
}

// knownEnvPrefixes begin the variables of a storage's options, whose names are
// checked with the options.
var knownEnvPrefixes = []string{"STORAGE_OPT_", "FROM_OPT_", "TO_OPT_"}

// unknownEnv returns a warning for each variable of ours in environ that means
// nothing: a misspelled one would otherwise leave a server without the TLS or
// the storage key it was thought to have. The values may be secrets, and are not
// repeated.
func unknownEnv(environ []string) []string {
	// Kubernetes sets ..._SERVICE_HOST, ..._PORT and more for a Service that is
	// named cinc-server-ng.
	service := slices.ContainsFunc(environ, func(kv string) bool { return strings.HasPrefix(kv, envPrefix+"SERVICE_HOST=") })
	var out []string
	for _, kv := range environ {
		full, _, _ := strings.Cut(kv, "=")
		name, ours := strings.CutPrefix(full, envPrefix)
		hasPrefix := func(p string) bool { return strings.HasPrefix(name, p) }
		switch {
		case !ours || slices.Contains(knownEnv, name) || slices.ContainsFunc(knownEnvPrefixes, hasPrefix):
			continue
		case service && (name == "PORT" || hasPrefix("PORT_") || hasPrefix("SERVICE_")):
			continue
		}
		hint := "see the README and --help for those there are"
		if best := connector.Nearest(name, knownEnv); best != "" {
			hint = "did you mean " + envPrefix + best + "?"
		}
		out = append(out, fmt.Sprintf("WARNING: the environment variable %s is not a setting, and is ignored (%s)", full, hint))
	}
	slices.Sort(out)
	return out
}

// strayArgument returns an error if arguments were left over. The flag package
// stops at the first that is no flag, so each flag after it would be ignored
// without a word. It is not repeated, unless it comes first or is a boolean: it
// may be the rest of a password with a space in it.
func strayArgument(fs *flag.FlagSet, args []string) error {
	if fs.NArg() == 0 {
		return nil
	}
	i := len(args) - fs.NArg()
	if i == 0 {
		return fmt.Errorf("unexpected argument %q: flags start with --", args[0])
	}
	if name := strings.TrimLeft(args[i-1], "-"); name != args[i-1] {
		f := fs.Lookup(name)
		if f != nil {
			b, ok := f.Value.(interface{ IsBoolFlag() bool })
			if _, err := strconv.ParseBool(args[i]); err == nil && ok && b.IsBoolFlag() {
				return fmt.Errorf("unexpected argument %q after --%s: write --%s=%s", args[i], name, name, args[i])
			}
		}
	}
	after := ""
	for _, a := range slices.Backward(args[:i]) {
		if name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); strings.HasPrefix(a, "-") && fs.Lookup(name) != nil {
			after = " after --" + name
			break
		}
	}
	return fmt.Errorf("unexpected argument%s, which belongs to no flag: quote a value that has spaces in it, and give a boolean flag its value with =, as in --no-auth=false", after)
}

// openToNetwork reports whether a server listening on addr can be reached from
// other hosts. A name other than localhost is taken to be.
func openToNetwork(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "localhost" {
		return false // no address to listen on at all, if there was an error
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}
