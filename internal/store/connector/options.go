package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Connector describes a kind of store and opens one. Durable, Local and Public
// are facts about it; what follows from them is decided by the server. They
// are phrased so that leaving one out is safe.
type Connector struct {
	Name    string // as given to --storage
	Summary string // one line, for --help
	// Durable is set if the contents survive a restart.
	Durable bool
	// Local is set if the contents never leave this host. Otherwise the server
	// insists on encrypting the credentials it stores.
	Local   bool
	Options []OptionSpec
	// WriteTimeout and TxTimeout bound one write and one transaction, so that a
	// stalled connection cannot hold up other writers for good. Zero means no
	// limit if the store is Local, and otherwise the server's default.
	WriteTimeout, TxTimeout time.Duration
	// Open opens the store, taking ownership of it before it changes or reads
	// anything. If another process owns it, it returns an *OwnedError at once:
	// waiting is up to the server. An error that waiting may cure is marked by
	// Unavailable; any other is taken for a mistake that needs an operator.
	Open func(ctx context.Context, o Options) (Backend, error)
	// Status describes a store without owning or changing it, for operators. It
	// returns an error if there is no store.
	Status func(ctx context.Context, o Options) (Status, error)
}

// Status is what can be said of a store without opening it.
type Status struct {
	InUse  bool   // a process owns it
	Holder string // which one, if InUse and known
	// Schema is the version of the store's layout, and KnownSchema the newest
	// this server knows.
	Schema, KnownSchema int
}

// OptionType is the type of an option's value.
type OptionType int

const (
	String OptionType = iota
	Int
	Bool
	Duration
)

// OptionSpec declares one option of a Connector.
type OptionSpec struct {
	Name     string
	Type     OptionType
	Required bool
	Default  string
	Doc      string
	// Public is set if the value may be printed and given on the command line.
	// Any other option is a secret: it is taken only from the environment or,
	// as <name>_file, from a file, and is never printed.
	Public bool
}

// OwnedError is returned by Open for a store another process owns.
type OwnedError struct {
	// Holder describes the owner, as well as the store can tell.
	Holder string
}

func (e *OwnedError) Error() string {
	if e.Holder == "" {
		return "another process is using this store"
	}
	return "another process is using this store: " + e.Holder
}

// Unavailable marks err as one that waiting may cure, such as a database that
// is starting or cannot be reached.
func Unavailable(err error) error { return &unavailable{err} }

// IsUnavailable reports whether err was marked by Unavailable.
func IsUnavailable(err error) bool {
	var u *unavailable
	return errors.As(err, &u)
}

type unavailable struct{ cause error }

func (e *unavailable) Error() string { return e.cause.Error() }
func (e *unavailable) Unwrap() error { return e.cause }

// Options holds a connector's validated options. It prints without its secrets.
type Options struct {
	specs  []OptionSpec
	values map[string]string
	logger *slog.Logger
}

// WithLogger returns o with the logger the connector is to use.
func (o Options) WithLogger(l *slog.Logger) Options {
	o.logger = l
	return o
}

// Logger is where a connector logs what the server cannot know, such as how
// long a failed write waited for a lock. It is never nil.
func (o Options) Logger() *slog.Logger {
	if o.logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return o.logger
}

// fileSuffix makes the name of the option that names a file holding a secret.
const fileSuffix = "_file"

// ParseOptions validates values against the connector's specs and fills in the
// defaults. An error quotes a value only if its option is known to be public:
// under a misspelled name, there is no telling that it is not a password.
func (c Connector) ParseOptions(values map[string]string) (Options, error) {
	o := Options{specs: c.Options, values: map[string]string{}}
	known := map[string]OptionSpec{}
	var names []string
	for _, s := range c.Options {
		known[s.Name] = s
		names = append(names, s.Name)
		if !s.Public {
			known[s.Name+fileSuffix] = OptionSpec{Name: s.Name + fileSuffix, Public: true}
			names = append(names, s.Name+fileSuffix)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		s, ok := known[name]
		if !ok {
			return Options{}, fmt.Errorf("storage %q has no option %q%s", c.Name, name, suggest(name, names))
		}
		if err := s.check(values[name]); err != nil {
			return Options{}, fmt.Errorf("storage %q: %w", c.Name, err)
		}
		o.values[name] = values[name]
	}
	for _, s := range c.Options {
		_, set := o.values[s.Name]
		_, file := o.values[s.Name+fileSuffix]
		switch {
		case !s.Public && set && file:
			return Options{}, fmt.Errorf("storage %q: set %s or %s%s, not both", c.Name, s.Name, s.Name, fileSuffix)
		case set || (!s.Public && file):
		case s.Required:
			return Options{}, fmt.Errorf("storage %q requires the option %q (%s)", c.Name, s.Name, s.Doc)
		case s.Default != "":
			o.values[s.Name] = s.Default
		}
	}
	return o, nil
}

func (s OptionSpec) check(v string) error {
	var err error
	want := ""
	switch s.Type {
	case Int:
		want = "a whole number"
		_, err = strconv.Atoi(v)
	case Bool:
		want = "true or false"
		_, err = strconv.ParseBool(v)
	case Duration:
		want = "a duration such as 30s"
		_, err = time.ParseDuration(v)
	}
	if err == nil {
		return nil
	}
	if !s.Public {
		return fmt.Errorf("option %q must be %s", s.Name, want)
	}
	return fmt.Errorf("option %q must be %s, not %q", s.Name, want, v)
}

// suggest names the known option closest to a misspelled one, if any is close.
func suggest(name string, known []string) string {
	if best := Nearest(name, known); best != "" {
		return fmt.Sprintf(" (did you mean %q?)", best)
	}
	if len(known) == 0 {
		return " (it has none)"
	}
	return " (it has " + strings.Join(known, ", ") + ")"
}

// Nearest returns the one of known that name is most likely a misspelling of, or
// "" if none is close.
func Nearest(name string, known []string) string {
	best, dist := "", 3
	for _, k := range known {
		if d := editDistance(name, k); d < dist {
			best, dist = k, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		prev := row[0]
		row[0] = i + 1
		for j := range len(b) {
			cost := prev
			if a[i] != b[j] {
				cost++
			}
			prev = row[j+1]
			row[j+1] = min(cost, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(b)]
}

// String returns a public option, or "" if it is not set. Reading a secret with
// it, or an option the connector did not declare, is a bug and panics.
func (o Options) String(name string) string {
	for _, s := range o.specs {
		if s.Name == name {
			if !s.Public {
				panic("connector: option " + name + " is secret; read it with Secret")
			}
			return o.values[name]
		}
	}
	panic("connector: undeclared option " + name)
}

// Int returns a public Int option, or 0.
func (o Options) Int(name string) int {
	n, _ := strconv.Atoi(o.String(name)) // checked by ParseOptions
	return n
}

// Bool returns a public Bool option, or false.
func (o Options) Bool(name string) bool {
	b, _ := strconv.ParseBool(o.String(name)) // checked by ParseOptions
	return b
}

// Duration returns a public Duration option, or 0.
func (o Options) Duration(name string) time.Duration {
	d, _ := time.ParseDuration(o.String(name)) // checked by ParseOptions
	return d
}

// Secret returns a secret option, or "" if it is not set. One given as a file is
// read on every call: call it for each new connection, and a rotated password
// is picked up without a restart. One trailing newline is dropped.
func (o Options) Secret(name string) (string, error) {
	path, ok := o.values[name+fileSuffix]
	if !ok {
		return o.values[name], nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("option %s%s: %w", name, fileSuffix, err)
	}
	s := strings.TrimSuffix(string(raw), "\n")
	return strings.TrimSuffix(s, "\r"), nil
}

// Describe lists the public options that are set, for the startup banner.
func (o Options) Describe() string {
	var out []string
	for _, s := range o.specs {
		if v, ok := o.values[s.Name]; ok && s.Public {
			out = append(out, s.Name+"="+v)
		}
	}
	return strings.Join(out, " ")
}

// Format implements fmt.Formatter, so that no verb prints a secret.
func (o Options) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "{%s}", o.Describe())
}
