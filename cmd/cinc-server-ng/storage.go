package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store/all"
	"github.com/cinc-project/cinc-server-ng/internal/store/connector"
	"github.com/cinc-project/cinc-server-ng/server"
)

const storageUsage = `usage: cinc-server-ng storage <command> [flags]

commands:
  status             say whether a server is using the store, and which version its schema is
  migrate            bring the store to this version's schema, without starting a server
  copy               copy a store into an empty one: --from sqlite --from-opt path=a.db --to ... --to-opt ...
  reset-credentials  give the superuser a new key, for a store that lost its private key or its storage key`

// storageCommand runs one of the "storage" maintenance commands, which open a
// store, do one thing to it and exit. No server may be running on the store,
// except for status.
func storageCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(out, storageUsage)
		return errors.New("storage: name a command")
	}
	for _, w := range unknownEnv(os.Environ()) {
		fmt.Fprintln(out, w)
	}
	switch args[0] {
	case "status":
		return storageStatus(args[1:], out)
	case "migrate":
		return storageMigrate(args[1:], out)
	case "copy":
		return storageCopy(args[1:], out)
	case "reset-credentials":
		return resetCredentials(args[1:], out)
	case "help", "-h", "-help", "--help":
		fmt.Fprintln(out, storageUsage)
		return nil
	}
	fmt.Fprintln(out, storageUsage)
	return fmt.Errorf("storage: unknown command %q", args[0])
}

// resetCredentials takes the server's own storage flags, so an operator can
// give it the ones the server runs with.
func resetCredentials(args []string, out io.Writer) error {
	f, err := parseFlags(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if !f.conn.Durable {
		return errors.New("storage reset-credentials: the " + f.storage + " store does not outlive its server; name the store with --storage and --db")
	}
	if f.keyFile == "" {
		return errors.New("storage reset-credentials: --key-out is required: it is the only copy of the new key you will be given")
	}
	// Opened first: the old key stops working with the reset.
	_, err = os.Lstat(f.keyFile)
	created := errors.Is(err, fs.ErrNotExist)
	keyOut, err := openKeyOut(f.keyFile)
	if err != nil {
		return fmt.Errorf("open key file: %w", err)
	}
	key, err := server.ResetCredentials(f.serverOptions(nil))
	if err != nil {
		_ = keyOut.Close() // nothing was written
		if created {
			_ = os.Remove(f.keyFile) // an empty file; the reset's error is the one to report
		}
		return err
	}
	if err := writeKeyTo(keyOut, key); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	fmt.Fprintf(out, "%q has a new key, written to %s; every key it held before has stopped working\n", f.admin, f.keyFile)
	return nil
}

// storeFlags parses the server's own flags for a command on a store that must
// exist, and returns what can be said of the store. ok is false for --help.
func storeFlags(command string, args []string, out io.Writer) (f *cliFlags, o connector.Options, st connector.Status, ok bool, err error) {
	f, err = parseFlags(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil, o, st, false, nil
	} else if err != nil {
		return nil, o, st, false, err
	}
	if f.conn.Status == nil {
		return nil, o, st, false, fmt.Errorf("storage %s: not possible for %s storage; name the store with --storage and --db", command, f.storage)
	}
	if o, err = f.conn.ParseOptions(f.storageOpts); err != nil {
		return nil, o, st, false, err
	}
	if st, err = f.conn.Status(context.Background(), o); err != nil {
		return nil, o, st, false, fmt.Errorf("storage %s: %s storage (%s): %w", command, f.storage, f.storageShown, err)
	}
	return f, o, st, true, nil
}

func storageStatus(args []string, out io.Writer) error {
	f, _, st, ok, err := storeFlags("status", args, out)
	if err != nil || !ok {
		return err
	}
	fmt.Fprintf(out, "storage: %s (%s)\n", f.storage, f.storageShown)
	if st.InUse {
		fmt.Fprintf(out, "in use:  yes, by %s\n", st.Holder)
	} else {
		fmt.Fprintln(out, "in use:  no")
	}
	note := "current"
	switch {
	case st.Schema < st.KnownSchema:
		note = fmt.Sprintf("this version will migrate it to %d", st.KnownSchema)
	case st.Schema > st.KnownSchema:
		note = fmt.Sprintf("made by a newer version than this one, which knows up to %d", st.KnownSchema)
	}
	fmt.Fprintf(out, "schema:  %d (%s)\n", st.Schema, note)
	return nil
}

// storageMigrate opens the store, which migrates it, and nothing else: it needs
// no storage key, and creates no superuser.
func storageMigrate(args []string, out io.Writer) error {
	f, o, before, ok, err := storeFlags("migrate", args, out)
	if err != nil || !ok {
		return err
	}
	b, err := f.conn.Open(context.Background(), o)
	if err != nil {
		return fmt.Errorf("storage migrate: %w", err)
	}
	if err := b.Close(); err != nil {
		return fmt.Errorf("storage migrate: %w", err)
	}
	after, err := f.conn.Status(context.Background(), o)
	if err != nil {
		return fmt.Errorf("storage migrate: %w", err)
	}
	if after.Schema == before.Schema {
		fmt.Fprintf(out, "nothing to do: the schema is version %d\n", after.Schema)
	} else {
		fmt.Fprintf(out, "migrated the schema from version %d to %d\n", before.Schema, after.Schema)
	}
	return nil
}

// storageCopy takes flags of its own, since it has two stores.
func storageCopy(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cinc-server-ng storage copy", flag.ContinueOnError)
	fs.SetOutput(out)
	side := func(name, what string) func() (server.Options, error) {
		kind := fs.String(name, "", what+" storage, as for --storage")
		flags := optFlag{}
		env := "CINC_SERVER_NG_" + strings.ToUpper(name) + "_OPT_"
		fs.Var(flags, name+"-opt", "an option of the "+what+", as name=value; repeatable. Also "+env+"<NAME>, for a secret")
		keyFile := fs.String(name+"-key-file", "", "storage key file of the "+what+", as for --storage-key-file")
		return func() (server.Options, error) {
			if *kind == "" {
				return server.Options{}, fmt.Errorf("storage copy: --%s is required", name)
			}
			conn, ok := all.Find(*kind)
			if !ok {
				return server.Options{}, fmt.Errorf("storage copy: unknown --%s %q", name, *kind)
			}
			opts, err := flagOptions(conn, flags, name+"-opt", env)
			if err != nil {
				return server.Options{}, err
			}
			addEnvOptions(opts, env)
			return server.Options{Storage: *kind, StorageOpts: opts, StorageKeyFile: *keyFile}, nil
		}
	}
	fromSide, toSide := side("from", "source"), side("to", "target")
	unsealed := fs.Bool("to-unsealed", false, "write the private keys and password hashes of an encrypted source to the target in the clear, when there is no --to-key-file")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("storage copy: unexpected argument %q", fs.Arg(0))
	}
	from, err := fromSide()
	if err != nil {
		return err
	}
	to, err := toSide()
	if err != nil {
		return err
	}
	var opts []server.CopyOption
	if *unsealed {
		if to.StorageKeyFile != "" {
			return errors.New("storage copy: --to-unsealed and --to-key-file contradict each other")
		}
		opts = append(opts, server.CopyUnsealed())
	}
	res, err := server.CopyStore(from, to, opts...)
	if errors.Is(err, server.ErrCopyUnseals) {
		return fmt.Errorf("storage copy: %w: name a key for it with --to-key-file, or pass --to-unsealed", err)
	} else if err != nil {
		return fmt.Errorf("storage copy: %w", err)
	}
	for _, f := range res.MissingFiles {
		fmt.Fprintf(out, "WARNING: the source has no file %s, though a cookbook or sandbox names it\n", f)
	}
	fmt.Fprintf(out, "copied and compared %d organizations, %d objects and %d cookbook files; the source is unchanged\n", res.Orgs, res.Objects, res.Files)
	return nil
}
