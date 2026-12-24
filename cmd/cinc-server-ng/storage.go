package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/cinc-project/cinc-server-ng/server"
)

const storageUsage = `usage: cinc-server-ng storage <command> [flags]

commands:
  reset-credentials  give the superuser a new key, for a store that lost its private key`

// storageCommand runs one of the "storage" maintenance commands, which open a
// store, do one thing to it and exit. No server may be running on the store.
func storageCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(out, storageUsage)
		return errors.New("storage: name a command")
	}
	switch args[0] {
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
	key, err := server.ResetCredentials(f.serverOptions(nil))
	if err != nil {
		return err
	}
	if err := writeKeyFile(f.keyFile, key); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	fmt.Fprintf(out, "%q has a new key, written to %s; every key it held before has stopped working\n", f.admin, f.keyFile)
	return nil
}
