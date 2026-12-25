package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

var errNoTerminal = errors.New("there is no terminal to ask for the password on; give it with --password-file, or --password-file - for standard input")

// promptPassword asks for a new password twice on the terminal, without
// showing it.
func promptPassword(prompt string) (string, error) {
	restore, err := echoOff(os.Stdin)
	if err != nil {
		return "", errNoTerminal
	}
	defer restore()
	// An interrupt must not leave the user's shell without echo.
	sigs, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer func() { signal.Stop(sigs); close(done) }()
	go func() {
		select {
		case <-sigs:
			restore()
			fmt.Fprintln(os.Stderr, "\nstopped; nothing was changed")
			os.Exit(130)
		case <-done:
		}
	}()
	return askTwice(bufio.NewReader(os.Stdin), os.Stderr, prompt)
}

func askTwice(in *bufio.Reader, out io.Writer, prompt string) (string, error) {
	ask := func(label string) (string, error) {
		fmt.Fprintf(out, "%s: ", label)
		line, err := in.ReadString('\n')
		fmt.Fprintln(out)
		if err != nil {
			return "", fmt.Errorf("read the password: %w", err)
		}
		return trimNewline(line), nil
	}
	first, err := ask(prompt)
	if err != nil {
		return "", err
	}
	second, err := ask("Again")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two passwords differ; nothing was changed")
	}
	return first, nil
}
