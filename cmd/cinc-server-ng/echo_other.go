//go:build !linux && !darwin

package main

import "os"

func echoOff(*os.File) (func(), error) { return nil, errNoTerminal }
