package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"strings"
	"testing"
)

func TestLoggingFlags(t *testing.T) {
	f, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if f.logLevel != slog.LevelInfo || f.logFormat != "text" || f.accessLog {
		t.Errorf("defaults = %v %q %v", f.logLevel, f.logFormat, f.accessLog)
	}

	t.Setenv("CINC_SERVER_NG_LOG_LEVEL", "warn")
	t.Setenv("CINC_SERVER_NG_LOG_FORMAT", "json")
	t.Setenv("CINC_SERVER_NG_ACCESS_LOG", "true")
	if f, err = parseFlags(nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if f.logLevel != slog.LevelWarn || f.logFormat != "json" || !f.serverOptions(nil).AccessLog {
		t.Errorf("from the environment = %v %q %v", f.logLevel, f.logFormat, f.accessLog)
	}
	if f, err = parseFlags([]string{"--log-level", "debug", "--log-format", "text", "--access-log=false"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if f.logLevel != slog.LevelDebug || f.logFormat != "text" || f.accessLog {
		t.Errorf("flags over the environment = %v %q %v", f.logLevel, f.logFormat, f.accessLog)
	}

	for _, args := range [][]string{{"--log-level", "loud"}, {"--log-level", "info+2"}, {"--log-format", "xml"}} {
		if _, err := parseFlags(args, io.Discard); err == nil || !strings.Contains(err.Error(), args[0]) {
			t.Errorf("%v: %v, want an error naming the flag", args, err)
		}
	}
	t.Setenv("CINC_SERVER_NG_ACCESS_LOG", "maybe")
	if _, err := parseFlags(nil, io.Discard); err == nil || !strings.Contains(err.Error(), "CINC_SERVER_NG_ACCESS_LOG") {
		t.Errorf("a bad boolean: %v, want an error naming the variable", err)
	}
}

func TestNewLogger(t *testing.T) {
	var out bytes.Buffer
	l := newLogger(slog.LevelWarn, "json", &out)
	l.Info("hidden")
	l.Warn("shown", "k", "v")
	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil || line["msg"] != "shown" || line["k"] != "v" {
		t.Errorf("%q: %v", out.String(), err)
	}

	// Text is what the server has always logged: the log package's format.
	out.Reset()
	prev := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(prev); slog.SetLogLoggerLevel(slog.LevelInfo) })
	l = newLogger(slog.LevelWarn, "text", io.Discard)
	l.Info("hidden")
	l.Warn("shown", "k", "v")
	if got := out.String(); !strings.HasSuffix(got, " WARN shown k=v\n") || strings.Count(got, "\n") != 1 {
		t.Errorf("text = %q", got)
	}
}
