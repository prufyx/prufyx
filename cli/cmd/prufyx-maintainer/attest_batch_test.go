// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func runAttestBatch(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := run(append([]string{"attest-batch"}, args...), &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func wantExit1(t *testing.T, err error, contains string) {
	t.Helper()
	var ce *commandError
	if !errors.As(err, &ce) || ce.code != 1 {
		t.Fatalf("want a command error with exit code 1, got %v", err)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %q does not contain %q", err.Error(), contains)
	}
}

func TestAttestBatchFixtureSourceIsRefused(t *testing.T) {
	out, _, err := runAttestBatch(t, "list", "--base", t.TempDir(), "--base-commit", strings.Repeat("a", 40), "--source", "fixture:/nonexistent")
	wantExit1(t, err, "source-without-stats")
	if out != "" {
		t.Fatalf("a refused run printed %q", out)
	}
}

func TestAttestBatchNeedsASource(t *testing.T) {
	_, _, err := runAttestBatch(t, "list", "--base", t.TempDir(), "--base-commit", strings.Repeat("a", 40))
	wantExit1(t, err, "no-source")
}

func TestAttestBatchListRefusesOut(t *testing.T) {
	_, _, err := runAttestBatch(t, "list", "--base", t.TempDir(), "--base-commit", strings.Repeat("a", 40), "--source", "github", "--out", t.TempDir())
	wantExit1(t, err, "writes nothing")
}

func TestAttestBatchWriteIsNotAdmitted(t *testing.T) {
	_, _, err := runAttestBatch(t, "write", "--out", t.TempDir())
	wantExit1(t, err, "not admitted")
}

func TestAttestBatchUnknownModeAndMissingBase(t *testing.T) {
	_, _, err := runAttestBatch(t, "frobnicate")
	wantExit1(t, err, "unknown")
	_, _, err = runAttestBatch(t, "list", "--source", "github", "--base-commit", strings.Repeat("a", 40))
	wantExit1(t, err, "base")
}

func TestAttestBatchHelp(t *testing.T) {
	out, _, err := runAttestBatch(t, "help")
	if err != nil || !strings.Contains(out, "would attest") || !strings.Contains(out, "not a gate check") {
		t.Fatalf("help: %v %q", err, out)
	}
}
