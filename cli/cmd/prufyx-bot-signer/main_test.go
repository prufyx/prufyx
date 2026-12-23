// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type gateCall struct {
	args    []string
	handled bool
	code    int
	seen    int
}

func (g *gateCall) fn(args []string, stdin io.Reader, stdout, stderr io.Writer) (bool, int) {
	g.seen++
	g.args = args
	return g.handled, g.code
}

// The gate's supervised program has the first word; its code is the exit code
// and nothing of the helper runs after it.
func TestRunGivesTheSupervisedGateProgramTheFirstWord(t *testing.T) {
	g := &gateCall{handled: true, code: 7}
	var out, errb bytes.Buffer
	if code := run([]string{"approval", "sign-supervised", "--key-stdin"}, strings.NewReader("x"), &out, &errb, g.fn); code != 7 {
		t.Fatalf("exit %d, want the gate's 7", code)
	}
	if g.seen != 1 || out.Len() != 0 || errb.Len() != 0 {
		t.Fatalf("gate calls %d, stdout %q, stderr %q", g.seen, out.String(), errb.String())
	}
}

// Anything the gate does not take goes to the helper: the usage of the helper
// (exit 2) for no arguments, and the single line of the kind for a bad command line.
func TestRunSendsEverythingElseToTheHelper(t *testing.T) {
	g := &gateCall{}
	var out, errb bytes.Buffer
	if code := run(nil, strings.NewReader(""), &out, &errb, g.fn); code != 2 || !strings.Contains(errb.String(), "usage: prufyx-bot-signer") || out.Len() != 0 {
		t.Fatalf("no arguments: exit %d stderr %q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"onboarding", "--bogus"}, strings.NewReader(""), &out, &errb, g.fn); code != 13 || errb.String() != "failed: internal\n" || out.Len() != 0 {
		t.Fatalf("onboarding with a bad command line: exit %d stderr %q", code, errb.String())
	}
	if g.seen != 2 {
		t.Fatalf("the gate was asked %d times, want once per call", g.seen)
	}
}

// A process that cannot be hardened ends the kind with its internal line and
// code; every other command keeps its refusal.
func TestRefuseStart(t *testing.T) {
	var errb bytes.Buffer
	if code := refuseStart([]string{"onboarding", "--request", "-"}, &errb, errors.New("cannot harden")); code != 13 || errb.String() != "failed: internal\n" {
		t.Fatalf("onboarding: exit %d stderr %q", code, errb.String())
	}
	for _, args := range [][]string{nil, {"--request", "-"}, {"export-tree"}, {"x", "onboarding"}} {
		errb.Reset()
		if code := refuseStart(args, &errb, errors.New("cannot harden")); code != 1 || errb.String() != "prufyx-bot-signer: refused: cannot harden\n" {
			t.Fatalf("%q: exit %d stderr %q", args, code, errb.String())
		}
	}
}

// The kill command reaches its own code and never the helper's flags. Only
// refused calls are made here: an accepted one would end the test's own user.
func TestRunKillUIDMode(t *testing.T) {
	for _, args := range [][]string{{"kill-uid"}, {"kill-uid", "0"}} {
		g := &gateCall{}
		var out, errb bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errb, g.fn); code != 1 || errb.String() != "kill-uid: refused\n" || out.Len() != 0 {
			t.Fatalf("%q: exit %d stderr %q", args, code, errb.String())
		}
	}
}

// The tree export runs only with its three arguments; a wrong call is an error
// on one line and never reaches the helper's own flags.
func TestRunExportTreeMode(t *testing.T) {
	g := &gateCall{}
	var out, errb bytes.Buffer
	if code := run([]string{"export-tree", "only-one"}, strings.NewReader(""), &out, &errb, g.fn); code == 0 || strings.Count(errb.String(), "\n") != 1 || out.Len() != 0 {
		t.Fatalf("export-tree with one argument: exit %d stderr %q", code, errb.String())
	}
}
