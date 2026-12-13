// SPDX-License-Identifier: AGPL-3.0-only

// Command expiryledger lists every dated item of a checkout with its days
// left: rule and line-attestation evidence (grouped per ISO week), approval
// keys, the trust root, and tokens whose end date the caller passes in. It
// reads local files only, opens them read-only, makes no network call and
// never reads a secret.
//
//	expiryledger --root DIR --out FILE [--now RFC3339] [--horizon-days N] [--token NAME=RFC3339 ...]
//
// The JSON file (prufyx.io/expiry-ledger/v1) is written atomically; a text
// table sorted by end date goes to standard output. A record that cannot be
// read is listed with state unreadable, never dropped.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

type tokenFlags []Token

func (t *tokenFlags) String() string { return "" }

func (t *tokenFlags) Set(v string) error {
	name, end, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) || end == "" {
		return errors.New("want NAME=RFC3339")
	}
	if _, err := parseRFC3339(end); err != nil {
		return fmt.Errorf("token %q: end is not RFC 3339", name)
	}
	*t = append(*t, Token{Name: name, End: end})
	return nil
}

func run(args []string, stdout, stderr io.Writer, clock func() time.Time) int {
	fs := flag.NewFlagSet("expiryledger", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "checkout root (the directory that holds cli/)")
	nowFlag := fs.String("now", "", "test clock, RFC 3339 (default: one clock read)")
	horizon := fs.Int("horizon-days", 21, "days before the end that an item is due-soon")
	out := fs.String("out", "", "JSON output file (written atomically)")
	var tokens tokenFlags
	fs.Var(&tokens, "token", "NAME=RFC3339 end of a token (repeatable; the token itself is never read)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *root == "" || *out == "" || *horizon < 0 {
		fmt.Fprintln(stderr, "usage: expiryledger --root DIR --out FILE [--now RFC3339] [--horizon-days N] [--token NAME=RFC3339 ...]")
		return 2
	}
	now := clock()
	if *nowFlag != "" {
		t, err := parseRFC3339(*nowFlag)
		if err != nil {
			fmt.Fprintln(stderr, "expiryledger: --now is not RFC 3339")
			return 2
		}
		now = t
	}
	led := Build(Options{Root: *root, Now: now, HorizonDays: *horizon, Tokens: tokens})
	data, err := json.MarshalIndent(led, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "expiryledger:", err)
		return 1
	}
	if err := writeAtomic(*out, append(data, '\n')); err != nil {
		fmt.Fprintln(stderr, "expiryledger:", err)
		return 1
	}
	writeTable(stdout, led)
	return 0
}

// writeAtomic writes data to a temporary file next to path and renames it.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".expiryledger-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func writeTable(w io.Writer, led Ledger) {
	fmt.Fprintf(w, "%-20s %-56s %-10s %8s %-26s %5s  %s\n", "KIND", "ID", "ENDS", "DAYSLEFT", "STATE", "COUNT", "SOURCE")
	for _, it := range led.Items {
		days := "-"
		if it.DaysLeft != nil {
			days = fmt.Sprint(*it.DaysLeft)
		}
		ends := it.Ends
		if ends == "" {
			ends = "-"
		}
		count := ""
		if it.Count > 0 {
			count = fmt.Sprint(it.Count)
		}
		id := fmt.Sprintf("%q", it.ID)
		if it.EarliestID != "" {
			id += fmt.Sprintf(" first=%q", it.EarliestID)
		}
		fmt.Fprintf(w, "%-20s %-56s %-10s %8s %-26s %5s  %s\n", it.Kind, id, ends, days, it.State, count, it.Source)
	}
	fmt.Fprintf(w, "run %s horizon %dd rows %d records %d | %s | %s\n", led.RunAt, led.HorizonDays, led.Summary.Rows, led.Summary.Records,
		counts(led.Summary.ByKind), counts(led.Summary.ByState))
}

func counts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, " ")
}
