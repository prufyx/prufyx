// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/extractpack"
	"github.com/prufyx/prufyx/cli/internal/extract/inventory"
)

// lineList is a repeatable string flag.
type lineList []string

func (l *lineList) String() string     { return strings.Join(*l, ",") }
func (l *lineList) Set(v string) error { *l = append(*l, v); return nil }

func cmdApply(args []string, existing []string, stdout, stderr io.Writer) (int, error) {
	f := flag.NewFlagSet("extract apply", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var runDir, pack string
	var withdraw, rulesOnly, quietOnly, renew bool
	var only lineList
	f.Var(&only, "only-line", "with --renew-attestations: renew only the named line, \"<component> <line>\" (repeatable); a line the run lacks or that has nothing to renew is refused")
	f.BoolVar(&rulesOnly, "rules-only", false, "apply the run's rules only: no attestations, no schema change")
	f.BoolVar(&quietOnly, "quiet-lines-only", false, "apply only the run's empty-list line attestations for lines the pack holds no rule for; no rules")
	f.BoolVar(&renew, "renew-attestations", false, "renew mechanical rules and attestations: replace the pack's mechanical attestations and rules of the same extractor that the run re-derived with a later derivedAt (attestations: same scope, completeness and rule ids, releases may only grow; rules at a newer build: identical but for the provenance fields, same source ids; rules at the same build: only the dates differ, later validUntil, lease not longer; at the same build an entry that differs only in its dates and would not end later is kept as stored)")
	f.StringVar(&runDir, "out", "", "run output directory (from extract run)")
	f.StringVar(&pack, "pack", "", "rule pack file to edit in place")
	f.BoolVar(&withdraw, "withdraw", false, "withdraw the rules the run no longer produces instead of adding its rules")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || runDir == "" || pack == "" {
		return 2, errors.New("command rejected\n" + usage)
	}
	if rulesOnly && withdraw {
		return 2, errors.New("command rejected: --rules-only does not combine with --withdraw\n" + usage)
	}
	if quietOnly && (withdraw || rulesOnly) {
		return 2, errors.New("command rejected: --quiet-lines-only does not combine with --withdraw or --rules-only\n" + usage)
	}
	if renew && (withdraw || rulesOnly || quietOnly) {
		return 2, errors.New("command rejected: --renew-attestations does not combine with --withdraw, --rules-only or --quiet-lines-only\n" + usage)
	}
	if len(only) > 0 && !renew {
		return 2, errors.New("command rejected: --only-line requires --renew-attestations\n" + usage)
	}
	rep, err := extractpack.Apply(extractpack.Options{PackPath: pack, RunDir: runDir, Withdraw: withdraw, RulesOnly: rulesOnly, QuietOnly: quietOnly, RenewAttestations: renew, OnlyLines: only, ExistingRules: existing})
	if errors.Is(err, extractpack.ErrStale) {
		fmt.Fprintf(stderr, "extract: %v\n", err)
		return 3, nil
	}
	if err != nil {
		return 2, err
	}
	if withdraw {
		fmt.Fprintf(stdout, "withdrawn %d rule(s)\n", len(rep.Withdrawn))
		for _, id := range rep.Withdrawn {
			fmt.Fprintln(stdout, "withdrawn "+id)
		}
		return 0, nil
	}
	fmt.Fprintf(stdout, "added %d rule(s), %d already present, %d attestation(s) added, %d already present\n", len(rep.Added), len(rep.Unchanged), len(rep.AttAdded), len(rep.AttUnchanged))
	for _, id := range rep.Added {
		fmt.Fprintln(stdout, "added "+id)
	}
	for _, k := range rep.AttAdded {
		fmt.Fprintln(stdout, "attested "+k)
	}
	if len(rep.AttRenewed) > 0 {
		fmt.Fprintf(stdout, "renewed %d attestation(s)\n", len(rep.AttRenewed))
		for _, k := range rep.AttRenewed {
			fmt.Fprintln(stdout, "renewed "+k)
		}
	}
	if len(rep.RenewedRules) > 0 {
		fmt.Fprintf(stdout, "renewed %d rule(s)\n", len(rep.RenewedRules))
		for _, id := range rep.RenewedRules {
			fmt.Fprintln(stdout, "renewed rule "+id)
		}
	}
	if len(rep.Kept) > 0 || len(rep.AttKept) > 0 {
		fmt.Fprintf(stdout, "kept %d rule(s) and %d attestation(s) as stored: the new end would not be later\n", len(rep.Kept), len(rep.AttKept))
		for _, id := range rep.Kept {
			fmt.Fprintln(stdout, "kept rule "+id)
		}
		for _, k := range rep.AttKept {
			fmt.Fprintln(stdout, "kept "+k)
		}
	}
	for _, r := range rep.RemediationRenewed {
		fmt.Fprintf(stdout, "%s %s: %q -> %q (%s -> %s)\n", r.Kind, r.RuleID, r.Before, r.After, r.ExtractorFrom, r.ExtractorTo)
	}
	for _, k := range rep.AttSkipped {
		fmt.Fprintln(stdout, "skipped "+k)
	}
	if rep.SchemaFrom != rep.SchemaTo {
		fmt.Fprintf(stdout, "schema %s -> %s\n", rep.SchemaFrom, rep.SchemaTo)
	}
	return 0, nil
}

// cmdSupersede replaces reviewed rules by the run's rules. A refusal (exit
// 3) writes nothing and prints nothing on stdout.
func cmdSupersede(args []string, existing []string, stdout, stderr io.Writer) (int, error) {
	f := flag.NewFlagSet("extract supersede", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var runDir, pack string
	f.StringVar(&runDir, "out", "", "run output directory (from extract run)")
	f.StringVar(&pack, "pack", "", "rule pack file to edit in place")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || runDir == "" || pack == "" {
		return 2, errors.New("command rejected\n" + usage)
	}
	rep, err := extractpack.Supersede(extractpack.Options{PackPath: pack, RunDir: runDir, ExistingRules: existing})
	if errors.Is(err, extractpack.ErrSupersede) || errors.Is(err, extractpack.ErrForeignChange) || errors.Is(err, extractpack.ErrCollision) {
		fmt.Fprintf(stderr, "extract: %v\n", err)
		return 3, nil
	}
	if err != nil {
		return 2, err
	}
	doc, err := rep.Map()
	if err != nil {
		return 2, err
	}
	_, err = stdout.Write(doc)
	return 0, err
}

func cmdInventory(args []string, stdout, stderr io.Writer) (int, error) {
	var c common
	var repoArg, commit string
	f := flags("extract inventory", &c, true)
	f.StringVar(&repoArg, "repo", "", "repository, owner/name (github.com assumed) or github.com/owner/name")
	f.StringVar(&commit, "commit", "", "full commit SHA")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || c.extractor == "" || repoArg == "" || commit == "" || c.out != "" {
		return 2, errors.New("command rejected\n" + usage)
	}
	if len(repoArg) > 0 && len(repoArg) < 200 && countSlashes(repoArg) == 1 {
		repoArg = "github.com/" + repoArg
	}
	repo, err := extract.ParseRepo(repoArg)
	if err != nil {
		return 2, err
	}
	_, ex, src, _, err := c.open()
	if err != nil {
		return 2, err
	}
	ctx, stop := signalContext()
	defer stop()
	doc, err := inventory.Build(ctx, ex, src, repo, commit)
	if inc, ok := inventory.IsIncomplete(err); ok {
		fmt.Fprintln(stderr, inc.Error())
		return 3, nil
	}
	if err != nil {
		return 2, err
	}
	_, err = stdout.Write(doc)
	return 0, err
}

func countSlashes(s string) int {
	n := 0
	for _, r := range s {
		if r == '/' {
			n++
		}
	}
	return n
}
