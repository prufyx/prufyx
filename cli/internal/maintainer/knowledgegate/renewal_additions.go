// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// While the renewal switch is on, the factory automation renews nothing: a
// renewal is the renewal automation's alone. Everything else it may do before
// the switch it may do after it, on the proof any change needs. What it adds
// must be new: an addition is admitted only when it is re-derived, is the
// factory's alone, and is a rule whose ID no pack of the base holds, or a line
// attestation or served list whose record ID never appeared in any commit
// reachable from the base, so that removing a record in one change and adding
// it again in the next does not renew it.

// HistoryContext names the repository that holds the base's history.
type HistoryContext struct {
	// GitDir is a repository holding BaseCommit and its whole history (a
	// shallow one is refused).
	GitDir string
	// BaseCommit is the commit the base tree was exported from.
	BaseCommit string
}

// factoryAlone says why the change is not the factory automation's alone, or
// "".
func factoryAlone(opts Options, state renewalState) string {
	switch {
	case state.err != nil:
		return state.err.Error()
	case state.sw.FactoryIdentity != opts.BotLogin:
		return "the switch's factory identity is not the automation account this gate is configured with"
	case opts.Author != opts.BotLogin || opts.Sender != opts.BotLogin:
		return "the author and the sender are not both the factory automation"
	}
	if reasons := commitListReasons(opts, opts.BotLogin, true, "the factory automation"); len(reasons) > 0 {
		return strings.Join(reasons, "; ")
	}
	return ""
}

// factoryChangeRefusal says why a loosening change of the factory automation
// is refused while the renewal switch is on, or "".
//
// The switch routes renewals only. A change the factory automation may make
// before the switch it may make after it, on the proof any change needs. Three
// kinds are looked at here: an addition, which must be new and re-derived; a
// change of an existing rule, line attestation or served list, which must say
// something else than the base (factoryRenewalRefusal); and the pack member an
// onboarding batch admitted, which moves with a batch signed and checked as
// before the switch. Anything else is refused as it was.
func factoryChangeRefusal(c *Change, cls *Classification, opts Options, state renewalState, history func() (map[string]bool, error)) string {
	if why := factoryAlone(opts, state); why != "" {
		return why
	}
	rule := c.Section == "" && c.Member == "" && c.base == nil && c.head != nil && !c.isSupersede()
	listed := (c.Section == sectionAttestations || c.Section == sectionServed) && c.rbase == nil && c.rhead != nil
	existing := (c.Section == "" && c.Member == "" && c.base != nil && c.head != nil) ||
		((c.Section == sectionAttestations || c.Section == sectionServed) && c.rbase != nil && c.rhead != nil)
	switch {
	case rule, listed:
		if !c.OK || c.Proof != ProofRederived {
			return "its additions are admitted only when re-derived"
		}
	case existing:
		return factoryRenewalRefusal(c)
	case c.Member != "" && c.OK && c.Proof == ProofOnboarding:
		return ""
	default:
		return "it may only add a new rule, line attestation or served list, or change an existing one otherwise than by a renewal"
	}
	if rule {
		for _, pack := range cls.base {
			if pack.Entries[c.RuleID] != nil {
				return "the base already holds a rule of this ID"
			}
		}
		return ""
	}
	seen, err := history()
	switch {
	case err != nil:
		return "the base history is unavailable, so a new record cannot be told from a removed one: " + err.Error()
	case seen[c.RuleID]:
		return "this record appeared in the base history: it was removed, and adding it again would renew it"
	}
	return ""
}

// factoryRenewalRefusal says why a change of an existing rule, line attestation
// or served list is refused to the factory automation, or "". It must be a
// mechanical record in force on both sides under one extractor, and it must
// say something else than the base: a change that differs in its times and,
// under a new build of the extractor, in the extractor's build, and in nothing
// else, is a renewal. It is one whether or not a class admits it and whether
// the base is still in force or lapsed, so the class and clock checks of
// renewalClassOf do not apply here.
func factoryRenewalRefusal(c *Change) string {
	s, why := renewalShapeOf(c)
	if why != "" {
		return why
	}
	fields := []string{"derivedAt", "reviewedAt", "validUntil"}
	newBuild := s.extractor[0].Version != s.extractor[1].Version || s.extractor[0].CodeDigest != s.extractor[1].CodeDigest
	if newBuild {
		fields = append(fields, "extractor")
	}
	if !s.same(fields) {
		return ""
	}
	if newBuild {
		return "it renews nothing while the renewal switch is on: only the times of an existing record and its extractor's build differ from the base"
	}
	return "it renews nothing while the renewal switch is on: only the times of an existing record differ from the base"
}

// recordHistory returns the ID of every line attestation and served list any
// commit reachable from the base ever held in a pack that carries records, at
// the pack's present path. Anything it cannot read is an error, never an
// absent record.
func recordHistory(ctx context.Context, h *HistoryContext, layout Layout, base Tree) (map[string]bool, error) {
	if h == nil || h.GitDir == "" || !shaRE.MatchString(h.BaseCommit) {
		return nil, errors.New("no history repository and base commit were given")
	}
	g := &OnboardingGitContext{GitDir: h.GitDir}
	shallow, err := admissionGit(ctx, g, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(shallow)) != "false" {
		return nil, errors.New("the history repository is shallow")
	}
	if got, err := admissionObject(ctx, g, h.BaseCommit+"^{commit}"); err != nil || got != h.BaseCommit {
		return nil, errors.New("the history repository does not hold the base commit")
	}
	var paths []string
	for _, spec := range layout.Packs {
		if !spec.Records {
			continue
		}
		// The history is the base's only when it holds the base's pack.
		want, err := base.Read(spec.Path, MaxFileBytes)
		if err != nil {
			return nil, err
		}
		have, err := admissionGit(ctx, g, "cat-file", "blob", h.BaseCommit+":"+spec.Path)
		if err != nil || !bytes.Equal(want, have) {
			return nil, fmt.Errorf("%s of the base commit is not the base tree's", spec.Path)
		}
		paths = append(paths, spec.Path)
	}
	if len(paths) == 0 {
		return nil, errors.New("no pack carries records")
	}
	// Every parent of every merge, with no history simplification: a record a
	// merged branch held counts even when the merge dropped it.
	log, err := admissionGit(ctx, g, append([]string{"log", "--root", "-m", "--full-history", "--no-renames", "--no-abbrev", "--no-ext-diff", "--no-textconv", "--raw", "--format=", h.BaseCommit, "--"}, paths...)...)
	if err != nil {
		return nil, err
	}
	blobs := map[string]bool{}
	for _, line := range strings.Split(string(log), "\n") {
		if line == "" {
			continue
		}
		// ":<old mode> <new mode> <old object> <new object> <status>\t<path>"
		meta, _, found := strings.Cut(line, "\t")
		fields := strings.Fields(strings.TrimPrefix(meta, ":"))
		if !found || !strings.HasPrefix(line, ":") || strings.HasPrefix(line, "::") || len(fields) != 5 {
			return nil, errors.New("unexpected history entry")
		}
		for i, mode := range fields[:2] {
			object := fields[2+i]
			switch {
			case mode == "000000":
			case (mode == "100644" || mode == "100755") && shaRE.MatchString(object):
				blobs[object] = true
			default:
				return nil, errors.New("a pack in the history is not a plain file")
			}
		}
	}
	if len(blobs) == 0 {
		return nil, errors.New("the history holds no version of a pack")
	}
	seen := map[string]bool{}
	for object := range blobs {
		raw, err := admissionGit(ctx, g, "cat-file", "blob", object)
		if err != nil {
			return nil, err
		}
		if err := addRecordIDs(raw, seen); err != nil {
			return nil, fmt.Errorf("pack version %s: %w", object, err)
		}
	}
	return seen, nil
}

// addRecordIDs adds the record IDs of one version of a pack. It reads only the
// members that make an ID, so older schemas are read too, and refuses whatever
// leaves an ID in doubt.
func addRecordIDs(raw []byte, seen map[string]bool) error {
	if err := strictjson.Check(raw); err != nil {
		return err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return errors.New("not a JSON object")
	}
	for name, section := range members {
		attestations := strings.EqualFold(name, sectionAttestations)
		if !attestations && !strings.EqualFold(name, sectionServed) {
			continue
		}
		var items []struct {
			Component  string `json:"component"`
			FactFamily string `json:"factFamily"`
			Line       string `json:"line"`
		}
		if err := json.Unmarshal(section, &items); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, item := range items {
			switch {
			case item.Component == "" || item.Line == "" || (attestations && item.FactFamily == ""):
				return fmt.Errorf("%s: a record without its scope", name)
			case attestations:
				seen[evidencerepin.LineAttestationRecordID(item.Component, item.FactFamily, item.Line)] = true
			default:
				seen[evidencerepin.ServedListRecordID(item.Component, item.Line)] = true
			}
		}
	}
	return nil
}
