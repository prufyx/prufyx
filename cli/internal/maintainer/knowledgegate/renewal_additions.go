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

// While the renewal switch is on, the factory automation may still add new
// knowledge: it renews nothing. An addition is admitted only when it is
// re-derived, is the factory's alone, and is new: a rule whose ID no pack of
// the base holds, or a line attestation or served list whose record ID never
// appeared in any commit reachable from the base, so that removing a record in
// one change and adding it again in the next does not renew it.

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

// factoryAdditionRefusal says why a loosening change of the factory automation
// is not an admitted addition, or "".
func factoryAdditionRefusal(c *Change, cls *Classification, opts Options, state renewalState, history func() (map[string]bool, error)) string {
	if why := factoryAlone(opts, state); why != "" {
		return why
	}
	rule := c.Section == "" && c.Member == "" && c.base == nil && c.head != nil && !c.isSupersede()
	listed := (c.Section == sectionAttestations || c.Section == sectionServed) && c.rbase == nil && c.rhead != nil
	switch {
	case !rule && !listed:
		return "it may only add a new rule, line attestation or served list"
	case !c.OK || c.Proof != ProofRederived:
		return "its additions are admitted only when re-derived"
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
