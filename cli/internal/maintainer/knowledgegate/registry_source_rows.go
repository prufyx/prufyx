// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The rules of the source tokens of the repository authority file, held to
// whoever signs the change. A row of a source with a rule is judged by it when
// an owner signs the change as when a bot does; the token is provenance only
// and the gate does not fetch the record. The rules are a guard against a
// mistake of the signer, not a boundary: a row of any other token is held to
// nothing but the signature.

// projectRegistryRowSource is the source token of the rows made by the export of
// the project registry.
const projectRegistryRowSource = "project-registry"

// authorityChange is a change of the authority file read from the base tree and
// the head's file, with the rows of one source the change adds or changes.
type authorityChange struct {
	base      Tree
	touched   int
	baseRows  []authorityRow
	baseRepos map[string]extract.RepoRef
	headRows  []authorityRow
	headRepos map[string]extract.RepoRef
	fresh     []authorityRow
}

// authorityKnownSources is the list of source tokens the gate knows, each with
// the rule that holds its rows (nil: none beyond the form and the signer's own).
// A token a bot row may carry is on botAuthoritySources as well.
var authorityKnownSources = map[string]func(authorityChange) error{
	botAuthorityRowSource:    nil,
	projectRegistryRowSource: projectRegistryRule,
}

// authorityRowSourceRules holds the rows a change of the authority file adds or
// changes to the rule of their source, whoever signs it. touched is the number
// of gate files the change touches.
func authorityRowSourceRules(base, head Tree, touched int) error {
	headRaw, err := head.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the head authority file is unreadable: %s", logSafe(err.Error()))
	}
	if headRaw == nil {
		return nil
	}
	headRows, headRepos, headErr := authorityRowsOf(headRaw)
	if headErr != nil {
		// A file that does not parse is refused by the lines check; a rule
		// never reads it, so a token it carries is refused here as well.
		for token, rule := range authorityKnownSources {
			if rule != nil && bytes.Contains(headRaw, []byte(`"`+token+`"`)) {
				return fmt.Errorf("the head authority file is not valid, so no %s row can be judged: %s", token, logSafe(headErr.Error()))
			}
		}
		return nil
	}
	baseRaw, err := base.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the base authority file is unreadable: %s", logSafe(err.Error()))
	}
	var baseRows []authorityRow
	var baseRepos map[string]extract.RepoRef
	var baseErr error
	if baseRaw != nil {
		baseRows, baseRepos, baseErr = authorityRowsOf(baseRaw)
	}
	inBase := make(map[string]authorityRow, len(baseRows))
	for _, r := range baseRows {
		inBase[r.Slug] = r
	}
	fresh := map[string][]authorityRow{}
	var order []string
	for _, r := range headRows {
		if b, ok := inBase[r.Slug]; ok && b == r {
			continue
		}
		if rule, known := authorityKnownSources[r.Source]; known && rule != nil {
			if fresh[r.Source] == nil {
				order = append(order, r.Source)
			}
			fresh[r.Source] = append(fresh[r.Source], r)
		}
	}
	for _, token := range order {
		if baseErr != nil {
			return fmt.Errorf("the base authority file is not valid, so no %s row may be appended: %s", token, logSafe(baseErr.Error()))
		}
		c := authorityChange{base: base, touched: touched, baseRows: baseRows, baseRepos: baseRepos, headRows: headRows, headRepos: headRepos, fresh: fresh[token]}
		if err := authorityKnownSources[token](c); err != nil {
			return err
		}
	}
	return nil
}

// projectRegistryRule holds a batch with rows of the project registry source: the
// file alone in its change, an append only, no row of another source beside
// them, at most botAuthorityRowsCap rows, and for each row never a replacement,
// the row scope of a slug (C1, C2 of the bot rule) and a repository no other
// slug names.
func projectRegistryRule(c authorityChange) error {
	const token = projectRegistryRowSource
	if c.touched != 1 {
		return errors.New("a " + token + " batch covers the repository authority file alone, not together with another gate file")
	}
	inBase := make(map[string]bool, len(c.baseRows))
	inHead := make(map[string]authorityRow, len(c.headRows))
	for _, r := range c.baseRows {
		inBase[r.Slug] = true
	}
	for _, r := range c.headRows {
		inHead[r.Slug] = r
	}
	for _, r := range c.fresh {
		if inBase[r.Slug] {
			return fmt.Errorf("a %s row may not replace the base row of %s", token, logSafe(r.Slug))
		}
	}
	for _, r := range c.baseRows {
		if inHead[r.Slug] != r {
			return fmt.Errorf("a %s batch only appends: the base row of %s is changed or removed", token, logSafe(r.Slug))
		}
	}
	for _, r := range c.headRows {
		if !inBase[r.Slug] && r.Source != token {
			return fmt.Errorf("a %s batch appends no row of another source (%s)", token, logSafe(r.Slug))
		}
	}
	if len(c.fresh) > botAuthorityRowsCap {
		return fmt.Errorf("a %s batch appends %d rows, more than the cap of %d", token, len(c.fresh), botAuthorityRowsCap)
	}
	pin, err := basePinEntries(c.base)
	if err != nil {
		return err
	}
	resolved, listed, err := landscapeRepositories(c.base)
	if err != nil {
		return fmt.Errorf("the base landscape is not readable, so no %s row may be appended: %s", token, logSafe(err.Error()))
	}
	named, err := authorityNamed(c.baseRepos, pin, resolved)
	if err != nil {
		return err
	}
	newRows := map[string]string{}
	for _, r := range c.fresh {
		if err := authorityRowScope(r.Slug, pin, resolved, listed); err != nil {
			return fmt.Errorf("a %s row: %w", token, err)
		}
		key := c.headRepos[r.Slug].Key
		if who, ok := named[key]; ok {
			return fmt.Errorf("a %s row may not name the repository %s, already named by %s", token, logSafe(key), logSafe(who))
		}
		if other, ok := newRows[key]; ok {
			return fmt.Errorf("the repository %s is named by more than one %s row (%s and %s)", logSafe(key), token, logSafe(other), logSafe(r.Slug))
		}
		newRows[key] = logSafe(r.Slug)
	}
	return nil
}
