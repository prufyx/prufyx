// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The row rule of a bot gatePaths approval of the repository authority file. A
// bot approval is valid for the file only when the head APPENDS rows to the
// BASE's file:
//
//   - the base file is strictly valid (an absent file is the empty set) and so
//     is the head's, in canonical bytes, rows ascending, one plain GitHub URL a row;
//   - every base row is in the head byte for byte (nothing replaced or removed);
//   - every new row names a slug with no base row and no BOUND entry in the BASE
//     pin, so a row can never repoint a bound repository (that stays the owner's
//     replacement of R3);
//   - at least one and at most botAuthorityRowsCap new rows.
//
// Everything is read from the base tree and the head's file only; the head's
// pin and landscape are never consulted. Any other change of the file needs the
// owner key, as before.

// authorityRowsOf strictly parses an authority file into its rows in file order.
func authorityRowsOf(raw []byte) ([]authorityRow, error) {
	if _, err := parseRepositoryAuthority(raw); err != nil {
		return nil, err
	}
	var doc authorityDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc.Rows, nil
}

// botAuthorityRowsRule reports why a change of the authority file from base to
// head is not an append of rows a bot approval may cover; nil when it is one.
func botAuthorityRowsRule(base, head Tree) error {
	baseRaw, err := base.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the base authority file is unreadable: %s", logSafe(err.Error()))
	}
	headRaw, err := head.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the head authority file is unreadable: %s", logSafe(err.Error()))
	}
	var baseRows []authorityRow
	if baseRaw != nil {
		if baseRows, err = authorityRowsOf(baseRaw); err != nil {
			return fmt.Errorf("the base authority file is not valid, so no row may be appended: %s", logSafe(err.Error()))
		}
	}
	inBase := make(map[string]authorityRow, len(baseRows))
	for _, r := range baseRows {
		inBase[r.Slug] = r
	}
	if headRaw == nil {
		if len(baseRows) > 0 {
			return fmt.Errorf("row %s is removed by the change (the file is deleted)", logSafe(baseRows[0].Slug))
		}
		return errors.New("the change appends no row")
	}
	headRows, err := authorityRowsOf(headRaw)
	if err != nil {
		return fmt.Errorf("the head authority file is not valid: %s", logSafe(err.Error()))
	}
	inHead := make(map[string]authorityRow, len(headRows))
	for _, r := range headRows {
		inHead[r.Slug] = r
	}
	for _, r := range baseRows {
		h, ok := inHead[r.Slug]
		switch {
		case !ok:
			return fmt.Errorf("row %s is removed by the change", logSafe(r.Slug))
		case h != r:
			return fmt.Errorf("row %s is replaced by the change", logSafe(r.Slug))
		}
	}
	var added []string
	for _, r := range headRows {
		if _, ok := inBase[r.Slug]; !ok {
			added = append(added, r.Slug)
		}
	}
	if len(added) == 0 {
		return errors.New("the change appends no row")
	}
	if len(added) > botAuthorityRowsCap {
		return fmt.Errorf("the change appends %d rows, more than the cap of %d a bot approval covers", len(added), botAuthorityRowsCap)
	}
	bound, err := boundBasePinSlugs(base)
	if err != nil {
		return err
	}
	for _, slug := range added {
		if bound[slug] {
			return fmt.Errorf("slug %s is bound in the base pin, so its row is the owner's to replace", logSafe(slug))
		}
	}
	return nil
}

// boundBasePinSlugs is the set of slugs whose entry in the BASE pin carries a
// repository. An absent pin is the empty set; a pin that does not parse refuses.
func boundBasePinSlugs(base Tree) (map[string]bool, error) {
	raw, err := base.ReadOptional(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("the base pin is unreadable: %s", logSafe(err.Error()))
	}
	out := map[string]bool{}
	if raw == nil {
		return out, nil
	}
	f, err := coveragereport.ParseLines(raw)
	if err != nil {
		return nil, fmt.Errorf("the base pin is not valid, so bound entries cannot be told: %s", logSafe(err.Error()))
	}
	for slug, p := range f.Projects {
		if p.Repository != "" {
			out[slug] = true
		}
	}
	return out, nil
}
