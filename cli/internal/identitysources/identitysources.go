// SPDX-License-Identifier: AGPL-3.0-only

// Package identitysources builds the one set of project identities that every
// source holds, so a project of the community identity list can be held
// against all of them: the CNCF landscape catalog with its extra components,
// the custom-resource table, the sub-project overlay, the project registry
// and the project names of the image table.
//
// The sources live in packages that cannot see each other (the image table
// imports the catalogue, the overlay is a repository file and not compiled
// in), so this package sits above them. A new source is added in Build, or the
// test that names every source fails.
//
// The catalogue wins: a list row that clashes is refused (Check), and a
// catalogue refresh removes the row in the same change with Drop.
package identitysources

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/imageidentity"
)

// Sources not readable from the catalogue package.
const (
	SourceOverlay = "CNCF sub-project overlay"
	SourceImages  = "image table"
)

// ErrSources reports a source that cannot be read; nothing is decided from a
// set that is not complete.
var ErrSources = errors.New("identity sources: a source cannot be read")

// Build returns the set of slugs and components every source holds. overlay is
// the bytes of the sub-project overlay file (cncfcheck.SubprojectsFile; nil
// when the caller has no such file). A source that cannot be read is an error.
func Build(overlay []byte) (communityidentity.Taken, error) {
	taken, err := cncfcheck.CatalogTaken()
	if err != nil {
		return communityidentity.Taken{}, ErrSources
	}
	table, err := imageidentity.Load()
	if err != nil {
		return communityidentity.Taken{}, ErrSources
	}
	images := make([]string, 0, len(table.Records))
	for _, record := range table.Records {
		images = append(images, record.Project)
	}
	if err := Complete(&taken, overlay, images); err != nil {
		return communityidentity.Taken{}, err
	}
	return taken, nil
}

// Complete adds the sub-project overlay and the project names of the image
// table to a set that holds the catalogue sources. A nil set is an error; a
// zero set is filled in place. The set must come from CatalogTaken (Build does
// that): a zero set holds nothing but the overlay and the image projects, so
// a clash with the landscape, the custom-resource table or the project
// registry is not seen in it.
func Complete(taken *communityidentity.Taken, overlay []byte, imageProjects []string) error {
	if taken == nil {
		return ErrSources
	}
	if overlay != nil {
		var doc struct {
			Rows []struct {
				Slug          string `json:"slug"`
				RepositoryURL string `json:"repositoryURL"`
			} `json:"rows"`
		}
		if json.Unmarshal(overlay, &doc) != nil || len(doc.Rows) == 0 {
			return ErrSources
		}
		for _, row := range doc.Rows {
			rest, found := strings.CutPrefix(row.RepositoryURL, "https://github.com/")
			// A trailing slash and a ".git" suffix name the same repository: the
			// component is held without them, so a list row cannot slip past a
			// clash by the spelling of the address.
			rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
			if !found || row.Slug == "" || rest == "" || strings.HasSuffix(rest, "/") {
				return ErrSources
			}
			taken.AddSlug(SourceOverlay, row.Slug)
			taken.AddComponent(SourceOverlay, "pkg:github/"+rest)
		}
	}
	for _, project := range imageProjects {
		taken.AddSlug(SourceImages, project)
	}
	return nil
}

// Check refuses a list when a slug or component of any row is held by a
// source. Every clash is one *communityidentity.Refusal in the joined error.
func Check(list communityidentity.List, taken communityidentity.Taken) error {
	clashes := list.Clashes(taken)
	if len(clashes) == 0 {
		return nil
	}
	errs := make([]error, len(clashes))
	for i, c := range clashes {
		errs[i] = c
	}
	return errors.Join(errs...)
}

// CheckShipped holds the list compiled into the program against every source.
func CheckShipped(overlay []byte) error {
	taken, err := Build(overlay)
	if err != nil {
		return err
	}
	return Check(communityidentity.Shipped(), taken)
}

// CheckFile holds an identities file (the one of a tree, which may differ from
// the one compiled into the program) against every source. A file that does not
// load is refused with the loader's typed refusal.
func CheckFile(raw, overlay []byte) error {
	list, err := communityidentity.Parse(raw)
	if err != nil {
		return err
	}
	taken, err := Build(overlay)
	if err != nil {
		return err
	}
	return Check(list, taken)
}

// DropClashing is the catalogue-wins step of a refresh: it returns the
// identities file without the rows a source holds and the slugs removed. A
// refresh writes the result in the same change that changes the catalogue.
func DropClashing(raw, overlay []byte) (out []byte, dropped []string, err error) {
	taken, err := Build(overlay)
	if err != nil {
		return nil, nil, err
	}
	return communityidentity.Drop(raw, taken)
}
