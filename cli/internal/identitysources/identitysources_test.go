// SPDX-License-Identifier: AGPL-3.0-only

package identitysources

import (
	"errors"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/communityidentity"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

func overlayFile(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../cncfcheck/data/cncf-subprojects.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rowOf(t *testing.T, owner, name string) communityidentity.Identity {
	t.Helper()
	slug, refusal := communityidentity.ComputeSlug(owner, name)
	if refusal != nil {
		t.Fatalf("%s/%s: %v", owner, name, refusal)
	}
	repository := "https://github.com/" + owner + "/" + name
	return communityidentity.Identity{Slug: slug, Repository: repository, RepositoryID: 42, License: "Apache-2.0", LicenseSource: repository + "/blob/" + commit + "/LICENSE"}
}

func listOf(t *testing.T, rows ...communityidentity.Identity) communityidentity.List {
	t.Helper()
	l, err := communityidentity.NewList(rows)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// wantClash requires that the list is refused and that the refusal names the
// source.
func wantClash(t *testing.T, row communityidentity.Identity, taken communityidentity.Taken, source string) {
	t.Helper()
	err := Check(listOf(t, row), taken)
	var refusal *communityidentity.Refusal
	if !errors.As(err, &refusal) || refusal.Kind != communityidentity.KindClash || !errors.Is(err, communityidentity.ErrRefused) || !strings.Contains(err.Error(), source) {
		t.Fatalf("%s must clash with the %s: %v", row.Display(), source, err)
	}
}

func TestShippedListClashesWithNoSource(t *testing.T) {
	if err := CheckShipped(overlayFile(t)); err != nil {
		t.Fatal(err)
	}
	if communityidentity.Shipped().Len() != 0 {
		t.Fatal("the list ships empty")
	}
}

// One refusal per identity source, each by a project the source really holds.
func TestOneRefusalPerSource(t *testing.T) {
	taken, err := Build(overlayFile(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("custom-resource table", func(t *testing.T) {
		component := firstComponent(t, taken, cncfcheck.SourceTable)
		wantClash(t, rowFromComponent(t, component), taken, cncfcheck.SourceTable)
	})
	t.Run("landscape", func(t *testing.T) {
		component := firstComponent(t, taken, cncfcheck.SourceLandscape)
		wantClash(t, rowFromComponent(t, component), taken, cncfcheck.SourceLandscape)
	})
	t.Run("project registry, grafana/grafana", func(t *testing.T) {
		wantClash(t, rowOf(t, "grafana", "grafana"), taken, cncfcheck.SourceRegistry)
	})
	t.Run("sub-project overlay, kubernetes-sigs/external-dns", func(t *testing.T) {
		wantClash(t, rowOf(t, "kubernetes-sigs", "external-dns"), taken, SourceOverlay)
	})
	t.Run("a slug of the table", func(t *testing.T) {
		synthetic := communityidentity.NewTaken()
		synthetic.AddSlug(cncfcheck.SourceTable, "acme-widget")
		wantClash(t, rowOf(t, "acme", "widget"), synthetic, cncfcheck.SourceTable)
	})
	t.Run("a slug of the landscape", func(t *testing.T) {
		synthetic := communityidentity.NewTaken()
		synthetic.AddSlug(cncfcheck.SourceLandscape, "acme-widget")
		wantClash(t, rowOf(t, "acme", "widget"), synthetic, cncfcheck.SourceLandscape)
	})
	t.Run("landscape extra components", func(t *testing.T) {
		synthetic := communityidentity.NewTaken()
		synthetic.AddComponent(cncfcheck.SourceLandscapeComponents, "pkg:github/acme/widget")
		wantClash(t, rowOf(t, "acme", "widget"), synthetic, cncfcheck.SourceLandscapeComponents)
	})
	t.Run("image table project name", func(t *testing.T) {
		synthetic := communityidentity.NewTaken()
		if err := Complete(&synthetic, nil, []string{"acme-widget"}); err != nil {
			t.Fatal(err)
		}
		wantClash(t, rowOf(t, "acme", "widget"), synthetic, SourceImages)
	})
	t.Run("a slug of the image table is held", func(t *testing.T) {
		table := communityidentity.NewTaken()
		if err := Complete(&table, nil, []string{"acme-widget"}); err != nil {
			t.Fatal(err)
		}
		if source, held := table.SlugSource("acme-widget"); !held || source != SourceImages {
			t.Fatalf("%q %v", source, held)
		}
	})
	t.Run("a project of no source is not refused", func(t *testing.T) {
		if err := Check(listOf(t, rowOf(t, "acme", "widget")), taken); err != nil {
			t.Fatal(err)
		}
	})
}

func TestBuildNamesEveryRealSource(t *testing.T) {
	taken, err := Build(overlayFile(t))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, source := range taken.Slugs() {
		seen[source] = true
	}
	for _, source := range taken.Components() {
		seen[source] = true
	}
	// Every source with a slug or component of its own is in the set; a new
	// source added to Build belongs in this list.
	for _, want := range []string{cncfcheck.SourceLandscape, cncfcheck.SourceTable, cncfcheck.SourceRegistry, SourceOverlay} {
		if !seen[want] {
			t.Errorf("the set holds nothing of the %s", want)
		}
	}
}

func TestSourceThatCannotBeReadRefuses(t *testing.T) {
	for _, bad := range [][]byte{[]byte(`{`), []byte(`{"rows":[]}`), []byte(`{"rows":[{"slug":"a","repositoryURL":"https://example.com/x/y"}]}`)} {
		if err := Complete(&communityidentity.Taken{}, bad, nil); !errors.Is(err, ErrSources) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestDropClashingCatalogueWins(t *testing.T) {
	clash := rowOf(t, "grafana", "grafana")
	clash.RepositoryID = 43
	list := listOf(t, rowOf(t, "acme", "widget"), clash)
	raw, err := communityidentity.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	out, dropped, err := DropClashing(raw, overlayFile(t))
	if err != nil || len(dropped) != 1 || dropped[0] != "grafana-grafana" {
		t.Fatalf("%v %v", dropped, err)
	}
	kept, err := communityidentity.Parse(out)
	if err != nil || kept.Len() != 1 {
		t.Fatalf("%v", err)
	}
	// The result no longer clashes: the refresh that wrote it passes the check.
	taken, err := Build(overlayFile(t))
	if err != nil || Check(kept, taken) != nil {
		t.Fatalf("%v", err)
	}
}

// firstComponent is the first GitHub component of a source, in order.
func firstComponent(t *testing.T, taken communityidentity.Taken, source string) string {
	t.Helper()
	var all []string
	for component, held := range taken.Components() {
		if held == source && strings.HasPrefix(component, "pkg:github/") {
			all = append(all, component)
		}
	}
	sort.Strings(all)
	for _, component := range all {
		if _, ok := rowFromComponentOK(component); ok {
			return component
		}
	}
	t.Fatalf("the %s holds no GitHub component a row can name", source)
	return ""
}

func rowFromComponentOK(component string) (communityidentity.Identity, bool) {
	owner, name, found := strings.Cut(strings.TrimPrefix(component, "pkg:github/"), "/")
	if !found {
		return communityidentity.Identity{}, false
	}
	slug, refusal := communityidentity.ComputeSlug(owner, name)
	if refusal != nil {
		return communityidentity.Identity{}, false
	}
	repository := "https://github.com/" + owner + "/" + name
	row := communityidentity.Identity{Slug: slug, Repository: repository, RepositoryID: 42, License: "Apache-2.0", LicenseSource: repository + "/blob/" + commit + "/LICENSE"}
	if _, err := communityidentity.NewList([]communityidentity.Identity{row}); err != nil {
		return communityidentity.Identity{}, false
	}
	return row, true
}

func rowFromComponent(t *testing.T, component string) communityidentity.Identity {
	t.Helper()
	row, ok := rowFromComponentOK(component)
	if !ok {
		t.Fatalf("%s is not a repository a row can name", component)
	}
	return row
}

// An overlay address with a trailing slash or a ".git" suffix names the same
// repository: a list row of that repository clashes with it all the same.
func TestOverlayComponentIsHeldWithoutGitSuffixAndSlash(t *testing.T) {
	for _, address := range []string{
		"https://github.com/acme/widget",
		"https://github.com/acme/widget/",
		"https://github.com/acme/widget.git",
		"https://github.com/acme/widget.git/",
	} {
		overlay := []byte(`{"rows":[{"slug":"acme-widget-overlay","repositoryURL":"` + address + `"}]}`)
		var taken communityidentity.Taken
		if err := Complete(&taken, overlay, nil); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		row := rowOf(t, "acme", "widget")
		row.Slug = "acme-widget"
		wantClash(t, row, taken, SourceOverlay)
	}
}

// A zero set handed to Complete keeps what was added; nil is refused.
func TestCompleteFillsAZeroSetAndRefusesNil(t *testing.T) {
	var zero communityidentity.Taken
	if err := Complete(&zero, nil, []string{"acme-widget"}); err != nil {
		t.Fatal(err)
	}
	if source, held := zero.SlugSource("acme-widget"); !held || source != SourceImages {
		t.Fatalf("a zero set lost what was added: %q %v", source, held)
	}
	if err := Complete(nil, nil, []string{"acme-widget"}); !errors.Is(err, ErrSources) {
		t.Fatalf("nil set: %v", err)
	}
}
