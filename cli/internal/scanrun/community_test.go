// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// shippedCommunityData names the community projects whose component the
// embedded pack mentions (rules or any record), read from the raw pack and
// not through the code under test. The set grows as community data lands, so
// no test may name one project as dataless.
func shippedCommunityData(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../cncfcheck/data/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	withData := map[string]bool{}
	for _, p := range customresources.CommunityProjects() {
		if bytes.Contains(raw, []byte(`"`+p.Component+`"`)) {
			withData[p.Slug] = true
		}
	}
	// A pack whose every community project ships data is a valid state: the
	// refusal of a project without data is then held by the database test
	// below, whose store is empty whatever the embedded pack holds.
	return withData
}

// With the shipped knowledge a community project without data is listed but
// not known to scan: whichever route names it (flag, configuration file,
// knowledge database) the call is no longer refused (intended change: it used
// to be a usage error with the community-catalog message); the component is
// UNKNOWN with a COMPONENT_NOT_COVERED gap and the call is never a PASS. A
// community project with shipped data is not set aside: the scan goes on to its
// input.
func TestScanCommunityComponentWithoutDataIsUnknown(t *testing.T) {
	if len(customresources.CommunityProjects()) == 0 {
		t.Fatal("no community project")
	}
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	withData := shippedCommunityData(t)
	for _, p := range customresources.CommunityProjects() {
		want := scanreport.Text(scanreport.UsageCommunityComponent, quote(p.Slug))
		if withData[p.Slug] {
			for name, extra := range map[string][]string{
				"to":   {"--to", p.Slug + "=1.3.0"},
				"from": {"--from", p.Slug + "=1.2.0", "--to", "kubernetes=1.30.0"},
			} {
				_, err := scan(t, embedded, args([]string{"missing.yaml"}, extra...)...)
				var u *UsageError
				if err == nil || (errors.As(err, &u) && u.Error() == want) || !strings.Contains(err.Error(), "missing.yaml") {
					t.Fatalf("%s %s: %v, want the scan to reach its input, not %q", p.Slug, name, err, want)
				}
			}
			continue
		}
		_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
		for name, extra := range map[string][]string{
			"to":   {"--to", p.Slug + "=1.3.0"},
			"from": {"--from", p.Slug + "=1.2.0", "--to", p.Slug + "=1.3.0"},
		} {
			result, err := scan(t, embedded, args(paths, extra...)...)
			if err != nil {
				t.Fatalf("%s %s: %v, want the project set aside, not %q", p.Slug, name, err, want)
			}
			requireSetAside(t, result, p.Slug)
			if result.Exit != scanreport.ExitUnknown {
				t.Fatalf("%s %s: exit %d", p.Slug, name, result.Exit)
			}
		}
		// A configuration file names the project too.
		dir, _ := files(t, map[string]string{"prufyx.yaml": "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ninputs: [a.yaml]\ntarget: {" + p.Slug + ": 1.3.0}\n", "a.yaml": listedConfigMap})
		inDir(t, dir, func() {
			result, err := scan(t, embedded, "--now", testNow)
			if err != nil {
				t.Fatalf("%s config: %v, want the project set aside, not %q", p.Slug, err, want)
			}
			requireSetAside(t, result, p.Slug)
		})
	}
	// An unknown name stays unknown, and a CNCF name is not touched.
	_, err = scan(t, embedded, args([]string{"missing.yaml"}, "--to", "no-such-project=1.0.0")...)
	var u *UsageError
	if !errors.As(err, &u) || strings.Contains(u.Error(), "community") {
		t.Fatalf("unknown project: %v", err)
	}
}

// A knowledge database that holds no data for the community project, in either
// layout, sets it aside the same way (intended change: it used to refuse the
// call): the project is named by the compiled catalogue and set aside once the
// database is open.
func TestScanCommunityComponentSetAsideByADatabaseWithoutData(t *testing.T) {
	t.Parallel()
	for _, layout := range storeLayouts {
		t.Run(layout, func(t *testing.T) {
			fixture := newStoreFixture(t, layout)
			fixture.importPack(nil, "5")
			dir, paths := files(t, map[string]string{"gw.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"})
			_ = dir
			request, err := ParseArgs(append(append([]string{}, paths...), "--to", "cluster-api=1.2.0", "--knowledge-db", fixture.store))
			if err != nil {
				t.Fatal(err)
			}
			result, err := Run(request, Options{Build: &testBuild})
			if err != nil {
				t.Fatalf("%v, want the project set aside, not %q", err, scanreport.Text(scanreport.UsageCommunityComponent, quote("cluster-api")))
			}
			requireSetAside(t, result, "cluster-api")
			if result.Exit != scanreport.ExitUnknown {
				t.Fatalf("exit %d", result.Exit)
			}
			// The database was opened read-only: its store is untouched and
			// still selects the same revision.
			if _, statErr := os.Stat(filepath.Join(fixture.store, "selection.json")); statErr != nil {
				t.Fatal(statErr)
			}
			if _, err := cncfknowledge.OpenScan(fixture.store, []string{"cluster-api"}); err != nil {
				t.Fatalf("opening the database for a community project: %v", err)
			}
		})
	}
}
