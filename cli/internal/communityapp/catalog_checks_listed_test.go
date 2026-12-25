// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/checkroutemetadata"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// Every community project of the embedded table is listed, so `catalog checks`
// must say it has no rules yet instead of calling the name unknown, for every
// listed project without data and not only one of them.
func TestCatalogChecksListedCommunityProjectsAreNotUnknown(t *testing.T) {
	t.Parallel()
	listed := customresources.CommunityProjects()
	if len(listed) == 0 {
		t.Fatal("no community project in the embedded table")
	}
	withoutRules := 0
	for _, p := range listed {
		slug := p.Slug
		found, err := checkroutemetadata.Discover(slug, "", "")
		if err != nil {
			t.Fatalf("discover %s: %v", slug, err)
		}
		code, out, errout := runCommunity(t, "catalog", "checks", "--project", slug)
		if found.RuleCoverageState == "MATCHED" {
			// A project with rules keeps its listing.
			if code != ExitOK || errout != "" || !strings.Contains(out, "embedded source-rule identities:") || strings.Contains(out, "has no rules yet") {
				t.Fatalf("%s with rules changed: code=%d stdout=%q stderr=%q", slug, code, out, errout)
			}
			continue
		}
		withoutRules++
		if code != ExitOK || errout != "" || !strings.Contains(out, slug+" is listed in the community catalog but has no rules yet; request coverage: ") {
			t.Fatalf("%s listed without rules: code=%d stdout=%q stderr=%q", slug, code, out, errout)
		}
		if strings.Contains(out, "unknown project") {
			t.Fatalf("%s called unknown:\n%s", slug, out)
		}
		code, out, errout = runCommunity(t, "catalog", "checks", "--project", slug, "--format", "json")
		var decoded struct {
			RuleCoverageState string          `json:"ruleCoverageState"`
			Checks            json.RawMessage `json:"checks"`
		}
		if code != ExitOK || errout != "" || json.Unmarshal([]byte(out), &decoded) != nil || decoded.RuleCoverageState != "PROJECT_NOT_IN_EMBEDDED_RULE_PACK" || string(decoded.Checks) != "[]" {
			t.Fatalf("%s json: code=%d stdout=%q stderr=%q", slug, code, out, errout)
		}
	}
	t.Logf("%d listed community projects, %d without rules", len(listed), withoutRules)
}

// A name that is neither a rule project, a catalogued project nor a listed
// community project stays refused.
func TestCatalogChecksUnlistedNameStaysRefused(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"crossplanex", "not-a-listed-project-zz"} {
		if cncfcheck.IsCommunityProject(name) {
			t.Fatalf("%s is listed", name)
		}
		for _, args := range [][]string{{"catalog", "checks", "--project", name}, {"catalog", "checks", "--project", name, "--format", "json"}} {
			code, out, errout := runCommunity(t, args...)
			if code != ExitUsage || out != "" || !strings.Contains(errout, `unknown project "`+name+`"`) {
				t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, out, errout)
			}
		}
	}
}
