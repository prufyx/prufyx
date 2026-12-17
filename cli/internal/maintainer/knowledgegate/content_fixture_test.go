// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasenotes"
)

// The content-bound approval fixtures: the onboarding fixture of
// onboarding_fixture_test.go plus a second, unrelated landscape project that
// stands for "another batch landed on main first".

// contentBaseSHA is the base commit the fixture runs state they judged: the
// report carries it back.
const contentBaseSHA = "89abcdef0123456789abcdef0123456789abcdef"

var obOtherSlug, obOtherRepo, obOtherComp, obOtherFact, obOtherTarget = obPickOther()

// obPickOther picks the first CNCF landscape project after obSlug that the
// reviewed table and the targets do not hold.
func obPickOther() (slug, repo, component, fact, target string) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "cli/internal/cncfcheck/data/landscape-projects.json"))
	if err != nil {
		panic(err)
	}
	var landscape struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &landscape); err != nil {
		panic(err)
	}
	urlRE := regexp.MustCompile(`^https://github\.com/([a-z0-9-]+/[a-z0-9-]+)$`)
	for _, p := range landscape.Projects {
		m := urlRE.FindStringSubmatch(p.RepositoryURL)
		if m == nil || !onboardingSlugRE.MatchString(p.Slug) || p.Slug == obSlug {
			continue
		}
		if _, held := customresources.ProjectFor(p.Slug); held {
			continue
		}
		if _, held := crdversions.TargetFor(p.Slug); held {
			continue
		}
		repo, component, fact = "github.com/"+m[1], "pkg:github/"+m[1], strings.ReplaceAll(p.Slug, "-", "_")
		target = fmt.Sprintf(`{
  "schema": "prufyx.io/crd-version-target/v1",
  "target": {
    "project": %q,
    "name": "Synthetic other",
    "repo": %q,
    "component": %q,
    "factProject": %q,
    "tagPrefixes": ["v"],
    "minFrom": "1.0",
    "paths": [
      {"path": "deploy/crds", "directory": true, "match": "^[^.][^/]*\\.ya?ml$", "guard": "(?i)crd"}
    ],
    "exclude": []
  }
}
`, p.Slug, repo, component, fact)
		return p.Slug, repo, component, fact, target
	}
	panic("no second landscape project left to onboard in the content fixture")
}

const (
	obOtherGroup = "compute.synthetic.example.io"
	obWidget     = "Widget"
	obGadget     = "Gadget"
)

// landOther adds the unrelated project to the tree tr as another batch would
// have landed it on main: its target, its table row and everything that
// follows the table. The group and kinds of its row are the caller's.
func (f *onboardingFixture) landOther(t *testing.T, tr Tree, group string, kinds []string) {
	t.Helper()
	ol := DefaultLayout().Onboarding
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(targetPath(ol, obOtherSlug))), []byte(obOtherTarget))
	g := &onboardingFixture{base: f.base, head: tr}
	owner := strings.TrimPrefix(obOtherRepo, "github.com/")
	g.editTable(t, func(projects []customresources.Project) []customresources.Project {
		return append(projects, customresources.Project{Slug: obOtherSlug, Catalog: customresources.CatalogCNCF, FactProject: obOtherFact,
			Component: obOtherComp, Groups: []customresources.Group{{Name: group, Source: "https://github.com/" + owner + "/blob/" + obTo + "/" + obCRD, Kinds: kinds}}})
	})
}

// onboardOn re-creates the fixture's own project (target, row, everything
// that follows) on the tree tr, whose base is main as it is now.
func (f *onboardingFixture) onboardOn(t *testing.T, main, tr Tree, kinds []string) {
	t.Helper()
	g := &onboardingFixture{base: main, head: tr}
	if kinds == nil {
		g.onboard(t, obSlug, obTargetJSON, obGroup, obCRD)
		return
	}
	// A group that two rows list needs kinds in both listings, so the row is
	// written with its kinds in one edit.
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(targetPath(DefaultLayout().Onboarding, obSlug))), []byte(obTargetJSON))
	g.editTable(t, func(projects []customresources.Project) []customresources.Project {
		return append(projects, customresources.Project{Slug: obSlug, Catalog: customresources.CatalogCNCF, FactProject: strings.ReplaceAll(obSlug, "-", "_"),
			Component: obComp, Groups: []customresources.Group{{Name: obGroup, Source: "https://github.com/" + obOwnerRepo + "/blob/" + obTo + "/" + obCRD, Kinds: kinds}}})
	})
}

// writeCounts writes the coverage counts file of tr as the base's code
// computes it from tr's own table.
func writeCounts(t *testing.T, tr Tree) {
	t.Helper()
	ol := DefaultLayout().Onboarding
	want, err := countsOfTree(tr, ol.TablePath)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(releasenotes.CountsPath)), want)
}

// tryContentItem computes the content-bound change of (base, head) for the
// projects, as the signer does. It returns the refusals the class table made.
func (f *onboardingFixture) tryContentItem(t *testing.T, base, head Tree, projects []OnboardingProject) (ContentChange, []string) {
	t.Helper()
	layout := DefaultLayout()
	cls, err := Classify(layout, base, head)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := ChangedPaths(base, head)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newOnboardingState(layout, base, head, cls, paths)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	slugs := map[string]bool{}
	for _, p := range projects {
		slugs[p.Slug] = true
	}
	entries, problems := st.contentEntries(slugs, "")
	if len(problems) > 0 {
		return ContentChange{}, problems
	}
	digest, err := ContentChangeDigest(entries)
	if err != nil {
		t.Fatal(err)
	}
	item := ContentChange{ChangeDigest: digest, EntryCount: len(entries), Entries: entries, Projects: projects}
	if item.Sample, err = contentSample(digest, obNonce, projects); err != nil {
		t.Fatal(err)
	}
	item.SummaryDigest = CandidateDigest([]byte(st.contentSummary(item, obNonce)))
	return item, nil
}

func (f *onboardingFixture) contentItem(t *testing.T, base, head Tree, projects []OnboardingProject) ContentChange {
	t.Helper()
	item, problems := f.tryContentItem(t, base, head, projects)
	if len(problems) > 0 {
		t.Fatalf("the class table refuses the fixture: %v", problems)
	}
	return item
}

// reseal gives item the digest, count, sample and summary of its entries as
// they are now (a test that signs a changed list).
func (f *onboardingFixture) reseal(t *testing.T, base, head Tree, item ContentChange) ContentChange {
	t.Helper()
	digest, err := ContentChangeDigest(item.Entries)
	if err != nil {
		t.Fatal(err)
	}
	layout := DefaultLayout()
	cls, err := Classify(layout, base, head)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := ChangedPaths(base, head)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newOnboardingState(layout, base, head, cls, paths)
	if err != nil {
		t.Fatal(err)
	}
	item.ChangeDigest, item.EntryCount = digest, len(item.Entries)
	if item.Sample, err = contentSample(digest, obNonce, item.Projects); err != nil {
		t.Fatal(err)
	}
	item.SummaryDigest = CandidateDigest([]byte(st.contentSummary(item, obNonce)))
	return item
}

// contentRecord is the record of a bundle signed at the fixture's time.
func (f *onboardingFixture) contentRecord(items ...ContentChange) ContentRecord {
	bundle := append([]ContentChange(nil), items...)
	sort.Slice(bundle, func(i, j int) bool { return bundle[i].ChangeDigest < bundle[j].ChangeDigest })
	return ContentRecord{
		Bundle: bundle, DecidedAt: f.signedAt.UTC().Format("2006-01-02T15:04:05Z"), Decision: ApprovalDecisionApprove, Identity: obOwner,
		Kind: ContentKindOnboarding, Nonce: obNonce, NotAfter: f.signedAt.Add(ContentSignerValidity).UTC().Format("2006-01-02T15:04:05Z"),
	}
}

// signContent returns the committed file of a content-bound approval signed
// by the key.
func (k testApprovalKey) signContent(t *testing.T, r ContentRecord) []byte {
	t.Helper()
	msg, err := SignedContentBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := marshalContentEnvelope(ContentEnvelope{Schema: ContentSchema, Record: r, KeyID: ApprovalKeyID(k.public), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.private, msg))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// contentPath is the envelope path of a change digest.
func contentPath(digest string) string {
	return DefaultLayout().Onboarding.Dir + "/" + contentFileName(digest)
}

// writeContent adds the envelope file of the change digest to tr.
func (f *onboardingFixture) writeContent(t *testing.T, tr Tree, digest string, raw []byte) {
	t.Helper()
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(contentPath(digest))), raw)
}

// signedContent signs a bundle of one item with the fixture's owner key and
// adds it to head. It returns the signed file.
func (f *onboardingFixture) signedContent(t *testing.T, head Tree, item ContentChange) []byte {
	t.Helper()
	raw := f.key.signContent(t, f.contentRecord(item))
	f.writeContent(t, head, item.ChangeDigest, raw)
	return raw
}

// gateContent runs the gate on (base, head) as the workflow does for a
// content-bound change: the base is stated to be the tip.
func (f *onboardingFixture) gateContent(t *testing.T, base, head Tree, edit ...func(*Options)) *Report {
	t.Helper()
	opts := Options{Base: base, Head: head, Source: f.src, Author: obOwner, Sender: obOwner, ContentBaseIsTip: true, BaseSHA: contentBaseSHA}
	for _, e := range edit {
		e(&opts)
	}
	return runGate(t, opts)
}

// contentFixture is a fixture whose project is signed content-bound: it
// returns the fixture, the item and the signed file (already in the head).
func newContentFixture(t *testing.T) (*onboardingFixture, ContentChange, []byte) {
	t.Helper()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	raw := f.signedContent(t, f.head, item)
	return f, item, raw
}

// requireContentFail runs the gate and wants a failure that names want.
func requireContentFail(t *testing.T, r *Report, want string) {
	t.Helper()
	requireFail(t, r, want)
}

// pinTiers pins an owner key and a bot-tier key in both trees.
func pinTiers(t *testing.T, owner, bot testApprovalKey, trs ...Tree) {
	t.Helper()
	pinKeys(t, tieredKeys(owner, bot, rfc(gateNow.Add(30*24*time.Hour))), trs...)
}

// signerEnv is the environment of the signing command: the fixture's owner
// key on standard input, the fixture's clock, a random nonce and the answer
// the caller gives at the prompt.
func signerEnv(t *testing.T, f *onboardingFixture, confirm func(string) (string, error)) approvalEnv {
	t.Helper()
	return approvalEnv{stdin: bytes.NewReader(f.key.pemKey(t)), now: func() time.Time { return f.signedAt }, checkStdin: func(io.Reader) error { return nil }, confirm: confirm, random: rand.Reader}
}
