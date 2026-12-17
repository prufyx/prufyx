// SPDX-License-Identifier: AGPL-3.0-only

package rangepropose

import (
	"strings"
	"testing"
)

func withPrefix(o Options, prefix string) Options {
	p := o.Config.Projects["demo"]
	p.TagPrefix = prefix
	o.Config.Projects["demo"] = p
	return o
}

// tagAll puts every name on the commit of the release tag.
func tagAll(t *testing.T, f *fixture, clone, release string, names ...string) {
	t.Helper()
	for _, name := range names {
		git(t, clone, "tag", name, f.commits[release])
	}
}

func TestComponentTagsAreReadAndListedNotRefused(t *testing.T) {
	f := newFixture(t, standard())
	base := wantProposal(t, run(t, options(t, f.bare(), standardRule(f))))
	// etcd, containerd and a nested component: a path before the version.
	clone := f.bare()
	tagAll(t, f, clone, "v1.5.1", "api/v1.5.0", "server/v1.5.0-rc.1", "client/pkg/v1.5.0", "etcdctl/v1.5.1")
	tagAll(t, f, clone, "v1.4.2", "api/v1.4.3", "client/pkg/v1.4.2-beta.1")
	p := wantProposal(t, run(t, options(t, clone, standardRule(f))))
	from, to := p.TagSets[0], p.TagSets[1]
	if from.ComponentCount != 2 || to.ComponentCount != 4 || from.ComponentDigest == "" || to.ComponentDigest == "" || from.ComponentDigest == to.ComponentDigest {
		t.Fatalf("component tags: %+v", p.TagSets)
	}
	if from.AliasCount != 0 || to.AliasCount != 0 {
		t.Fatalf("component tags are not aliases: %+v", p.TagSets)
	}
	// A component tag is not a release: the root tags and their digest stay.
	for i := range p.TagSets {
		b := base.TagSets[i]
		if p.TagSets[i].TagCount != b.TagCount || p.TagSets[i].HighestTag != b.HighestTag || p.TagSets[i].TagListDigest != b.TagListDigest {
			t.Fatalf("side %d changed: %+v want %+v", i, p.TagSets[i], b)
		}
	}
}

func TestAnUnchangedRepositoryShowsNoNewTagSetFields(t *testing.T) {
	f := newFixture(t, standard())
	p := wantProposal(t, run(t, options(t, f.bare(), standardRule(f))))
	out := marshal(t, p.TagSets)
	for _, key := range []string{"component", "alias"} {
		if strings.Contains(out, key) {
			t.Fatalf("tag sets of an unchanged repository mention %s: %s", key, out)
		}
	}
}

// falco keeps its root releases without a prefix and its component under a
// directory.
func TestComponentTagsOfAProjectWithoutATagPrefix(t *testing.T) {
	var releases []release
	for _, r := range standard() {
		releases = append(releases, release{strings.TrimPrefix(r.tag, "v"), r.tree})
	}
	f := newFixture(t, releases)
	clone := f.bare()
	tagAll(t, f, clone, "1.5.1", "agent/1.5.0", "agent/1.5.1-rc.1")
	rules := rule("flag-removed", "1.4.1", "1.5.0", []src{f.source("old-flags", "1.4.1", "flags.go", 3, 5), f.source("new-flags", "1.5.0", "flags.go", 3, 5)})
	p := wantProposal(t, run(t, withPrefix(options(t, clone, rules), "")))
	if p.TagSets[0].ComponentCount != 0 || p.TagSets[1].ComponentCount != 2 || p.TagSets[1].TagCount != 2 || p.TagSets[1].HighestTag != "1.5.1" {
		t.Fatalf("tag sets: %+v", p.TagSets)
	}
}

// prometheus tags v0.314.0 on the commit of v3.14.0, vitess v0.22.0 on the
// commit of v22.0.0: a tag of a third line, listed as an alias.
func TestAliasTagsOfAThirdLineAreListedNotRefused(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	tagAll(t, f, clone, "v1.5.0", "v0.150.0")
	tagAll(t, f, clone, "v1.4.0", "v0.4.0", "v0.4.1")
	base := wantProposal(t, run(t, options(t, f.bare(), standardRule(f))))
	p := wantProposal(t, run(t, options(t, clone, standardRule(f))))
	from, to := p.TagSets[0], p.TagSets[1]
	if from.AliasCount != 2 || to.AliasCount != 1 {
		t.Fatalf("alias counts: %+v", p.TagSets)
	}
	if want := digest([]byte("v0.150.0 " + f.commits["v1.5.0"] + "\n")); to.AliasDigest != want {
		t.Fatalf("alias digest %s want %s", to.AliasDigest, want)
	}
	if want := digest([]byte("v0.4.0 " + f.commits["v1.4.0"] + "\nv0.4.1 " + f.commits["v1.4.0"] + "\n")); from.AliasDigest != want {
		t.Fatalf("alias digest %s want %s", from.AliasDigest, want)
	}
	for i := range p.TagSets {
		if p.TagSets[i].TagCount != base.TagSets[i].TagCount || p.TagSets[i].TagListDigest != base.TagSets[i].TagListDigest {
			t.Fatalf("an alias changed the release tags: %+v", p.TagSets[i])
		}
	}
}

// A commit that carries a tag of each compared line is one commit counted for
// both sides, whichever side the tag is read from.
func TestATagOfTheOtherComparedLineOnOneCommitIsStillRefused(t *testing.T) {
	f := newFixture(t, standard())
	for name, tc := range map[string]struct{ tag, on string }{
		"from line tag on a to line commit": {"v1.4.3", "v1.5.1"},
		"to line tag on a from line commit": {"v1.5.2", "v1.4.0"},
	} {
		t.Run(name, func(t *testing.T) {
			clone := f.bare()
			tagAll(t, f, clone, tc.on, tc.tag)
			no := wantRefused(t, run(t, options(t, clone, standardRule(f))), CodeCommitOnTwoLines)
			if !strings.Contains(no.Detail, tc.tag) {
				t.Fatalf("detail: %s", no.Detail)
			}
		})
	}
}

func TestOtherSpellingsOfAComponentTagStillRefuse(t *testing.T) {
	f := newFixture(t, standard())
	for _, name := range []string{"v1.5.2.rc", "api/v1.5.2.rc", "api/v1.5.2-1", "api/1.5.2", "api/v1.5.2+build", "api/v1.5.2-rc.1-hotfix",
		"ap+i/v1.5.2", "api/ü/v1.5.2", "api/v1.05.2", "api/v1.5"} {
		t.Run(strings.ReplaceAll(name, "/", " "), func(t *testing.T) {
			clone := f.bare()
			git(t, clone, "tag", name, f.commits["v1.5.1"])
			wantRefused(t, run(t, options(t, clone, standardRule(f))), CodeTagUnrecognised)
		})
	}
}

// git refuses to create a tag with an empty or ".." segment, so the segment
// rule is checked on the name.
func TestComponentTagNameShape(t *testing.T) {
	for name, want := range map[string]bool{
		"api/v3.6.0":             true,
		"server/v3.6.0-rc.1":     true,
		"client/pkg/v3.6.0":      true,
		"a.b/c_d-e/v3.6.0-beta2": true,
		"api//v3.6.0":            false,
		"/v3.6.0":                false,
		"../v3.6.0":              false,
		"api/../v3.6.0":          false,
		"./v3.6.0":               false,
		"api/./v3.6.0":           false,
		"api/v3.6.0/":            false,
		"api/v3.6":               false,
		"api/v3.6.0.rc":          false,
		"api/v3.6.0-final":       false,
		"api/3.6.0":              false,
		"v3.6.0":                 false,
		"ap i/v3.6.0":            false,
		"api/v3.6.0-rc.1x":       false,
	} {
		if got := isComponentTag(name, "v"); got != want {
			t.Errorf("%q: got %v want %v", name, got, want)
		}
	}
	// An empty prefix, and a prefix with a slash of its own.
	for name, want := range map[string]bool{"agent/0.40.0": true, "agent/v0.40.0": false, "0.40.0": false, "agent//0.40.0": false} {
		if got := isComponentTag(name, ""); got != want {
			t.Errorf("empty prefix %q: got %v want %v", name, got, want)
		}
	}
	if !isComponentTag("x/rel/v1.2.3", "rel/v") || isComponentTag("rel/v1.2.3", "rel/v") {
		t.Error("a prefix with a slash")
	}
}
