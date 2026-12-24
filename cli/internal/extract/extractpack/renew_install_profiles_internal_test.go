// SPDX-License-Identifier: AGPL-3.0-only

package extractpack

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

type profileRelease struct {
	version string
	n       int
}

// profileAtt is a valid mechanical attestation of Strimzi line 0.51 with one
// "canonical" profile per release.
func profileAtt(derivedAt, validUntil string, from, to []profileRelease) lineattest.LineAttestation {
	commit := func(n int) string { return fmt.Sprintf("%040x", n) }
	source := func(id, rev, file, digest string) constraintengine.SourceEvidence {
		return constraintengine.SourceEvidence{ID: id, URL: "https://github.com/strimzi/strimzi-kafka-operator/blob/" + rev + "/" + file, Revision: rev, ContentDigest: digest, StartLine: 1, EndLine: 10}
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	a := lineattest.LineAttestation{
		Component: "pkg:github/strimzi/strimzi-kafka-operator", Line: "0.51", FactFamily: lineattest.FamilyCustomResourceVersions,
		Completeness: lineattest.Completeness, RuleIDs: []string{},
		Releases: &lineattest.Releases{},
		Evidence: lineattest.Evidence{Basis: constraintengine.BasisMechanical,
			Extractor: &constraintengine.Extractor{ID: "crd.version-removal", Version: "1.0.0", CodeDigest: digest},
			DerivedAt: derivedAt, ReviewedAt: derivedAt, ValidUntil: validUntil,
			Sources: []constraintengine.SourceEvidence{source("s1", commit(1), "config/crd.yaml", digest)}},
	}
	add := func(list []profileRelease, out *[]lineattest.Release) {
		for _, r := range list {
			*out = append(*out, lineattest.Release{Version: r.version, Commit: commit(r.n)})
			d := fmt.Sprintf("sha256:%064x", r.n)
			a.InstallProfiles = append(a.InstallProfiles, lineattest.InstallProfile{Version: r.version, Commit: commit(r.n), ID: "canonical",
				Artifacts: []lineattest.InstallArtifact{{Path: "config/crd.yaml", Digest: d, Source: source(fmt.Sprintf("profile-%d", r.n), commit(r.n), "config/crd.yaml", d)}},
				Served:    []string{"kafka.strimzi.io/v1beta1/Kafka"}})
		}
	}
	add(from, &a.Releases.From)
	add(to, &a.Releases.To)
	return a
}

var (
	profileFrom = []profileRelease{{"0.50.0", 1}, {"0.50.1", 2}}
	profileTo   = []profileRelease{{"0.51.0", 3}}
	profileTo1  = []profileRelease{{"0.51.0", 3}, {"0.51.1", 4}}
)

func oldProfileAtt() lineattest.LineAttestation {
	return profileAtt("2026-10-01T00:00:00Z", "2026-10-31T00:00:00Z", profileFrom, profileTo)
}

func newProfileAtt(from, to []profileRelease) lineattest.LineAttestation {
	return profileAtt("2026-10-29T00:00:00Z", "2026-11-28T00:00:00Z", from, to)
}

// secondProfile adds a second profile id to every release, keeping the census
// complete and the document valid.
func secondProfile(a *lineattest.LineAttestation) {
	var out []lineattest.InstallProfile
	for _, p := range a.InstallProfiles {
		q := p
		q.ID = "ha"
		out = append(out, p, q)
	}
	a.InstallProfiles = out
}

type profileCase struct {
	name string
	old  lineattest.LineAttestation
	nw   lineattest.LineAttestation
	ok   bool
}

func profileCases() []profileCase {
	with := func(mut func(a *lineattest.LineAttestation)) lineattest.LineAttestation {
		a := newProfileAtt(profileFrom, profileTo1)
		mut(&a)
		return a
	}
	newBuild := func(a *lineattest.LineAttestation) {
		a.Evidence.Extractor.CodeDigest = "sha256:" + strings.Repeat("b", 64)
	}
	stripped := func(a *lineattest.LineAttestation) { a.InstallProfiles = nil }
	old := oldProfileAtt()
	bare := oldProfileAtt()
	stripped(&bare)
	otherDigest := "sha256:" + strings.Repeat("f", 64)
	return []profileCase{
		{"new patch on the line", old, newProfileAtt(profileFrom, profileTo1), true},
		{"new patch on the previous line", old, newProfileAtt(append(append([]profileRelease{}, profileFrom...), profileRelease{"0.50.2", 5}), profileTo), true},
		{"new patch at a new build", old, with(newBuild), true},
		{"new patch serving another list", old, with(func(a *lineattest.LineAttestation) {
			a.InstallProfiles[3].Served = []string{"kafka.strimzi.io/v1/Kafka"}
		}), true},

		{"old served list changed", old, with(func(a *lineattest.LineAttestation) {
			a.InstallProfiles[0].Served = []string{"kafka.strimzi.io/v1/Kafka"}
		}), false},
		{"old artifact changed", old, with(func(a *lineattest.LineAttestation) {
			f := &a.InstallProfiles[2].Artifacts[0]
			f.Digest, f.Source.ContentDigest = otherDigest, otherDigest
		}), false},
		{"old source span changed", old, with(func(a *lineattest.LineAttestation) {
			a.InstallProfiles[1].Artifacts[0].Source.EndLine = 11
		}), false},
		{"old profile removed", old, with(func(a *lineattest.LineAttestation) { a.InstallProfiles = a.InstallProfiles[1:] }), false},
		{"release removed", old, newProfileAtt(profileFrom[1:], profileTo1), false},
		{"release replaced", old, newProfileAtt(profileFrom, []profileRelease{{"0.51.1", 4}}), false},
		{"release commit moved", old, newProfileAtt(profileFrom, []profileRelease{{"0.51.0", 9}, {"0.51.1", 4}}), false},
		{"profile added for an old release", old, with(secondProfile), false},
		{"older release added with its profile",
			profileAtt("2026-10-01T00:00:00Z", "2026-10-31T00:00:00Z", profileFrom[1:], profileTo),
			newProfileAtt(profileFrom, profileTo), false},
		{"older release added beside a new one",
			profileAtt("2026-10-01T00:00:00Z", "2026-10-31T00:00:00Z", profileFrom[1:], profileTo),
			newProfileAtt(profileFrom, profileTo1), false},
		{"equal releases, profiles changed at a new build", old, func() lineattest.LineAttestation {
			a := newProfileAtt(profileFrom, profileTo)
			newBuild(&a)
			secondProfile(&a)
			return a
		}(), false},
		{"equal releases, served changed", old, func() lineattest.LineAttestation {
			a := newProfileAtt(profileFrom, profileTo)
			a.InstallProfiles[0].Served = []string{"kafka.strimzi.io/v1/Kafka"}
			return a
		}(), false},
		{"new release without a profile", old, with(func(a *lineattest.LineAttestation) {
			a.InstallProfiles = a.InstallProfiles[:len(a.InstallProfiles)-1]
		}), false},
		{"profiles dropped", old, with(stripped), false},
		{"profiles gained", bare, newProfileAtt(profileFrom, profileTo1), false},
		{"profiles gained at a new build", bare, with(newBuild), false},
		{"new patch, rule ids changed", old, with(func(a *lineattest.LineAttestation) { a.RuleIDs = []string{"r.1"} }), false},
		{"new patch, not later", old, profileAtt("2026-10-01T00:00:00Z", "2026-10-31T00:00:00Z", profileFrom, profileTo1), false},
	}
}

func TestRenewableInstallProfiles(t *testing.T) {
	for _, c := range profileCases() {
		if c.ok {
			// An accepted case that is not a valid record would prove nothing.
			for side, a := range map[string]lineattest.LineAttestation{"old": c.old, "new": c.nw} {
				if err := a.Validate(); err != nil {
					t.Errorf("%s: the %s record is invalid: %v", c.name, side, err)
				}
			}
		}
		if got := renewable(c.old, c.nw); got != c.ok {
			t.Errorf("%s: renewable = %v, want %v", c.name, got, c.ok)
		}
	}
}

// The same cases through the merge and the final audit of an apply.
func TestRenewInstallProfilesMergeAndAudit(t *testing.T) {
	member := func(a lineattest.LineAttestation) json.RawMessage {
		raw, err := json.Marshal([]lineattest.LineAttestation{a})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, c := range profileCases() {
		if c.nw.Validate() != nil {
			continue // a run cannot carry an invalid record
		}
		base := &Pack{Members: map[string]json.RawMessage{lineattest.PackMember: member(c.old)}}
		head, _, err := merge(base, &Run{renew: true, Attestations: []lineattest.LineAttestation{c.nw}}, &Report{})
		if c.ok != (err == nil) {
			t.Errorf("%s: merge error = %v", c.name, err)
			continue
		}
		if err != nil && !errors.Is(err, ErrCollision) {
			t.Errorf("%s: merge error %v is not a collision", c.name, err)
		}
		if !c.ok {
			head = &Pack{Members: map[string]json.RawMessage{lineattest.PackMember: member(c.nw)}}
		}
		key := c.old.Key().String()
		err = audit(base, head, map[string]bool{}, map[string]bool{}, map[string]bool{key: true}, false)
		if c.ok != (err == nil) {
			t.Errorf("%s: audit error = %v", c.name, err)
		}
	}
}
