// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The only line attestations the renewal automation may renew under a new
// build of their extractor: the extractor ID prefix and the fact family it
// attests. Rules, served lists, every other family and Kubernetes are renewed
// only under the same build.
var newBuildExtractors = []struct{ prefix, family string }{
	{"crd.version-removal.", lineattest.FamilyCustomResourceVersions},
	{"changelog.listed.", lineattest.FamilyChangelogListedEntries},
}

const kubernetesComponent = "pkg:github/kubernetes/kubernetes"

var extractorVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// parseExtractorVersion reads a numeric x.y.z version.
func parseExtractorVersion(s string) ([]int, bool) {
	m := extractorVersionRE.FindStringSubmatch(s)
	if m == nil {
		return nil, false
	}
	out := make([]int, 0, 3)
	for _, part := range m[1:] {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// newBuildEligible says why the change is not of a record a new build may
// renew, or "".
func newBuildEligible(c *Change, extractorID string) string {
	if c.Section != sectionAttestations || c.rbase == nil || c.rhead == nil || c.rbase.attestation == nil || c.rhead.attestation == nil {
		return "only a line attestation is renewed under a new extractor build"
	}
	for _, e := range newBuildExtractors {
		name, ok := strings.CutPrefix(extractorID, e.prefix)
		if !ok || name == "" {
			continue
		}
		for _, r := range []*record{c.rbase, c.rhead} {
			switch {
			case r.attestation.FactFamily != e.family:
				return "the fact family is not the extractor's"
			case strings.EqualFold(r.attestation.Component, kubernetesComponent):
				return "a Kubernetes record is not renewed under a new extractor build"
			}
		}
		return ""
	}
	return "this extractor's records are not renewed under a new extractor build"
}

// newBuildRefusal is the whole predicate of the new-build renewal class,
// beyond the checks every renewal passes (renewalClassOf): an eligible line
// attestation whose code digest changed, whose extractor version is readable
// and not lower, and in which nothing differs but the extractor's version and
// code digest and the three times. The sources are among what must be equal.
// It returns why the change is not in the class, or "".
func newBuildRefusal(c *Change, base, head constraintengine.Extractor) string {
	if why := newBuildEligible(c, head.ID); why != "" {
		return why
	}
	if !approvalDigestRE.MatchString(base.CodeDigest) || !approvalDigestRE.MatchString(head.CodeDigest) {
		return "a code digest is unreadable"
	}
	if base.CodeDigest == head.CodeDigest {
		return "the extractor version differs under the same code digest"
	}
	before, okBefore := parseExtractorVersion(base.Version)
	after, okAfter := parseExtractorVersion(head.Version)
	switch {
	case !okBefore || !okAfter:
		return "an extractor version is not a numeric x.y.z"
	case slices.Compare(after, before) < 0:
		return "the extractor version is lower"
	}
	rest := deepCopy(c.rhead.generic)
	for _, keys := range [][]string{
		{"evidence", "extractor", "version"}, {"evidence", "extractor", "codeDigest"},
		{"evidence", "derivedAt"}, {"evidence", "reviewedAt"}, {"evidence", "validUntil"},
	} {
		v, ok := lookup(c.rbase.generic, keys...)
		if !ok || !setOrDelete(rest, v, ok, keys...) {
			return "a member that must be present cannot be compared"
		}
	}
	if !bytes.Equal(canonicalOf(rest), canonicalOf(c.rbase.generic)) {
		return "more than the extractor version, its code digest and the times differ"
	}
	return ""
}
