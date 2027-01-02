// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
)

// Source serves pinned upstream bytes and a repository's tags for
// re-derivation.
type Source interface {
	extract.PinnedReader
	extract.TagSource
}

// rederiveKey groups mechanical rules that one extractor run reproduces:
// same extractor identity, same derivation time and same lease.
type rederiveKey struct {
	id, version, codeDigest, derivedAt, validUntil string
	// facts is set only by a scheduled run (rederiveFacts), and only for a
	// line attestation: the record is compared by its facts, not by the
	// extractor version and code digest it was made with.
	facts bool
}

// rederive re-runs, once per group, the extractor each mechanical rule or
// line attestation names and requires every head entry or record to be
// byte-identical (canonical JSON) to the re-derived one. It sets OK, Proof
// and Detail on every change it is given. This is the request path: any
// other extractor identity is refused before anything is derived.
func rederive(ctx context.Context, src Source, catalog map[string]extractcli.Spec, concurrency int, layout Layout, changes []*Change) {
	rederiveWith(ctx, src, catalog, concurrency, layout, changes, false)
}

// rederiveFacts is rederive for the scheduled run (--rederive-all) over the
// records no change touches. A line attestation made by another version or
// code digest of the same extractor is re-derived with the extractor this
// binary ships and compared by its facts (see classifyAttestation). It
// returns what it accepted beyond an exact match, by change. Everything else
// is judged exactly as rederive judges it.
func rederiveFacts(ctx context.Context, src Source, catalog map[string]extractcli.Spec, concurrency int, layout Layout, changes []*Change) map[*Change]nightFinding {
	return rederiveWith(ctx, src, catalog, concurrency, layout, changes, true)
}

func rederiveWith(ctx context.Context, src Source, catalog map[string]extractcli.Spec, concurrency int, layout Layout, changes []*Change, night bool) map[*Change]nightFinding {
	var accepted map[*Change]nightFinding
	if night {
		accepted = map[*Change]nightFinding{}
	}
	admitted := map[string]func([]byte) (json.RawMessage, error){}
	for _, spec := range layout.Packs {
		admitted[spec.Name] = spec.Entry
	}
	groups := map[rederiveKey][]*Change{}
	var servedChanges []*Change
	for _, c := range changes {
		var x *constraintengine.Extractor
		var derivedAt, validUntil string
		switch {
		case c.rhead != nil:
			x, derivedAt, validUntil = c.rhead.Extractor, c.rhead.DerivedAt, c.rhead.ValidUntil
			if c.rhead.served != nil {
				servedChanges = append(servedChanges, c)
				continue
			}
			if c.rhead.attestation == nil {
				c.fail("no extractor derives path policies")
				continue
			}
		case c.head != nil:
			x, derivedAt, validUntil = c.head.Evidence.Extractor, c.head.Evidence.DerivedAt, c.head.Evidence.ValidUntil
		default:
			c.fail("nothing to re-derive")
			continue
		}
		if x == nil {
			c.fail("mechanical rule names no extractor")
			continue
		}
		k := rederiveKey{x.ID, x.Version, x.CodeDigest, derivedAt, validUntil, night && c.rhead != nil}
		groups[k] = append(groups[k], c)
	}
	keys := make([]rederiveKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
	rederiveServed(ctx, src, servedChanges)
	for _, k := range keys {
		group := groups[k]
		entries, attestations, err := rederiveGroup(ctx, src, catalog, concurrency, k)
		if err != nil {
			for _, c := range group {
				c.fail("re-derivation failed: " + err.Error())
			}
			continue
		}
		for _, c := range group {
			if c.rhead != nil {
				// A line attestation: the extractor's own record for
				// the scope, compared canonically.
				derived, ok := attestations[c.RuleID]
				c.derivedGroup = attestations
				switch {
				case !ok:
					c.fail(fmt.Sprintf("extractor %s %s does not attest this line from the pinned upstream bytes", k.id, k.version))
				case !bytes.Equal(derived, c.rhead.Canonical) && k.facts:
					judgeByFacts(c, k, derived, accepted)
				case !bytes.Equal(derived, c.rhead.Canonical):
					c.fail(fmt.Sprintf("line attestation differs from what extractor %s %s derives from the pinned upstream bytes", k.id, k.version))
				default:
					c.OK, c.Proof = true, ProofRederived
				}
				continue
			}
			derived, ok := entries[c.RuleID]
			var want []byte
			if ok {
				// Compare the re-derived entry as admission would read
				// it, exactly as the head entry was read.
				want, err = admittedCanonical(admitted[c.Pack], derived)
			}
			switch {
			case !ok:
				c.fail(fmt.Sprintf("extractor %s %s does not derive this rule from the pinned upstream bytes", k.id, k.version))
			case err != nil:
				c.fail("the re-derived entry is not admissible: " + err.Error())
			case !bytes.Equal(want, c.head.Canonical):
				c.fail(fmt.Sprintf("rule differs from what extractor %s %s derives from the pinned upstream bytes", k.id, k.version))
			default:
				c.OK, c.Proof = true, ProofRederived
			}
		}
	}
	return accepted
}

// rederiveGroup runs one extractor at one derivation time and lease and
// returns its entries by rule ID and its line attestations, in canonical
// JSON, by record ID.
func rederiveGroup(ctx context.Context, src Source, catalog map[string]extractcli.Spec, concurrency int, k rederiveKey) (map[string][]byte, map[string][]byte, error) {
	if src == nil {
		return nil, nil, fmt.Errorf("no upstream source is configured")
	}
	spec, ok := catalog[k.id]
	if !ok {
		return nil, nil, fmt.Errorf("unknown extractor %q", k.id)
	}
	repo, err := extract.ParseRepo(spec.Repo)
	if err != nil {
		return nil, nil, err
	}
	derived, err := time.Parse(time.RFC3339, k.derivedAt)
	if err != nil {
		return nil, nil, fmt.Errorf("derivedAt %q", k.derivedAt)
	}
	until, err := time.Parse(time.RFC3339, k.validUntil)
	if err != nil || !until.After(derived) {
		return nil, nil, fmt.Errorf("validUntil %q", k.validUntil)
	}
	ex := spec.New(concurrency)
	// A rule that names another identity than this binary ships can only
	// fail: refuse it before anything is read upstream.
	shipped, err := extractcli.Identity(ex)
	if err != nil {
		return nil, nil, err
	}
	if err := k.checkIdentity(shipped); err != nil {
		return nil, nil, err
	}
	run, err := extractcli.Derive(ctx, ex, src, src, extract.Options{Repo: repo, DerivedAt: derived, Lease: until.Sub(derived)})
	if err != nil {
		return nil, nil, err
	}
	// The identity the run recorded decides too.
	if err := k.checkIdentity(run.Manifest.Extractor); err != nil {
		return nil, nil, err
	}
	entries := run.Entries
	attestations := map[string][]byte{}
	var stamped []lineattest.LineAttestation
	if run.Output != nil {
		stamped = run.Output.Attestations
	}
	for _, a := range stamped {
		raw, err := extract.Canonical(a)
		if err != nil {
			return nil, nil, err
		}
		attestations[evidencerepin.LineAttestationRecordID(a.Component, a.FactFamily, a.Line)] = raw
	}
	return entries, attestations, nil
}

// sameIdentity requires the id, version and code digest a group of rules
// names to be exactly id's.
func sameIdentity(k rederiveKey, id constraintengine.Extractor) error {
	if id.ID != k.id || id.Version != k.version || id.CodeDigest != k.codeDigest {
		return fmt.Errorf("the rule names extractor %s %s %s, this gate runs %s %s %s", k.id, k.version, k.codeDigest, id.ID, id.Version, id.CodeDigest)
	}
	return nil
}

// checkIdentity is sameIdentity, except for the group of a scheduled run that
// is compared by its facts: that one accepts another version or code digest
// of the extractor, never another extractor.
func (k rederiveKey) checkIdentity(id constraintengine.Extractor) error {
	if k.facts && id.ID == k.id {
		return nil
	}
	return sameIdentity(k, id)
}

// Classes of a line attestation a scheduled run accepts although its bytes
// are not the bytes the extractor derives now.
const (
	// nightNote: only the extractor version or code digest (and the
	// derivation time and lease, which are re-derived at the recorded ones)
	// differ; every fact is equal.
	nightNote = "note"
	// nightNewerReleases: every fact is equal, but final releases of the line
	// newer than every recorded one were published after the record was made.
	nightNewerReleases = "newer-releases"
)

// nightFinding is what a scheduled run says about one accepted line
// attestation: its class and one line naming it.
type nightFinding struct{ class, text string }

// judgeByFacts decides a line attestation of a scheduled run whose bytes are
// not the re-derived bytes. It accepts it in one of the two classes above, or
// fails it and names the fields that differ.
func judgeByFacts(c *Change, k rederiveKey, derivedRaw []byte, accepted map[*Change]nightFinding) {
	refuse := func(why string) {
		c.fail(fmt.Sprintf("line attestation differs from what extractor %s %s derives from the pinned upstream bytes; %s", k.id, k.version, why))
	}
	recorded, err := decodeAttestation(c.rhead.Canonical)
	if err != nil {
		refuse("the recorded line cannot be compared by its facts: " + err.Error())
		return
	}
	derived, err := decodeAttestation(derivedRaw)
	if err != nil {
		refuse("the derived line cannot be compared by its facts: " + err.Error())
		return
	}
	class, text, differing := classifyAttestation(recorded, derived)
	if class == "" {
		refuse("differing fields: " + differing)
		return
	}
	c.OK, c.Proof = true, ProofRederived
	accepted[c] = nightFinding{class, text}
}

// decodeAttestation reads a canonical line attestation strictly: no unknown
// member, and writing it again gives the same bytes.
func decodeAttestation(raw []byte) (lineattest.LineAttestation, error) {
	var a lineattest.LineAttestation
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, err
	}
	again, err := extract.Canonical(a)
	if err != nil {
		return a, err
	}
	if !bytes.Equal(again, raw) {
		return a, fmt.Errorf("the record is not in its canonical form")
	}
	return a, nil
}

// attestationFacts is the canonical JSON of a line attestation with what
// says when and by which build it was made cleared: evidence.extractor.version,
// evidence.extractor.codeDigest, evidence.derivedAt and evidence.validUntil.
// The extractor id stays: another extractor is another claim.
func attestationFacts(a lineattest.LineAttestation) ([]byte, error) {
	if a.Evidence.Extractor != nil {
		x := *a.Evidence.Extractor
		x.Version, x.CodeDigest = "", ""
		a.Evidence.Extractor = &x
	}
	a.Evidence.DerivedAt, a.Evidence.ValidUntil = "", ""
	return extract.Canonical(a)
}

// classifyAttestation compares a recorded line attestation with the one the
// extractor derives now by their facts. It returns the class the recorded one
// is accepted in and a line naming it; or, when it is accepted in none, an
// empty class and the fields that differ.
func classifyAttestation(recorded, derived lineattest.LineAttestation) (class, text, differing string) {
	rf, rerr := attestationFacts(recorded)
	df, derr := attestationFacts(derived)
	if rerr != nil || derr != nil {
		return "", "", "the facts cannot be encoded"
	}
	name := fmt.Sprintf("component %s line %s", logSafe(recorded.Component), logSafe(recorded.Line))
	rx, dx := recorded.Evidence.Extractor, derived.Evidence.Extractor
	if bytes.Equal(rf, df) {
		if rx == nil || dx == nil || *rx == *dx {
			// The facts and the identity are equal, so the bytes could only
			// differ where nothing is compared: refuse it.
			return "", "", "the records differ outside their facts and extractor identity"
		}
		return nightNote, name + ": " + identityChange(*rx, *dx) + "; facts equal", ""
	}
	if missing, ok := newerReleasesOnly(recorded, derived); ok {
		text := name + ": final releases " + strings.Join(missing, ", ") + " were published after this record was made; renew it"
		if rx != nil && dx != nil && *rx != *dx {
			text += " (" + identityChange(*rx, *dx) + ")"
		}
		return nightNewerReleases, text, ""
	}
	return "", "", differingFields(rf, df)
}

// identityChange names the recorded and the running version, and the code
// digests when they differ.
func identityChange(recorded, running constraintengine.Extractor) string {
	s := fmt.Sprintf("extractor %s recorded version %s, running version %s", logSafe(recorded.ID), logSafe(recorded.Version), logSafe(running.Version))
	if recorded.CodeDigest != running.CodeDigest {
		s += fmt.Sprintf(", recorded code digest %s, running code digest %s", logSafe(abbreviatedDigest(recorded.CodeDigest)), logSafe(abbreviatedDigest(running.CodeDigest)))
	}
	return s
}

func abbreviatedDigest(d string) string {
	if len(d) > 19 {
		return d[:19] + "..."
	}
	return d
}

// finalReleaseRE is a final release version: X.Y.Z, no prerelease, no build.
var finalReleaseRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// splitNewer judges one release list on its own: every recorded release must
// be in derived with the same commit, and every other derived release must be
// a final release greater than the greatest recorded one of this list. It
// returns the derived releases that are recorded and the extra ones.
func splitNewer(recorded, derived []lineattest.Release) (kept, extra []lineattest.Release, ok bool) {
	if len(recorded) == 0 {
		return nil, nil, false
	}
	have := map[string]string{}
	for _, r := range derived {
		have[r.Version] = r.Commit
	}
	isRecorded := map[string]bool{}
	greatest := recorded[0].Version
	for _, r := range recorded {
		if commit, found := have[r.Version]; !found || commit != r.Commit {
			return nil, nil, false
		}
		isRecorded[r.Version] = true
		if constraintengine.VersionLess(greatest, r.Version) {
			greatest = r.Version
		}
	}
	for _, r := range derived {
		if isRecorded[r.Version] {
			kept = append(kept, r)
			continue
		}
		if !finalReleaseRE.MatchString(r.Version) || !constraintengine.VersionLess(greatest, r.Version) {
			return nil, nil, false
		}
		extra = append(extra, r)
	}
	if len(kept) != len(recorded) {
		return nil, nil, false
	}
	return kept, extra, true
}

// newerReleasesOnly reports whether derived differs from recorded only
// because the extractor now finds final releases that are newer than every
// recorded one, and returns their versions. The strict definition, each of
// releases.from and releases.to on its own:
//   - every recorded release of the list is in the derived list with the same
//     commit;
//   - every extra release of the derived list is a final X.Y.Z release greater
//     (by version order) than the greatest recorded one of the same list;
//   - at least one of the two lists has extra releases;
//   - removing from derived the extra releases of both lists, the sources cited
//     at their commits (when no recorded release uses that commit) and their
//     install profiles, its facts equal the recorded facts.
func newerReleasesOnly(recorded, derived lineattest.LineAttestation) ([]string, bool) {
	rr, dr := recorded.Releases, derived.Releases
	if rr == nil || dr == nil {
		return nil, false
	}
	keptFrom, extraFrom, ok := splitNewer(rr.From, dr.From)
	if !ok {
		return nil, false
	}
	keptTo, extraTo, ok := splitNewer(rr.To, dr.To)
	if !ok || len(extraFrom)+len(extraTo) == 0 {
		return nil, false
	}
	recordedCommit := map[string]bool{}
	recordedVersion := map[string]bool{}
	for _, list := range [][]lineattest.Release{rr.From, rr.To} {
		for _, r := range list {
			// The order of a recorded version that is not a final release
			// against the extras is not defined: the class does not apply.
			if !finalReleaseRE.MatchString(r.Version) {
				return nil, false
			}
			recordedCommit[r.Commit] = true
			recordedVersion[r.Version] = true
		}
	}
	var missing []string
	extraVersion := map[string]bool{}
	extraCommit := map[string]bool{}
	for _, list := range [][]lineattest.Release{extraFrom, extraTo} {
		for _, r := range list {
			// An extra that names a release the record already has, in the
			// other list, or that occurs twice, is refused: removing it by
			// version would also remove what belongs to that other release.
			if recordedVersion[r.Version] || extraVersion[r.Version] {
				return nil, false
			}
			missing = append(missing, r.Version)
			extraVersion[r.Version] = true
			if !recordedCommit[r.Commit] {
				extraCommit[r.Commit] = true
			}
		}
	}
	stripped := derived
	stripped.Releases = &lineattest.Releases{From: keptFrom, To: keptTo}
	stripped.Evidence.Sources = nil
	for _, s := range derived.Evidence.Sources {
		if !extraCommit[s.Revision] {
			stripped.Evidence.Sources = append(stripped.Evidence.Sources, s)
		}
	}
	stripped.InstallProfiles = nil
	for _, p := range derived.InstallProfiles {
		if !extraVersion[p.Version] {
			stripped.InstallProfiles = append(stripped.InstallProfiles, p)
		}
	}
	rf, rerr := attestationFacts(recorded)
	sf, serr := attestationFacts(stripped)
	if rerr != nil || serr != nil || !bytes.Equal(rf, sf) {
		return nil, false
	}
	return missing, true
}

const (
	maxDiffPaths = 8
	maxDiffValue = 80
)

// differingFields names where two canonical JSON records differ: a path of
// member names and, inside lists, element indexes. A scalar that differs is
// shown with both values when neither is longer than 80 bytes; a list of
// another length is named with both lengths.
func differingFields(recorded, derived []byte) string {
	var a, b any
	for i, raw := range [][]byte{recorded, derived} {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return "the records cannot be compared field by field"
		}
		if i == 0 {
			a = v
		} else {
			b = v
		}
	}
	var out []string
	collectDiff("", a, b, &out)
	if len(out) == 0 {
		return "none found"
	}
	if len(out) > maxDiffPaths {
		more := len(out) - maxDiffPaths
		out = append(out[:maxDiffPaths], fmt.Sprintf("and %d more", more))
	}
	return strings.Join(out, ", ")
}

func collectDiff(path string, a, b any, out *[]string) {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			*out = append(*out, path+" (another kind of value)")
			return
		}
		keys := map[string]bool{}
		for k := range x {
			keys[k] = true
		}
		for k := range y {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			child := k
			if path != "" {
				child = path + "." + k
			}
			xv, inX := x[k]
			yv, inY := y[k]
			switch {
			case !inX:
				*out = append(*out, child+" (only derived)")
			case !inY:
				*out = append(*out, child+" (only recorded)")
			default:
				collectDiff(child, xv, yv, out)
			}
		}
	case []any:
		y, ok := b.([]any)
		if !ok {
			*out = append(*out, path+" (another kind of value)")
			return
		}
		if len(x) != len(y) {
			*out = append(*out, fmt.Sprintf("%s (recorded %d entries, derived %d)", path, len(x), len(y)))
			return
		}
		for i := range x {
			collectDiff(fmt.Sprintf("%s[%d]", path, i), x[i], y[i], out)
		}
	default:
		ra, rb := fmt.Sprint(a), fmt.Sprint(b)
		if ra == rb && fmt.Sprintf("%T", a) == fmt.Sprintf("%T", b) {
			return
		}
		if len(ra) > maxDiffValue || len(rb) > maxDiffValue {
			*out = append(*out, path)
			return
		}
		*out = append(*out, fmt.Sprintf("%s (recorded %s, derived %s)", path, ra, rb))
	}
}

// attesterRun is one run of the extractor that attests a fact family for
// one component, with the first line the extractor declares it derives
// ("" when it declares none).
type attesterRun struct {
	out   *extract.Output
	floor string
	err   error
}

// runAttester runs the extractor of the catalog that attests family for
// component over the pinned upstream bytes, derived at now, and returns
// its output and its declared first line. An extractor that names the
// component it attests (extract.ComponentAttester) is chosen only for that
// component; one that does not is chosen only for a family with exactly
// that one component.
func runAttester(ctx context.Context, src Source, catalog map[string]extractcli.Spec, concurrency int, family, component string, now time.Time) (*extract.Output, string, error) {
	if src == nil {
		return nil, "", fmt.Errorf("no upstream source is configured")
	}
	f, ok := lineattest.LookupFamily(family)
	if !ok || !f.Admits(component) {
		return nil, "", fmt.Errorf("fact family %s does not cover %s", logSafe(family), logSafe(component))
	}
	ids := make([]string, 0, len(catalog))
	for id := range catalog {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		spec := catalog[id]
		ex := spec.New(concurrency)
		if !attestsScope(ex, family, component, f) {
			continue
		}
		repo, err := extract.ParseRepo(spec.Repo)
		if err != nil {
			return nil, "", err
		}
		floor := attesterFloors[id]
		if floor != "" && !lineattest.ValidLine(floor) {
			return nil, "", fmt.Errorf("extractor %s has an invalid first line %q", id, floor)
		}
		out, err := extract.Run(ctx, ex, crdversions.ReleaseTags(ex, src), src, extract.Options{Repo: repo, DerivedAt: now.UTC().Truncate(time.Second)})
		return out, floor, err
	}
	return nil, "", fmt.Errorf("no extractor of this gate attests fact family %s for %s", logSafe(family), logSafe(component))
}

// admittedCanonical is the canonical JSON of an entry as admission reads it.
func admittedCanonical(admit func([]byte) (json.RawMessage, error), raw []byte) ([]byte, error) {
	if admit == nil {
		return nil, fmt.Errorf("no admission reader for this pack")
	}
	view, err := admit(raw)
	if err != nil {
		return nil, err
	}
	return extract.Canonical(view)
}
