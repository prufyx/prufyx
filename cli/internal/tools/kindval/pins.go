// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// Manifest pins: every custom-resource claim carries, in its evidence, the
// sha256 of every manifest file of the releases it names:
//
//	"evidence": {"manifestPins": [{"tag": "v1.2.3", "path": "deploy/crds.yaml", "sha256": "sha256:<64 hex>"}]}
//
// The file is refused before any cluster work when a claim has no pin for one
// of its files (or one too many), and the run refuses a fetched file whose
// digest is not its pin. The results list every file the run fetched.

// ManifestPinsMember is the one member of a custom-resource claim's evidence.
const ManifestPinsMember = "manifestPins"

// maxManifestPins bounds the distinct pins of one claims file.
const maxManifestPins = 400

// maxJSONDepth bounds the nesting the member walk accepts.
const maxJSONDepth = 64

var manifestDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// pinKey identifies one manifest file of a run: a release tag and a path.
type pinKey struct{ Tag, Path string }

// ManifestRecord is one manifest file the run fetched and found equal to its
// pin: the release tag, the commit it was fetched at, the path and
// the digest of the fetched bytes.
type ManifestRecord struct {
	Tag    string `json:"tag"`
	Commit string `json:"commit"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func (m ManifestRecord) validate() error {
	if m.Tag == "" || m.Path == "" || len(m.Commit) != 40 || strings.Trim(m.Commit, "0123456789abcdef") != "" || !manifestDigestRE.MatchString(m.SHA256) {
		return fmt.Errorf("manifest %q %q is not a tag, a full lowercase hex commit, a path and a sha256 digest", m.Tag, m.Path)
	}
	return nil
}

// pinError is a fetched file the pins do not allow: ReasonManifestPinMismatch.
type pinError struct{ msg string }

func (e *pinError) Error() string { return ReasonManifestPinMismatch + ": " + e.msg }

// errorReason is the reason code of a run error: the pin mismatch when err is
// one, else the install failure every other error has been.
func errorReason(err error) string {
	var pe *pinError
	if errors.As(err, &pe) {
		return ReasonManifestPinMismatch
	}
	return ""
}

// reasonOr is the reason code a run records on an error: the one it names, else
// install-failed.
func reasonOr(reason string) string {
	if reason == "" {
		return ReasonInstallFailed
	}
	return reason
}

// manifestLedger holds the pins of a run and what the run fetched. One entry
// per (tag, path); the digest is taken over the bytes handed to check, which
// are the bytes the caller then parses and applies, in the same process.
type manifestLedger struct {
	pins map[pinKey]string
	seen map[pinKey]ManifestRecord
	// own and control, when set, are the files pinned by the claims' own
	// evidence and by the reviewed controls; a file may be in both.
	own, control map[pinKey]string
	split        bool
}

// withSources tells the ledger which pins come from the claims' own evidence
// and which from the reviewed controls, so the records are listed apart.
func (l *manifestLedger) withSources(own, control map[pinKey]string) *manifestLedger {
	l.own, l.control, l.split = own, control, true
	return l
}

func newManifestLedger(pins map[pinKey]string) *manifestLedger {
	cp := make(map[pinKey]string, len(pins))
	for k, v := range pins {
		cp[k] = v
	}
	return &manifestLedger{pins: cp, seen: map[pinKey]ManifestRecord{}}
}

// check digests one fetched file and returns the digest, or a *pinError when
// the file has no pin, differs from its pin, or differs from an earlier fetch
// of the same (tag, path). A nil ledger has no pins: every file is unpinned.
func (l *manifestLedger) check(tag, commit, path string, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if l == nil {
		return "", &pinError{fmt.Sprintf("%s@%s: no manifest pins given, the file is not pinned", path, tag)}
	}
	key := pinKey{tag, path}
	if prev, ok := l.seen[key]; ok && (prev.SHA256 != digest || prev.Commit != commit) {
		return "", &pinError{fmt.Sprintf("%s@%s: fetched twice with a different digest or commit (%s at %s, then %s at %s)", path, tag, prev.SHA256, prev.Commit, digest, commit)}
	}
	pin, ok := l.pins[key]
	if !ok {
		return "", &pinError{fmt.Sprintf("%s@%s: the file is not pinned (digest %s)", path, tag, digest)}
	}
	if pin != digest {
		return "", &pinError{fmt.Sprintf("%s@%s: digest %s differs from its pin %s", path, tag, digest, pin)}
	}
	l.seen[key] = ManifestRecord{Tag: tag, Commit: commit, Path: path, SHA256: digest}
	return digest, nil
}

// records lists the files fetched and pinned by the claims' own evidence, in
// tag then path order. A ledger without sources lists every file.
func (l *manifestLedger) records() []ManifestRecord {
	if l == nil {
		return nil
	}
	return l.recordsOf(func(k pinKey) bool {
		if !l.split {
			return true
		}
		_, ok := l.own[k]
		return ok
	})
}

// controlRecords lists the files fetched and pinned by the reviewed controls.
func (l *manifestLedger) controlRecords() []ManifestRecord {
	if l == nil || !l.split {
		return nil
	}
	return l.recordsOf(func(k pinKey) bool { _, ok := l.control[k]; return ok })
}

func (l *manifestLedger) recordsOf(keep func(pinKey) bool) []ManifestRecord {
	var out []ManifestRecord
	for k, r := range l.seen {
		if keep(k) {
			out = append(out, r)
		}
	}
	sortManifests(out)
	return out
}

func sortManifests(list []ManifestRecord) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Tag != list[j].Tag {
			return list[i].Tag < list[j].Tag
		}
		return list[i].Path < list[j].Path
	})
}

// manifestsOf merges the manifest lists of the crd runs: one entry per (tag,
// path), canonical order. An entry that is not well formed, or two runs that
// disagree on a digest or commit of one (tag, path), is an error.
func manifestsOf(runs Runs) ([]ManifestRecord, error) {
	return mergeManifests(runs, func(r CRDRun) []ManifestRecord { return r.Manifests })
}

// controlManifestsOf is manifestsOf for the files of the reviewed controls.
func controlManifestsOf(runs Runs) ([]ManifestRecord, error) {
	return mergeManifests(runs, func(r CRDRun) []ManifestRecord { return r.ControlManifests })
}

func mergeManifests(runs Runs, of func(CRDRun) []ManifestRecord) ([]ManifestRecord, error) {
	have := map[pinKey]ManifestRecord{}
	for _, run := range runs.CRD {
		for _, m := range of(run) {
			if err := m.validate(); err != nil {
				return nil, err
			}
			key := pinKey{m.Tag, m.Path}
			if prev, ok := have[key]; ok && prev != m {
				return nil, fmt.Errorf("manifest %s of %s is recorded twice with a different digest or commit", m.Path, m.Tag)
			}
			have[key] = m
		}
	}
	if len(have) == 0 {
		return nil, nil
	}
	out := make([]ManifestRecord, 0, len(have))
	for _, m := range have {
		out = append(out, m)
	}
	sortManifests(out)
	return out, nil
}

// isCRDKind reports whether a claim kind runs custom-resource manifests.
func isCRDKind(kind string) bool {
	switch kind {
	case KindCRDVersion, KindCRDRemoval, KindCRDPair, KindCRDField:
		return true
	}
	return false
}

// carriesPins reports whether a claim brings its own pins in its evidence: a
// custom-resource claim that is not a reviewed control. The controls are pinned
// by the controls file (controlPins), and a claims file's control claims are
// exactly the reviewed ones (checkControls).
func carriesPins(cl Claim) bool { return isCRDKind(cl.Kind) && cl.Control == "" }

// runPins are the pins of a run of the claims file: those of its own
// custom-resource claims plus those of the reviewed controls it carries. A
// file or a control that two sources pin to different digests refuses the run.
func runPins(data []byte, claims Claims) (map[pinKey]string, error) {
	set, err := runPinSet(data, claims)
	if err != nil {
		return nil, err
	}
	return set.all, nil
}

// pinSet are the pins of a run by source: the claims' own, the reviewed
// controls', and both together.
type pinSet struct {
	all, own, control map[pinKey]string
}

// runPinSet is runPins with the sources apart.
func runPinSet(data []byte, claims Claims) (pinSet, error) {
	own, err := claimsPins(data, claims)
	if err != nil {
		return pinSet{}, err
	}
	// One file at two commits in the claims is refused here, before any cluster
	// work and at evaluate alike.
	if _, _, err := claimCommits(claims); err != nil {
		return pinSet{}, err
	}
	set := pinSet{all: map[pinKey]string{}, own: own, control: map[pinKey]string{}}
	for k, v := range own {
		set.all[k] = v
	}
	hasControl := false
	for _, cl := range claims.Claims {
		hasControl = hasControl || (cl.Control != "" && isCRDKind(cl.Kind))
	}
	if !hasControl {
		return set, nil
	}
	reviewed, err := reviewedControlPins()
	if err != nil {
		return pinSet{}, err
	}
	for key, digest := range reviewed {
		if prev, ok := own[key]; ok && prev != digest {
			return pinSet{}, fmt.Errorf("%s of %s is pinned to two different digests (claims and reviewed controls)", key.Path, key.Tag)
		}
		set.all[key] = digest
		set.control[key] = digest
	}
	return set, nil
}

// claimCommits are the commits the claims give their files, apart for the
// claims' own custom-resource claims and for the reviewed controls' claims. One
// file (tag and path) with two different commits anywhere in the claims is
// refused.
func claimCommits(claims Claims) (own, control map[pinKey]string, err error) {
	own, control = map[pinKey]string{}, map[pinKey]string{}
	all := map[pinKey]string{}
	for _, cl := range claims.Claims {
		if !isCRDKind(cl.Kind) {
			continue
		}
		releases, err := claimReleases(cl)
		if err != nil {
			return nil, nil, fmt.Errorf("claim %s: %v", cl.ID, err)
		}
		dest := own
		if cl.Control != "" {
			dest = control
		}
		for _, r := range releases {
			for _, f := range r.Files {
				key := pinKey{r.Tag, f}
				if prev, ok := all[key]; ok && prev != r.Commit {
					return nil, nil, &pinError{fmt.Sprintf("claims: %s of %s is named with two different commits", f, r.Tag)}
				}
				all[key] = r.Commit
				dest[key] = r.Commit
			}
		}
	}
	return own, control, nil
}

// bindRunsToPins makes the crd runs self-consistent before they are read as
// evidence. A manifest a run reports must equal the pin of its source (the
// claims' own pins for manifests, the reviewed controls' pins for
// controlManifests), or the evaluation is refused. A release state with
// fetched files is kept only when every file it reports, and every file the
// claims name for that release, is in the reported manifests with the digest
// the state reports; otherwise its pair, release or fields become an error
// with the reason manifest-pin-mismatch. A run file of an older tool, or of an
// earlier run, that carries no manifests thus decides nothing.
func bindRunsToPins(claims Claims, set pinSet, runs *Runs) error {
	ownCommit, controlCommit, err := claimCommits(claims)
	if err != nil {
		return err
	}
	for _, run := range runs.CRD {
		listed := map[pinKey]ManifestRecord{}
		for _, m := range run.Manifests {
			key := pinKey{m.Tag, m.Path}
			if want, ok := set.own[key]; !ok || want != m.SHA256 {
				return &pinError{fmt.Sprintf("manifests: %s of %s is not pinned by the claims, or differs from its pin", m.Path, m.Tag)}
			}
			if c, ok := ownCommit[key]; !ok || c != m.Commit {
				return &pinError{fmt.Sprintf("manifests: %s of %s is not at the commit the claims name", m.Path, m.Tag)}
			}
			listed[key] = m
		}
		for _, m := range run.ControlManifests {
			if prev, ok := listed[pinKey{m.Tag, m.Path}]; ok && prev.Commit != m.Commit {
				return &pinError{fmt.Sprintf("controlManifests: %s of %s is listed with two different commits", m.Path, m.Tag)}
			}
			if c, ok := controlCommit[pinKey{m.Tag, m.Path}]; !ok || c != m.Commit {
				return &pinError{fmt.Sprintf("controlManifests: %s of %s is not at the commit the control claims name", m.Path, m.Tag)}
			}
			if want, ok := set.control[pinKey{m.Tag, m.Path}]; !ok || want != m.SHA256 {
				return &pinError{fmt.Sprintf("controlManifests: %s of %s is not pinned by the reviewed controls, or differs from its pin", m.Path, m.Tag)}
			}
		}
	}
	covered := map[pinKey]string{}
	for _, of := range []func(Runs) ([]ManifestRecord, error){manifestsOf, controlManifestsOf} {
		list, err := of(*runs)
		if err != nil {
			return err
		}
		for _, m := range list {
			covered[pinKey{m.Tag, m.Path}] = m.SHA256
		}
	}
	type relKey struct{ project, tag string }
	named := map[relKey]map[string]bool{}
	for _, cl := range claims.Claims {
		if !isCRDKind(cl.Kind) {
			continue
		}
		releases, err := claimReleases(cl)
		if err != nil {
			return fmt.Errorf("claim %s: %v", cl.ID, err)
		}
		for _, r := range releases {
			k := relKey{cl.Subject.Project, r.Tag}
			if named[k] == nil {
				named[k] = map[string]bool{}
			}
			for _, f := range r.Files {
				named[k][f] = true
			}
		}
	}
	// problem is why a release state cannot be trusted, or "". A state with an
	// error decides nothing; a state that is to decide (need) must report files.
	problem := func(project, tag string, state CRDReleaseState, need bool) string {
		if state.Error != "" {
			return ""
		}
		if len(state.Files) == 0 {
			if need {
				return fmt.Sprintf("no file of %s is reported, so nothing was installed from a manifest", tag)
			}
			return ""
		}
		got := map[string]bool{}
		for _, f := range state.Files {
			got[f.Path] = true
			if d, ok := covered[pinKey{tag, f.Path}]; !ok || d != f.SHA256 {
				return fmt.Sprintf("%s of %s is not in the run's manifests with the digest the run reports", f.Path, tag)
			}
		}
		for path := range named[relKey{project, tag}] {
			if !got[path] {
				return fmt.Sprintf("%s of %s, a file of the claims, is not in the run", path, tag)
			}
		}
		return ""
	}
	fieldClaims := map[string]Claim{}
	for _, cl := range claims.Claims {
		if cl.Kind == KindCRDField {
			fieldClaims[cl.ID] = cl
		}
	}
	// An entry is kept only when the claims build its id: a pair or a single of
	// the claims, with the same project and releases.
	type pairKey struct{ project, from, to string }
	type singleKey struct{ project, tag string }
	pairsOf := map[string]pairKey{}
	for _, p := range claims.Pairs() {
		pairsOf[p.ID] = pairKey{p.Project, p.From.Tag, p.To.Tag}
	}
	singlesOf := map[string]singleKey{}
	for _, sg := range claims.Singles() {
		singlesOf[sg.ID] = singleKey{sg.Project, sg.Release.Tag}
	}
	const (
		pairGood  = 1 // bound, no error: decides
		pairError = 2 // bound, with an error of its own: decides nothing
	)
	for ri := range runs.CRD {
		run := &runs.CRD[ri]
		state := map[string]int{}
		for i := range run.Pairs {
			p := &run.Pairs[i]
			need := p.Error == "" && p.From.Error == "" && p.To.Error == ""
			msg := ""
			if want, ok := pairsOf[p.ID]; p.ID != pairID(p.Project, p.FromTag, p.ToTag) || !ok || want != (pairKey{p.Project, p.FromTag, p.ToTag}) {
				msg = "the id of the pair is not built from its project and releases, or is no pair of the claims"
			}
			if msg == "" {
				msg = problem(p.Project, p.FromTag, p.From, need)
			}
			if msg == "" {
				msg = problem(p.Project, p.ToTag, p.To, need)
			}
			if msg != "" {
				// The pair decides nothing: its states are dropped, so no claim
				// is read from them, and its error carries the reason.
				p.From, p.To = CRDReleaseState{}, CRDReleaseState{}
				p.Error, p.Reason = ReasonManifestPinMismatch+": "+msg, ReasonManifestPinMismatch
				continue
			}
			if need {
				state[p.ID] = pairGood
			} else {
				state[p.ID] = pairError
			}
		}
		for i := range run.Releases {
			r := &run.Releases[i]
			msg := ""
			if want, ok := singlesOf[r.ID]; r.ID != singleID(r.Project, r.Tag) || !ok || want != (singleKey{r.Project, r.Tag}) {
				msg = "the id of the release is not built from its project and tag, or is no release of the claims"
			}
			if msg == "" {
				msg = problem(r.Project, r.Tag, r.State, r.Unavailable == "" && r.Error == "")
			}
			if msg != "" {
				r.State = CRDReleaseState{}
				r.Error, r.Reason = ReasonManifestPinMismatch+": "+msg, ReasonManifestPinMismatch
			}
		}
		for i := range run.Fields {
			f := &run.Fields[i]
			// A fields entry decides only through the pair its claim names. With
			// the pair missing, voided, or of another id, the entry is voided.
			// With the pair bound but carrying an error of its own (a fetch or
			// install failure), an entry that itself carries an error or a skip
			// keeps its real reason: it decides nothing. One that carries
			// answers is voided.
			cl, ok := fieldClaims[f.ID]
			if ok && f.Pair == pairID(cl.Subject.Project, tagOf(cl.Subject.From), tagOf(cl.Subject.To)) {
				switch state[f.Pair] {
				case pairGood:
					continue
				case pairError:
					if f.Error != "" || f.Skip != "" {
						continue
					}
				}
			}
			*f = CRDFieldResult{ID: f.ID, Pair: f.Pair, Change: f.Change, Error: ReasonManifestPinMismatch + ": the field entry has no bound pair of its claim in the run", Reason: ReasonManifestPinMismatch}
		}
	}
	return nil
}

// claimReleases lists the releases a custom-resource claim names.
func claimReleases(cl Claim) ([]CRDRelease, error) {
	if cl.Kind == KindCRDVersion {
		if cl.Subject.Release == nil {
			return nil, errors.New("no release")
		}
		return []CRDRelease{*cl.Subject.Release}, nil
	}
	from, err := releaseSubject(cl.Subject.From)
	if err != nil {
		return nil, err
	}
	to, err := releaseSubject(cl.Subject.To)
	if err != nil {
		return nil, err
	}
	return []CRDRelease{from, to}, nil
}

// claimMemberNames are the exact member names of a claim.
var claimMemberNames = func() map[string]bool {
	out := map[string]bool{}
	t := reflect.TypeOf(Claim{})
	for i := 0; i < t.NumField(); i++ {
		if name := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]; name != "" && name != "-" {
			out[name] = true
		}
	}
	return out
}()

// rejectRepeatedMembers walks a JSON document and refuses a member name that
// is written twice in one object (names compared as decoded, so an escaped
// spelling counts), nesting beyond maxJSONDepth, and anything after the first
// value. encoding/json keeps the last of a repeated member: two readers of
// one file could then disagree.
func rejectRepeatedMembers(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		obj       bool
		expectKey bool
		names     map[string]bool
	}
	var stack []frame
	done := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if done {
			return errors.New("data after the document")
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return fmt.Errorf("nested deeper than %d", maxJSONDepth)
				}
				f := frame{obj: t == '{'}
				if f.obj {
					f.expectKey, f.names = true, map[string]bool{}
				}
				stack = append(stack, f)
			default:
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].obj {
					stack[n-1].expectKey = true
				}
			}
		default:
			if n := len(stack); n > 0 && stack[n-1].obj {
				top := &stack[n-1]
				if top.expectKey {
					name, _ := tok.(string)
					if top.names[name] {
						return fmt.Errorf("member %q is repeated", name)
					}
					top.names[name], top.expectKey = true, false
				} else {
					top.expectKey = true
				}
			}
		}
		if len(stack) == 0 {
			done = true
		}
	}
	if len(stack) != 0 {
		return errors.New("document is not complete")
	}
	return nil
}

// claimsPins checks the manifest pins of a claims file, from the bytes the
// claims were decoded from, and returns them. The file is refused when a
// member is repeated anywhere; when a custom-resource claim has a member whose
// name is not one of the claim's, in exact case; when its evidence is anything
// but {"manifestPins": [...]} with exact member names; when a pin is not a tag,
// a path and a sha256 digest; when its pins are not exactly one per (tag,
// path) of the releases it names; or when two claims pin one (tag, path) to
// different digests. A file with no custom-resource claim has no pins.
func claimsPins(data []byte, claims Claims) (map[pinKey]string, error) {
	var crd []Claim
	for _, cl := range claims.Claims {
		if carriesPins(cl) {
			crd = append(crd, cl)
		}
	}
	if len(crd) == 0 {
		return map[pinKey]string{}, nil
	}
	if err := rejectRepeatedMembers(data); err != nil {
		return nil, fmt.Errorf("claims: %v", err)
	}
	var file struct {
		Claims []map[string]json.RawMessage `json:"claims"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Claims) != len(claims.Claims) {
		return nil, fmt.Errorf("claims: not a claims file: %v", err)
	}
	pins := map[pinKey]string{}
	for i, cl := range claims.Claims {
		if !carriesPins(cl) {
			continue
		}
		members := file.Claims[i]
		for name := range members {
			if !claimMemberNames[name] {
				return nil, fmt.Errorf("claim %s: member %q is not a member of a claim (names are exact case)", cl.ID, name)
			}
		}
		raw, ok := members["evidence"]
		if !ok || len(bytes.TrimSpace(raw)) == 0 {
			return nil, fmt.Errorf("claim %s: no evidence.%s: every file of its releases needs a pin", cl.ID, ManifestPinsMember)
		}
		claimPins, err := evidencePins(raw)
		if err != nil {
			return nil, fmt.Errorf("claim %s: evidence: %v", cl.ID, err)
		}
		releases, err := claimReleases(cl)
		if err != nil {
			return nil, fmt.Errorf("claim %s: %v", cl.ID, err)
		}
		want := map[pinKey]bool{}
		for _, r := range releases {
			for _, p := range r.Files {
				want[pinKey{r.Tag, p}] = true
			}
		}
		for key := range want {
			if _, ok := claimPins[key]; !ok {
				return nil, fmt.Errorf("claim %s: file %s of release %s has no pin", cl.ID, key.Path, key.Tag)
			}
		}
		for key, digest := range claimPins {
			if !want[key] {
				return nil, fmt.Errorf("claim %s: pin for %s of %s, which no release of the claim names", cl.ID, key.Path, key.Tag)
			}
			if prev, ok := pins[key]; ok && prev != digest {
				return nil, fmt.Errorf("claim %s: %s of %s is pinned to two different digests", cl.ID, key.Path, key.Tag)
			}
			pins[key] = digest
		}
		if len(pins) > maxManifestPins {
			return nil, fmt.Errorf("claims: more than %d distinct manifest pins", maxManifestPins)
		}
	}
	return pins, nil
}

// evidencePins reads the evidence of a custom-resource claim strictly: an
// object with the one member manifestPins, an array of objects with exactly
// the members tag, path and sha256, one pin per (tag, path).
func evidencePins(raw json.RawMessage) (map[pinKey]string, error) {
	var ev map[string]json.RawMessage
	if err := json.Unmarshal(raw, &ev); err != nil || ev == nil {
		return nil, errors.New("not an object")
	}
	for name := range ev {
		if name != ManifestPinsMember {
			return nil, fmt.Errorf("member %q is not %s (exact case, no other member)", name, ManifestPinsMember)
		}
	}
	list, ok := ev[ManifestPinsMember]
	if !ok {
		return nil, fmt.Errorf("no %s", ManifestPinsMember)
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(list, &entries); err != nil || entries == nil {
		return nil, fmt.Errorf("%s is not an array of pins", ManifestPinsMember)
	}
	out := map[pinKey]string{}
	for i, e := range entries {
		var fields [3]string
		for j, name := range []string{"tag", "path", "sha256"} {
			v, ok := e[name]
			if !ok {
				return nil, fmt.Errorf("pin %d has no %q", i, name)
			}
			if err := json.Unmarshal(v, &fields[j]); err != nil || fields[j] == "" {
				return nil, fmt.Errorf("pin %d: %q is not a non-empty string", i, name)
			}
		}
		if len(e) != 3 {
			return nil, fmt.Errorf("pin %d has a member other than tag, path and sha256 (exact case)", i)
		}
		if !manifestDigestRE.MatchString(fields[2]) {
			return nil, fmt.Errorf("pin %d: sha256 %q is not sha256:<64 lowercase hex>", i, fields[2])
		}
		key := pinKey{fields[0], fields[1]}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("pin %d: %s of %s is pinned twice", i, key.Path, key.Tag)
		}
		out[key] = fields[2]
	}
	return out, nil
}
