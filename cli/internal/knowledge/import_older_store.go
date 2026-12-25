// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// storedSelectionParts is what every check of a stored selection reads before
// it looks at the index: the trust state the selection names, the admitted
// index bytes, and the trust receipt, all bound to each other by digest.
type storedSelectionParts struct {
	material   *trustMaterial
	rel        string
	target     []byte
	receipt    TrustReceipt
	verifiedAt time.Time
}

// readStoredSelectionParts reads and checks the parts of a stored selection
// that do not need this build to understand the index: the trust state, the
// target and receipt digests, the binding of the admission to the trust state,
// and the receipt against that trust state.
func readStoredSelectionParts(store *storeFS, selected selectionPointer, profile profileSpec) (storedSelectionParts, error) {
	material, err := loadTrustByDigestForProfile(store, selected.TrustStateDigest, profile)
	if err != nil {
		return storedSelectionParts{}, ErrIntegrity
	}
	rel := admissionRelative(selected.BundleDigest, selected.TrustReceiptDigest)
	target, targetErr := store.read(rel+"/target.json", maxPackageEntry)
	receiptRaw, receiptErr := store.read(rel+"/trust-receipt.json", maxStateFile)
	binding, bindingErr := loadDigestPointer(store, rel+"/trust-state.json")
	var receipt TrustReceipt
	if targetErr != nil || receiptErr != nil || bindingErr != nil || binding != selected.TrustStateDigest || digestBytes(target) != selected.BundleDigest || digestBytes(receiptRaw) != selected.TrustReceiptDigest || decodeCanonicalStrict(receiptRaw, &receipt) != nil || validateTrustReceiptForProfile(receipt, selected, material, int64(len(target)), profile) != nil {
		return storedSelectionParts{}, ErrIntegrity
	}
	verifiedAt, err := parseTime(receipt.VerifiedAt)
	if err != nil {
		return storedSelectionParts{}, ErrIntegrity
	}
	return storedSelectionParts{material: material, rel: rel, target: target, receipt: receipt, verifiedAt: verifiedAt}, nil
}

// selectionDigestForImport is the digest of the prior selection for an
// import. A selection that passes the strict check counts as before. A
// selection that fails it counts only as "intact but not readable by this
// build" (see olderStoreIntact), because replacing such a store is the one
// repair an import can make. Every other failure is ErrIntegrity as before.
// No selection file is an empty digest and no error.
func selectionDigestForImport(store *storeFS, profile profileSpec, admit AdmitFunc) (string, error) {
	digest, err := selectionDigestForProfile(store, profile, admit)
	if err == nil || !errors.Is(err, ErrIntegrity) || !profile.split {
		return digest, err
	}
	raw, readErr := store.read("selection.json", 4096)
	if readErr != nil {
		return "", err
	}
	selected, loadErr := loadSelection(store)
	if loadErr != nil || olderStoreIntact(store, selected, profile, admit) != nil {
		return "", err
	}
	return digestBytes(raw), nil
}

var projectSlugRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)

// signedProjectPaths lists the project targets of a stored signed targets
// role: project slug to target path. It reads names from the signed metadata,
// never from the index. A role without the index target, with a name that is
// no project target, with two paths for one slug, or without any project is
// not intact.
func signedProjectPaths(targetsRaw []byte, profile profileSpec) (map[string]string, error) {
	parsed, err := metadata.Targets().FromBytes(targetsRaw)
	if err != nil || parsed == nil || parsed.Signed.Targets[profile.targetPath] == nil {
		return nil, ErrIntegrity
	}
	result := map[string]string{}
	for name := range parsed.Signed.Targets {
		if name == profile.targetPath {
			continue
		}
		var slug string
		switch {
		case strings.HasPrefix(name, cncfcheck.ExternalProjectTargetPrefix):
			slug = strings.TrimPrefix(name, cncfcheck.ExternalProjectTargetPrefix)
		case strings.HasPrefix(name, cncfcheck.ExternalCommunityTargetPrefix):
			slug = strings.TrimPrefix(name, cncfcheck.ExternalCommunityTargetPrefix)
		default:
			return nil, ErrIntegrity
		}
		if !strings.HasSuffix(slug, cncfcheck.ExternalProjectTargetSuffix) {
			return nil, ErrIntegrity
		}
		slug = strings.TrimSuffix(slug, cncfcheck.ExternalProjectTargetSuffix)
		if !projectSlugRE.MatchString(slug) {
			return nil, ErrIntegrity
		}
		if _, dup := result[slug]; dup {
			return nil, ErrIntegrity
		}
		result[slug] = name
	}
	if len(result) < 1 || len(result) > cncfcheck.MaxExternalIndexProjects {
		return nil, ErrIntegrity
	}
	return result, nil
}

// olderStoreIntact reports nil only for a stored selection that is intact
// and unreadable here: every check that does not need this build to
// understand the index passes, every project file named by the SIGNED targets
// role is present (and no other file), and the stored package re-verifies in
// full under the stored trust material at the receipt's time. That
// verification authenticates every signed target before the index is read
// (verifySplitTargets with a nil selection), and the only way out it may
// end in is ErrUnsupportedKnowledge with no ErrIntegrity anywhere in the
// chain. It never loosens validateStoredSelection for its other callers.
func olderStoreIntact(store *storeFS, selected selectionPointer, profile profileSpec, admit AdmitFunc) error {
	if admit == nil || !profile.split {
		return ErrIntegrity
	}
	parts, err := readStoredSelectionParts(store, selected, profile)
	if err != nil {
		return err
	}
	paths, err := signedProjectPaths(parts.material.targets, profile)
	if err != nil {
		return err
	}
	dir, err := store.openDir(parts.rel+"/projects", false)
	if err != nil {
		return ErrIntegrity
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil || len(names) != len(paths) {
		return ErrIntegrity
	}
	pkg := packageFromStoredWithProjects(parts.material, parts.target, selected.BundleDigest, profile, nil)
	for slug, targetPath := range paths {
		raw, readErr := store.read(parts.rel+"/projects/"+slug+".json", maxPackageEntry)
		if readErr != nil {
			return ErrIntegrity
		}
		pkg.files[hashedTargetMember(targetPath, strings.TrimPrefix(digestBytes(raw), "sha256:"))] = append([]byte(nil), raw...)
	}
	for _, name := range names {
		if _, ok := paths[strings.TrimSuffix(name, ".json")]; !ok || !strings.HasSuffix(name, ".json") {
			return ErrIntegrity
		}
	}
	verified, err := verifyPackageForProfile(pkg, profile, parts.material, nil, "", &parts.verifiedAt, nil)
	if err != nil || verified.refreshErr == nil {
		return ErrIntegrity
	}
	classified := classifyTUFError(verified.refreshErr)
	if !errors.Is(classified, ErrUnsupportedKnowledge) || errors.Is(classified, ErrIntegrity) {
		return ErrIntegrity
	}
	if verified.material.stateDigest != selected.TrustStateDigest {
		return ErrIntegrity
	}
	return verifyStoredTrustStatesAllowingUnfinished(store, profile, selected)
}

// verifyStoredTrustStatesAllowingUnfinished is verifyStoredTrustStates for
// the older-store check only. It lets any number of trust state directories be
// unfinished (files missing, as a stop between two writes of
// persistTrustMaterial leaves one) when nothing names the directory: not the
// current pointer, the selection, the pending mark (prior, accepted,
// published) or an admission binding. No mark is needed. Every other directory
// must load as before. Price: an old directory that nothing names, in which a
// file was DELETED, passes too. A directory with a changed or extra file, a
// link, a wrong name, or one that something names is refused; so is an
// unreadable mark or binding. Nothing loads such a directory: the pointers
// load only what they name, and verifyStoredTrustStates (open.go) still
// refuses the whole store for it, only to classify it.
func verifyStoredTrustStatesAllowingUnfinished(store *storeFS, profile profileSpec, selected selectionPointer) error {
	dir, err := store.openDir("trust/states", false)
	if err != nil {
		return fmt.Errorf("trust states: %w", ErrIntegrity)
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return fmt.Errorf("trust states: %w", ErrIntegrity)
	}
	var named map[string]bool
	for _, name := range names {
		digest := "sha256:" + name
		if _, loadErr := loadTrustByDigestForProfile(store, digest, profile); loadErr == nil {
			continue
		}
		if named == nil {
			var namedErr error
			if named, namedErr = namedTrustStates(store, selected); namedErr != nil {
				return fmt.Errorf("stored trust state: %w", ErrIntegrity)
			}
		}
		if named[digest] || unfinishedStateIsRight(store, name, profile) != nil {
			return fmt.Errorf("stored trust state: %w", ErrIntegrity)
		}
	}
	return nil
}

// namedTrustStates is every trust state digest that a pointer, an admission
// binding or the pending mark names: current, selected, prior, accepted,
// published, and the binding of every admission. A directory in this set is
// never let through as unfinished. Anything unreadable is an error (fail
// closed); a missing mark or a missing binding names nothing.
func namedTrustStates(store *storeFS, selected selectionPointer) (map[string]bool, error) {
	named := map[string]bool{selected.TrustStateDigest: true}
	current, err := loadDigestPointer(store, "trust/current.json")
	if err != nil {
		return nil, ErrIntegrity
	}
	named[current] = true
	pending, err := loadImportPending(store)
	if err != nil {
		return nil, ErrIntegrity
	}
	if pending != nil {
		for _, d := range []string{pending.PriorTrustStateDigest, pending.AcceptedTrustStateDigest, pending.PublishedTrustStateDigest} {
			if d != "" {
				named[d] = true
			}
		}
	}
	bundles, err := store.openDir("admissions", false)
	if err != nil {
		return nil, ErrIntegrity
	}
	bundleNames, err := bundles.Readdirnames(-1)
	bundles.Close()
	if err != nil {
		return nil, ErrIntegrity
	}
	for _, bundle := range bundleNames {
		receipts, openErr := store.openDir("admissions/"+bundle, false)
		if openErr != nil {
			return nil, ErrIntegrity
		}
		receiptNames, readErr := receipts.Readdirnames(-1)
		receipts.Close()
		if readErr != nil {
			return nil, ErrIntegrity
		}
		for _, receipt := range receiptNames {
			digest, bindErr := loadDigestPointer(store, "admissions/"+bundle+"/"+receipt+"/trust-state.json")
			if os.IsNotExist(bindErr) || errors.Is(bindErr, syscall.ENOENT) {
				continue
			}
			if bindErr != nil {
				return nil, ErrIntegrity
			}
			named[digest] = true
		}
	}
	return named, nil
}

var stateDirName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// writeTempName is the exact form storeFS.write (randomTemp) gives the
// temporary file of a write: ".write-" and 32 lower-case hex digits.
var writeTempName = regexp.MustCompile(`^\.write-[0-9a-f]{32}$`)

// isWriteTemp is true for a regular file with such a name; a link, a
// directory or another name is not one.
func isWriteTemp(entry os.DirEntry) bool {
	return entry.Type().IsRegular() && writeTempName.MatchString(entry.Name())
}

// unfinishedStateIsRight reports nil only for a state directory that is
// missing at least one of its files and in which everything present is
// right: only the names persistTrustMaterial writes, regular files, state.json
// matching the name of the directory, and every other file matching what
// state.json says of it.
func unfinishedStateIsRight(store *storeFS, name string, profile profileSpec) error {
	// A directory without state.json has no content to match its name, so the
	// name must be exactly the 64 lower-case hex digits of a digest.
	if !stateDirName.MatchString(name) {
		return ErrIntegrity
	}
	rel := "trust/states/" + name
	dir, err := store.openDir(rel, false)
	if err != nil {
		return ErrIntegrity
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return ErrIntegrity
	}
	roleFiles := map[string]bool{"root": true, "timestamp": true, "snapshot": true, "targets": true}
	hasState, onlyTemp := false, true
	for _, entry := range entries {
		switch {
		case isWriteTemp(entry):
			// A write cut by a kill: never read, never counted.
		case entry.Name() == "roots":
			onlyTemp = false
			if !entry.IsDir() {
				return ErrIntegrity
			}
		case entry.Name() == "state.json" || roleFiles[strings.TrimSuffix(entry.Name(), ".json")] && strings.HasSuffix(entry.Name(), ".json"):
			onlyTemp = false
			hasState = hasState || entry.Name() == "state.json"
			if !entry.Type().IsRegular() {
				return ErrIntegrity
			}
		default:
			return ErrIntegrity
		}
	}
	if !hasState {
		// Stopped before state.json was renamed into place: the directory may
		// hold nothing but such temporary files.
		if onlyTemp {
			return nil
		}
		return ErrIntegrity
	}
	raw, err := store.read(rel+"/state.json", maxStateFile)
	if err != nil || digestBytes(raw) != "sha256:"+name {
		return ErrIntegrity
	}
	var state trustState
	if decodeCanonicalStrict(raw, &state) != nil || validateTrustState(state) != nil {
		return ErrIntegrity
	}
	missing := 0
	wantRoots := map[string]string{}
	for _, entry := range state.RootHistory {
		wantRoots[fmt.Sprintf("%d.root.json", entry.Version)] = entry.Digest
	}
	if rootsDir, openErr := store.openDir(rel+"/roots", false); openErr == nil {
		rootEntries, readErr := rootsDir.ReadDir(-1)
		rootsDir.Close()
		if readErr != nil {
			return ErrIntegrity
		}
		wanted := 0
		for _, entry := range rootEntries {
			if isWriteTemp(entry) {
				continue
			}
			wanted++
			want, ok := wantRoots[entry.Name()]
			if !ok || !entry.Type().IsRegular() {
				return ErrIntegrity
			}
			got, readErr := store.read(rel+"/roots/"+entry.Name(), maxStateFile)
			if readErr != nil || digestBytes(got) != want {
				return ErrIntegrity
			}
		}
		missing += len(wantRoots) - wanted
	} else if errors.Is(openErr, syscall.ENOENT) {
		missing += len(wantRoots)
	} else {
		return ErrIntegrity
	}
	for role, receipt := range map[string]RoleReceipt{"root": state.Root, "timestamp": state.Timestamp, "snapshot": state.Snapshot, "targets": state.Targets} {
		got, readErr := store.read(rel+"/"+role+".json", maxStateFile)
		present := readErr == nil
		if readErr != nil && !errors.Is(readErr, syscall.ENOENT) {
			return ErrIntegrity
		}
		switch {
		case receipt.Version == 0 && present:
			return ErrIntegrity
		case receipt.Version == 0:
		case !present:
			missing++
		case digestBytes(got) != receipt.Digest || validateTUFJSONForTarget(got, profile.targetPath) != nil || roleReceiptFromRaw(role, got) != receipt:
			return ErrIntegrity
		}
	}
	if missing < 1 {
		return ErrIntegrity
	}
	return nil
}
