// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"regexp"
	"strings"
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
	return verifyStoredTrustStates(store, profile)
}
