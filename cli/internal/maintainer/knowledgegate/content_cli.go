// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// contentSignArgs are the parsed inputs of "approval sign --onboarding ...
// --schema content-v1". The schema is chosen only by that flag: without it
// the signer writes the batch schema it always wrote. The owner tier only: a
// bot identity never signs a content-bound file.
type contentSignArgs struct {
	draftPath, baseDir, headDir, keysPath, keysDigest, identity, output, summaryOut string
	validFor                                                                        time.Duration
	validForSet                                                                     bool
	k                                                                               keyFlags
}

// cmdContentSignFlags is the one entry of the signer into the content-bound
// schema: the flag value must be exactly content-v1, the supervised and bot
// admission inputs are refused, and everything else is checked before any key
// is read.
func cmdContentSignFlags(schema string, provided map[string]bool, a contentSignArgs, env approvalEnv, layout Layout, stdout io.Writer, supervised bool) (int, error) {
	if schema != ContentSchemaFlag {
		return 2, fmt.Errorf("--schema %q is not known; the only value is %s", logSafe(schema), ContentSchemaFlag)
	}
	if supervised {
		return 2, errors.New("content-bound approvals are not signed in supervised mode")
	}
	for name := range provided {
		if strings.HasPrefix(name, "admission-") || name == "expected-key-id" {
			return 2, errors.New("content-bound approvals take no bot admission flag")
		}
	}
	if !a.validForSet {
		a.validFor = ContentSignerValidity
	}
	return cmdContentSign(a, env, layout, stdout)
}

func cmdContentSign(a contentSignArgs, env approvalEnv, layout Layout, stdout io.Writer) (int, error) {
	if a.draftPath == "" || a.baseDir == "" || a.headDir == "" || a.keysPath == "" || a.keysDigest == "" || a.identity == "" {
		return 2, usageError{"--onboarding, --base, --head, --keys, --keys-digest and --identity are required"}
	}
	if a.validFor < time.Minute || a.validFor > MaxOnboardingValidity {
		return 2, errors.New("--valid-for must be between 1m and 72h")
	}
	if layout.Onboarding.Dir == "" {
		return 2, errors.New("this layout has no onboarding directory")
	}
	rawDraft, err := readBoundedFile(a.draftPath, maxOnboardingBytes+1)
	if err != nil {
		return 2, err
	}
	var draft onboardingDraft
	if err := strictDecode([]byte(strings.TrimSuffix(string(rawDraft), "\n")), &draft); err != nil {
		return 2, fmt.Errorf("the draft: %w", err)
	}
	if _, _, err := batchTrees(layout, a.baseDir, a.headDir); err != nil {
		return 2, err
	}
	keys, err := loadKeysFile(a.keysPath, a.keysDigest)
	if err != nil {
		return 2, err
	}
	if keys.isBot(a.identity) || !keys.isOwner(a.identity) {
		return 2, errors.New("content-bound approvals are signed by an owner identity only")
	}
	if env.random == nil || env.confirm == nil {
		return 2, errors.New("no source of randomness or terminal to confirm on")
	}
	// The entries a content-bound approval signs are computed from the path
	// classes of the gate, which this revision does not carry: no key is read
	// and nothing is written.
	return 2, errors.New("content-bound signing is not available in this build: the path classes that compute the signed entries are a later change")
}
