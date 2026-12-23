// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"

	"github.com/prufyx/prufyx/cli/internal/rendercompare"
)

// optionRecords takes the directory of --option-records. An empty value is
// refused, so that the check is never switched off without a word.
func optionRecords(in *rendercompare.Input) func(string) error {
	return func(value string) error {
		if value == "" {
			return errors.New("empty")
		}
		in.OptionRecords = value
		return nil
	}
}
