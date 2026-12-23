// SPDX-License-Identifier: AGPL-3.0-only

package pieces

// Complete reports that every image of every group was compared.
func (r Result) Complete() bool { return false }

// Text says why, in words.
func (r Reason) Text() string { return "" }

// Text says what was found.
func (f Finding) Text() string { return "" }

// Compare compares the streams of in.
func Compare(in Input) (Result, error) { return Result{}, nil }
