// SPDX-License-Identifier: AGPL-3.0-only

// Package printedcommands holds a test that runs the commands printed in
// cli/docs and compares their exit code and first line of output with the page.
//
// Only commands inside fenced blocks are looked at: a command in inline code in
// a sentence is outside the check.
package printedcommands
