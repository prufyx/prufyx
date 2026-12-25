// SPDX-License-Identifier: AGPL-3.0-only

// Package printedcommands holds a test that runs the commands printed in
// cli/docs, in the README of the repository and in the README.md of every
// folder of cli/examples, and compares their exit code and the output the page
// prints under them with what the program prints: every printed line must be a
// whole line of the real output, in the same order. A line of three dots
// stands for any number of lines; nothing else is a wildcard. Without such a
// line at its start the printed output begins at the first line, and without
// one at its end it ends at the last. Blank lines and the indentation of a
// line are not compared. One place may be left open: the digest of the embedded
// knowledge at the end of the "evaluated at" line may be written "sha256:...",
// which stands for 64 hex digits there and nowhere else.
//
// Only commands inside fenced blocks are looked at: a command in inline code in
// a sentence is outside the check.
package printedcommands
