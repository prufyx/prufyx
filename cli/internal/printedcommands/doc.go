// SPDX-License-Identifier: AGPL-3.0-only

// Package printedcommands holds a test that runs the commands printed in
// cli/docs, in the README of the repository and in the README.md of every
// folder of cli/examples, and compares their exit code and the output the page
// prints under them with what the program prints: every printed line must be a
// whole line of the real output, in the same order, with its indentation (after
// the left margin common to the whole printed block is taken away) and with the
// blank lines between printed lines where the program prints them. Trailing
// spaces are not compared. The output is read as standard output first, then
// standard error. A line of three dots stands for any number of lines; nothing
// else is a wildcard. Without such a line at its start the printed output
// begins at the first line, and without one at its end it ends at the last. One
// place may be left open: the digest of the embedded knowledge at the end of
// the "evaluated at" line may be written "sha256:...", which stands for 64 hex
// digits there and nowhere else.
//
// Only commands inside fenced blocks are looked at: a command in inline code in
// a sentence is outside the check.
//
// Known gap: only the first plain (untagged) block under a command, or the lines
// under it in its own block, is compared. A second plain block after prose under
// the same command is not read. Two pages have one: custom-resources.md (two
// further blocks after the command at line 195) and one-command-flow.md (one
// further block after the command at line 71). None of the three looks like the
// output of that command (they are format templates and a sketch).
//
// Known gap: when every printed line stands inside an indented group, between
// two lines of three dots, the common margin is that of the group, so a wrong
// level of the whole group is not seen.
package printedcommands
