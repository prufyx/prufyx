# SPDX-License-Identifier: AGPL-3.0-only
# check.awk: awk -f check.awk EXPECT ACTUAL
# Every line of EXPECT must be a whole line of ACTUAL, in the same order.
# A line that is only "..." (any indent) is a gap. A line with "..." inside is cut there:
# what stands before the first "..." must begin the real line, what stands after the last one must end it.
# A line of EXPECT that begins with "~~" continues the line before it (a page wraps long lines): the marker and the blanks
# after it are dropped and the text is joined to the line before with one blank; the joined line is then compared as one line.
# Empty lines are not checked. Trailing blanks are ignored.
# Prints "MISSING: <line>" for EVERY expected line not found (the search goes on after a miss), else OK; exit 1 when any is missing.
function rtrim(s) { sub(/[ \t\r]+$/, "", s); return s }
function ltrim(s) { sub(/^[ \t]+/, "", s); return s }
FILENAME == ARGV[1] {
  line = rtrim($0)
  if (substr(line, 1, 2) == "~~" && ne > 0) { E[ne] = E[ne] " " ltrim(substr(line, 3)); next }
  E[++ne] = line
  next
}
{ A[++na] = rtrim($0) }
END {
  pos = 1; missing = 0; checked = 0
  for (i = 1; i <= ne; i++) {
    e = E[i]
    if (e == "") continue
    if (e ~ /^[ \t]*\.\.\.$/) continue
    checked++
    k = index(e, "...")
    pre = ""; post = ""
    if (k > 0) {
      pre = substr(e, 1, k - 1)
      rest = substr(e, k + 3)
      while ((m = index(rest, "...")) > 0) rest = substr(rest, m + 3)
      post = ltrim(rest)
    }
    found = 0
    for (j = pos; j <= na; j++) {
      a = A[j]
      if (k > 0) {
        if (length(a) < length(pre) + length(post)) continue
        if (substr(a, 1, length(pre)) != pre) continue
        if (post != "" && substr(a, length(a) - length(post) + 1) != post) continue
        found = 1
      } else if (a == e) found = 1
      if (found) { pos = j + 1; break }
    }
    if (!found) { print "MISSING: " e; missing++ }
  }
  if (checked == 0) { print "MISSING: (the expected file holds no line to check)"; exit 1 }
  if (missing == 0) { print "OK"; exit 0 }
  exit 1
}
