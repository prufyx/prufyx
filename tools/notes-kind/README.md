# notes-kind

Measurement tools: does a method find the entries of release notes and upgrade guides that say "an option was
removed, renamed or changed", and the name meant, against two label tables made by two independent
automated readings? Python 3 standard library only. No source text and no label table is stored here.

Inputs (not in this repository): two TSV label tables with the columns project, read_by, kind, name, change,
sentence, link, saved_file_and_line (the second one also names_in_change). Rows with `read_by = both` are the
firm rows; rows read by one reader are neutral (never a miss, never a wrong name; a proposal that matches one
is counted in its own column).

Steps, one program each, all take a work directory:

1. `fetch_sources.py TABLES_DIR WORK` - fetches the raw files named by the link column, once per distinct
   file, one request per second, stops at the first 403, 429, 5xx or network error. A repository blob
   address is converted to the raw address of the same file at the same ref; a release address gives the
   release body. A project is left out when a firm row points to a file that cannot be fetched or only
   excerpts were saved (printed, listed in `left-out.tsv`). The line of a row is the one the table names when
   it can refer to the fetched file, else the line where the row's sentence is found. Writes `rows.jsonl`.
2. `entries.py WORK` - splits the texts into entries (bullet, paragraph, table row; code fences skipped) with
   file, start and end line, section headings.
3. `baseline_k.py WORK` - method K: keywords (removed, deprecated, renamed, replaced, no longer, default, now,
   instead); the name is the first flag, key or variable shaped token; one proposal per entry.
4. `model_t.py WORK` - method T: logistic regression (words, word pairs, character pieces, token shapes,
   section heading words), trained leave one project out, settings fixed in the file.
5. `sample_l.py WORK` - the sample of 150 firm rows and 150 hard negatives, seed 20261228; writes
   `sample-L.tsv` for a later reader.
6. `score.py WORK` - found, wrong names per right one, one-reader matches, per project and pooled, for K, T,
   K and T, K or T, on all entries and on the sample.

FOUND: a proposal on the same file, row line inside the entry span plus or minus 3 lines, the same name after
normalisation (lower case, no backticks, no leading dashes), the same change class (removed, renamed,
changed, other). WRONG: a proposal matching no firm row and no one-reader row by that test.

Limits: the labels are two readings of the same texts; agreement is not proof. Only entries of fetched files
are negatives. Name matching is exact after normalisation, so a row whose name is a phrase and not a token
cannot be found.

Offline test: `python3 test_offline.py` (invented text only).
