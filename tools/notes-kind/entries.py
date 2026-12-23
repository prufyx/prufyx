"""Split every fetched text into entries (bullets, paragraphs, table rows).

usage: entries.py WORK_DIR
Reads WORK_DIR/rows.jsonl (for the file list) and writes WORK_DIR/entries.jsonl, one entry per line:
{file, project, id, start, end, kind, section, text}. Lines are numbered from 1.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    work = sys.argv[1]
    rows = common.read_jsonl(os.path.join(work, 'rows.jsonl'))
    files = {}
    for r in rows:
        files.setdefault(r['file'], r['project'])
    out = []
    for fpath in sorted(files):
        lines = common.read_lines(fpath)
        for i, e in enumerate(common.split_entries(lines)):
            e['file'] = fpath
            e['project'] = files[fpath]
            e['id'] = '%s:%d' % (os.path.basename(fpath), e['start'])
            out.append(e)
    common.write_jsonl(os.path.join(work, 'entries.jsonl'), out)
    per = {}
    for e in out:
        per[e['project']] = per.get(e['project'], 0) + 1
    print('entries %d files %d per project %s' % (len(out), len(files), sorted(per.items())))


if __name__ == '__main__':
    main()
