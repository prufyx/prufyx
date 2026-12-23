"""Fetch the source texts named by the link column of the label tables.

usage: fetch_sources.py TABLES_DIR WORK_DIR

TABLES_DIR holds the two label tables (YARDSTICK-WORDS-TABLE-*.tsv and YARDSTICK-WORDS2-TABLE-*.tsv).
Only plain raw addresses (https://raw.githubusercontent.com/...) are fetched. A project is measured only
when every one of its firm rows (read by both readers) has a plain raw address; any other project is
printed and written to left-out.tsv. One request per second; the run stops at the first 403, 429, 5xx
or network error (exit code 2). Writes under WORK_DIR: src/, fetch-manifest.tsv, left-out.tsv, rows.jsonl.
"""
import glob
import hashlib
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

MAX_BYTES = 30 * 1024 * 1024


def collect(tables_dir):
    out = []
    for pat in ('YARDSTICK-WORDS-TABLE-*.tsv', 'YARDSTICK-WORDS2-TABLE-*.tsv'):
        fs = sorted(glob.glob(os.path.join(tables_dir, pat)))
        if len(fs) != 1:
            raise SystemExit('expected exactly one table for %s in %s, found %d' % (pat, tables_dir, len(fs)))
        out.append(fs[0])
    return out


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    tables_dir, work = sys.argv[1], sys.argv[2]
    os.makedirs(work, exist_ok=True)
    if os.path.exists(os.path.join(work, 'fetch-manifest.tsv')):
        raise SystemExit('work dir already holds a manifest; use an empty work dir')
    rows = []
    for path in collect(tables_dir):
        for d in common.load_table(path):
            if d['read_by'] not in ('both', 'A only', 'B only'):
                raise SystemExit('unknown read_by value: %r' % d['read_by'])
            if d['change'] not in common.CLASS_OF:
                raise SystemExit('unknown change value: %r' % d['change'])
            url, anchor = common.split_link(d['link'])
            rows.append({
                'project': d['project'], 'read_by': d['read_by'], 'url': url,
                'line': common.parse_line(d['saved_file_and_line'], anchor),
                'cls': common.CLASS_OF[d['change']], 'kind': d['kind'], 'name': d['name'],
                'names': common.row_names(d), 'sentence': d['sentence'], 'link': d['link'],
            })
    projects = sorted({r['project'] for r in rows})
    left = {}
    for p in projects:
        firm = [r for r in rows if r['project'] == p and r['read_by'] == 'both']
        if not firm:
            left[p] = 'no firm rows'
            continue
        bad = [r for r in firm if r['url'] is None]
        if bad:
            left[p] = 'link of %d of %d firm rows is not a plain raw address (example: %s)' % (
                len(bad), len(firm), bad[0]['link'].split()[0][:90] if bad[0]['link'].strip() else '(empty)')
    for p, why in sorted(left.items()):
        print('LEFT OUT %s: %s' % (p, why))
    todo = []
    for r in rows:
        if r['project'] not in left and r['url'] and r['url'] not in todo:
            todo.append(r['url'])
    todo.sort()
    src = os.path.join(work, 'src')
    os.makedirs(src, exist_ok=True)
    manifest = []
    path_of = {}
    stopped = None
    for i, url in enumerate(todo):
        if i:
            time.sleep(1.0)
        fn = '%s-%s' % (hashlib.sha256(url.encode()).hexdigest()[:12], url.rsplit('/', 1)[-1])
        dest = os.path.join(src, fn)
        req = urllib.request.Request(url, headers={'User-Agent': 'notes-kind-fetch/1'})
        status, size, digest = None, 0, ''
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                status = resp.status
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                status, data = 'too-large', b''
            elif b'\x00' in data:
                status, data = 'binary', b''
            else:
                with open(dest, 'wb') as f:
                    f.write(data)
                size, digest = len(data), hashlib.sha256(data).hexdigest()
                path_of[url] = dest
        except urllib.error.HTTPError as e:
            status = e.code
            if e.code in (403, 429) or e.code >= 500:
                stopped = 'HTTP %d at %s' % (e.code, url)
        except (urllib.error.URLError, OSError) as e:
            status = 'error'
            stopped = 'network error at %s: %s' % (url, type(e).__name__)
        manifest.append((url, dest if url in path_of else '', status, size, digest))
        print('%s %s' % (status, url))
        if stopped:
            break
    with open(os.path.join(work, 'fetch-manifest.tsv'), 'w', encoding='utf-8') as f:
        f.write('url\tpath\tstatus\tbytes\tsha256\n')
        for m in manifest:
            f.write('\t'.join(str(x) for x in m) + '\n')
    if stopped:
        print('STOP: ' + stopped)
        sys.exit(2)
    failed = {m[0]: m[2] for m in manifest if m[0] not in path_of}
    for p in projects:
        if p in left:
            continue
        for r in rows:
            if r['project'] == p and r['url'] in failed:
                left[p] = 'fetch status %s for %s' % (failed[r['url']], r['url'])
                break
    with open(os.path.join(work, 'left-out.tsv'), 'w', encoding='utf-8') as f:
        f.write('project\treason\n')
        for p, why in sorted(left.items()):
            f.write('%s\t%s\n' % (p, why))
    keep = []
    for r in rows:
        if r['project'] in left:
            continue
        if r['url'] is None:
            continue  # a one-reader row with no raw address: its file was not fetched
        r2 = dict(r)
        r2['file'] = path_of[r['url']]
        keep.append(r2)
    common.write_jsonl(os.path.join(work, 'rows.jsonl'), keep)
    print('fetched %d files, %d projects measured, %d left out, %d rows kept' % (
        len(path_of), len(projects) - len(left), len(left), len(keep)))


if __name__ == '__main__':
    main()
