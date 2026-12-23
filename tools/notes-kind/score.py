"""Score the proposals of K and T against the firm rows.

usage: score.py WORK_DIR
Reads rows.jsonl, entries.jsonl, proposals-K.jsonl, proposals-T.jsonl, sample-L.json from WORK_DIR and
writes WORK_DIR/RESULT-C.tsv. Methods: K, T, K_and_T, K_or_T (same entry and same normalised name; the
class is taken from T), K_not_T and T_not_K (firm rows found by one only). Scopes: all entries, and the
L sample (only proposals on sampled entries count). Per project and POOLED (sums, not means).

FOUND: a firm row is found when a proposal sits on the same file, the row line lies within the entry
span plus or minus 3 lines, the name is equal after normalisation, and the change class is the same.
WRONG: a proposal that matches no firm row and no one-reader row by that same test.
Rows read by one reader only are never counted as misses or as wrong names.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

COLS = ['scope', 'project', 'method', 'firm_rows', 'found', 'found_pct', 'name_and_line_any_class',
        'proposals', 'wrong_names', 'wrong_per_right', 'one_reader_matches']


def dedupe(props):
    seen = set()
    out = []
    for p in props:
        k = (p['file'], p['start'], common.nname(p['name']), p['cls'])
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


def combine(k, t):
    kk = {(p['file'], p['start'], common.nname(p['name'])): p for p in k}
    tt = {(p['file'], p['start'], common.nname(p['name'])): p for p in t}
    both = [tt[x] for x in sorted(kk.keys() & tt.keys())]
    union = [tt[x] if x in tt else kk[x] for x in sorted(kk.keys() | tt.keys())]
    return dedupe(both), dedupe(union)


def by_file(items):
    d = {}
    for p in items:
        d.setdefault(p['file'], []).append(p)
    return d


def name_line_ok(prop, row):
    return (row['line'] is not None and prop['file'] == row['file']
            and prop['start'] - common.WINDOW <= row['line'] <= prop['end'] + common.WINDOW
            and common.nname(prop['name']) in row['names'])


def evaluate(firm, one, props):
    """firm, one: lists of rows; props: list of proposals. Returns dict with found set etc."""
    pf = by_file(props)
    found, anyclass = set(), set()
    for i, r in enumerate(firm):
        for p in pf.get(r['file'], ()):
            if name_line_ok(p, r):
                anyclass.add(i)
                if p['cls'] == r['cls']:
                    found.add(i)
                    break
    ff, of = by_file(firm), by_file(one)
    wrong = onem = 0
    for p in props:
        if any(common.row_matches(p, r) for r in ff.get(p['file'], ())):
            continue
        if any(common.row_matches(p, r) for r in of.get(p['file'], ())):
            onem += 1
        else:
            wrong += 1
    return found, anyclass, wrong, onem


def fmt(x):
    return '%.4f' % x


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    work = sys.argv[1]
    rows, entries, by_f = common.load_world(work)
    K = dedupe(common.read_jsonl(os.path.join(work, 'proposals-K.jsonl')))
    T = dedupe(common.read_jsonl(os.path.join(work, 'proposals-T.jsonl')))
    KT, KorT = combine(K, T)
    methods = [('K', K), ('T', T), ('K_and_T', KT), ('K_or_T', KorT)]
    with open(os.path.join(work, 'sample-L.json'), encoding='utf-8') as f:
        samp = json.load(f)
    byid = {e['id']: e for e in entries}
    samp_keys = {(byid[i]['file'], byid[i]['start']) for i in samp['firm_entries'] + samp['neg_entries']}
    samp_rows = set(samp['firm_rows'])
    projects = sorted({r['project'] for r in rows})
    out = []
    for scope in ('all', 'L'):
        for p in projects + ['POOLED']:
            sel = (lambda r: True) if p == 'POOLED' else (lambda r, p=p: r['project'] == p)
            firm = [r for i, r in enumerate(rows) if r['read_by'] == 'both' and sel(r) and (scope == 'all' or i in samp_rows)]
            one = [r for r in rows if r['read_by'] != 'both' and sel(r)]
            found_by = {}
            for name, props in methods:
                pp = [x for x in props if (p == 'POOLED' or x['project'] == p)
                      and (scope == 'all' or (x['file'], x['start']) in samp_keys)]
                found, anyc, wrong, onem = evaluate(firm, one, pp)
                found_by[name] = found
                nf = len(firm)
                out.append([scope, p, name, nf, len(found), fmt(len(found) / nf) if nf else 'NA', len(anyc), len(pp),
                            wrong, fmt(wrong / len(found)) if found else 'NA', onem])
            for name, a, b in (('K_not_T', 'K', 'T'), ('T_not_K', 'T', 'K')):
                n = len(found_by[a] - found_by[b])
                out.append([scope, p, name, len(firm), n, fmt(n / len(firm)) if firm else 'NA', '', '', '', '', ''])
            if scope == 'all':
                near = 0
                for r in firm:
                    if r['line'] is None:
                        continue
                    lines = common.read_lines(r['file'])
                    win = re.sub(r'[^a-z0-9]+', '', ' '.join(lines[max(0, r['line'] - 4):r['line'] + 3]).lower())
                    key = re.sub(r'[^a-z0-9]+', '', r['sentence'].lower())[:30]
                    if key and key in win:
                        near += 1
                out.append([scope, p, 'DIAG_sentence_text_near_line', len(firm), near,
                            fmt(near / len(firm)) if firm else 'NA', '', '', '', '', ''])
    with open(os.path.join(work, 'RESULT-C.tsv'), 'w', encoding='utf-8') as f:
        f.write('\t'.join(COLS) + '\n')
        for r in out:
            f.write('\t'.join(str(x) for x in r) + '\n')
    for r in out:
        if r[1] == 'POOLED' and not r[2].startswith('DIAG'):
            print('RESULT %s' % ' '.join('%s=%s' % (c, v) for c, v in zip(COLS, r) if v != ''))


if __name__ == '__main__':
    main()
