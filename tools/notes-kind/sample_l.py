"""Draw the fixed sample for the language-model reader (seed 20261228).

usage: sample_l.py WORK_DIR
150 firm rows (stratified by project: at least 5 of each measured project where it has that many, the
rest drawn from all remaining firm rows), then 150 negatives: entries with no firm and no one-reader row
that hold a keyword and a flag, key or variable shaped token. Only firm rows whose entry can be found are
drawn. If fewer exist the whole pool is taken. Writes WORK_DIR/sample-L.tsv and WORK_DIR/sample-L.json.
"""
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

N_FIRM = 150
N_NEG = 150
MIN_PER_PROJECT = 5


def draw(rows, entries, by_file, seed=common.SEED):
    rng = random.Random(seed)
    firm_of = {}
    other = set()
    firm_idx = []
    for i, r in enumerate(rows):
        ent = common.anchor_entry(by_file.get(r['file'], []), r['line'])
        if ent is None:
            continue
        if r['read_by'] == 'both':
            firm_of.setdefault(ent['id'], []).append(i)
            firm_idx.append(i)
        else:
            other.add(ent['id'])
    firm_idx.sort(key=lambda i: (rows[i]['project'], rows[i]['file'], rows[i]['line'], rows[i]['name']))
    chosen = []
    for p in sorted({rows[i]['project'] for i in firm_idx}):
        pool = [i for i in firm_idx if rows[i]['project'] == p]
        chosen.extend(rng.sample(pool, min(MIN_PER_PROJECT, len(pool))))
    chosen = chosen[:N_FIRM]
    taken = set(chosen)
    rest = [i for i in firm_idx if i not in taken]
    chosen.extend(rng.sample(rest, min(N_FIRM - len(chosen), len(rest))))
    ent_of_row = {}
    for eid, idxs in firm_of.items():
        for i in idxs:
            ent_of_row[i] = eid
    firm_entries = []
    for i in chosen:
        if ent_of_row[i] not in firm_entries:
            firm_entries.append(ent_of_row[i])
    neg_pool = []
    for e in sorted(entries, key=lambda e: (e['project'], e['file'], e['start'])):
        if e['id'] in firm_of or e['id'] in other:
            continue
        if common.first_keyword(e['text']) is None:
            continue
        if not any(c[1] in common.STRICT_SHAPES for c in common.candidates(e['text'])):
            continue
        neg_pool.append(e['id'])
    neg = rng.sample(neg_pool, min(N_NEG, len(neg_pool)))
    return chosen, firm_entries, neg, firm_of


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    work = sys.argv[1]
    rows, entries, by_file = common.load_world(work)
    byid = {e['id']: e for e in entries}
    chosen, firm_entries, neg, firm_of = draw(rows, entries, by_file)
    with open(os.path.join(work, 'sample-L.tsv'), 'w', encoding='utf-8') as f:
        f.write('id\tproject\tfile\tline\tend_line\tlabel_kind\tlabel\ttext\n')
        for eid in firm_entries + neg:
            e = byid[eid]
            if eid in firm_of:
                kind = 'firm'
                label = ' ; '.join('%s|%s' % (rows[i]['cls'], rows[i]['name']) for i in firm_of[eid])
            else:
                kind, label = 'neg', ''
            txt = e['text'].replace('\\', '\\\\').replace('\t', ' ').replace('\n', '\\n')
            f.write('\t'.join([eid, e['project'], os.path.basename(e['file']), str(e['start']), str(e['end']),
                               kind, label.replace('\t', ' '), txt]) + '\n')
    with open(os.path.join(work, 'sample-L.json'), 'w', encoding='utf-8') as f:
        json.dump({'seed': common.SEED, 'firm_rows': sorted(chosen), 'firm_entries': firm_entries,
                   'neg_entries': neg}, f, sort_keys=True)
    print('sample: %d firm rows in %d entries, %d negatives' % (len(chosen), len(firm_entries), len(neg)))


if __name__ == '__main__':
    main()
