"""Method T: a trained model, leave one project out. Features and settings are fixed in this file.

usage: model_t.py WORK_DIR
For each measured project P: train on all other measured projects, propose on P, pool. Writes
WORK_DIR/proposals-T.jsonl. Plain logistic regression by stochastic gradient descent on sparse features,
standard library only. Nothing is tuned: every setting below was fixed before any result was seen.

Three parts:
  entry model  - does this entry say that an option was removed, renamed or changed (positive: an entry
                 holding a firm row; negative: an entry holding no row; entries holding only one-reader rows
                 are left out of training)
  class model  - one logistic model per change class on the positive entries; the class is the arg max
  name model   - which name-shaped token of a positive entry is the option meant
Proposal rule: entry score >= ENTRY_CUT; tokens with name score >= TOKEN_CUT (at most MAX_NAMES),
or the best token when none reaches it.
"""
import math
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

EPOCHS = 8
LR0 = 1.0
L2 = 1e-5
POS_WEIGHT = 5.0
ENTRY_CUT = 0.5
TOKEN_CUT = 0.5
MAX_NAMES = 3
CHAR_N = 4
CHAR_SPAN = 240
SECTION_WORDS = 12

_W = re.compile(r'[a-z0-9]+')


class Logit:
    def __init__(self):
        self.w = {}
        self.b = 0.0

    def score(self, feats):
        z = self.b
        w = self.w
        for k, v in feats.items():
            z += w.get(k, 0.0) * v
        if z < -30:
            return 0.0
        if z > 30:
            return 1.0
        return 1.0 / (1.0 + math.exp(-z))

    def fit(self, data, seed):
        """data: list of (feats, y, weight)."""
        if not any(y for _, y, _ in data):
            self.b = -6.0
            return self
        w = self.w
        for ep in range(EPOCHS):
            rng = random.Random(seed * 1000 + ep)
            order = list(range(len(data)))
            rng.shuffle(order)
            lr = LR0 / (1.0 + ep)
            for i in order:
                feats, y, wt = data[i]
                p = self.score(feats)
                g = (p - y) * wt
                for k, v in feats.items():
                    w[k] = w.get(k, 0.0) - lr * (g * v + L2 * w.get(k, 0.0))
                self.b -= lr * g
        return self


def _norm(fs):
    n = len(fs)
    if not n:
        return {}
    v = 1.0 / math.sqrt(n)
    return {k: v for k in fs}


def entry_feats(e, cands):
    t = e['text'].lower()
    words = _W.findall(t)
    fs = set('w:' + w for w in words)
    fs.update('b:%s_%s' % (a, b) for a, b in zip(words, words[1:]))
    flat = ' '.join(t.split())[:CHAR_SPAN]
    fs.update('c:' + flat[i:i + CHAR_N] for i in range(max(0, len(flat) - CHAR_N + 1)))
    for c in cands:
        fs.add('sh:' + c[1])
    fs.add('nc:%d' % min(len(cands), 4))
    if any(c[1] in common.STRICT_SHAPES for c in cands):
        fs.add('strict')
    for w in _W.findall(e['section'].lower())[:SECTION_WORDS]:
        fs.add('h:' + w)
    fs.add('k:' + e['kind'])
    fs.add('len:%d' % min(len(e['text']) // 80, 6))
    for kw in common.KEYWORDS:
        if re.search(r'\b%s\b' % re.escape(kw), t):
            fs.add('kw:' + kw)
    return _norm(fs)


def token_feats(e, cands, i):
    tok, shape, bt, pos = cands[i]
    t = e['text']
    low = t.lower()
    before = _W.findall(low[:pos])[-2:]
    after = _W.findall(low[pos + len(tok):])[:2]
    fs = {'shape:' + shape, 'bt:%d' % bt, 'idx:%d' % min(i, 5), 'rel:%d' % int(5 * pos / max(1, len(t))),
          'tl:%d' % min(len(tok) // 6, 5)}
    if i == 0:
        fs.add('first')
    if tok.startswith('-'):
        fs.add('lead')
    for ch, nm in (('-', 'dash'), ('_', 'under'), ('.', 'dot')):
        if ch in tok[1:]:
            fs.add(nm)
    for j, w in enumerate(reversed(before), 1):
        fs.add('p%d:%s' % (j, w))
    for j, w in enumerate(after, 1):
        fs.add('n%d:%s' % (j, w))
    for kw in common.KEYWORDS:
        m = re.search(r'\b%s\b' % re.escape(kw), low[max(0, pos - 60):pos])
        if m:
            fs.add('kwb:' + kw)
        if re.search(r'\b%s\b' % re.escape(kw), low[pos + len(tok):pos + len(tok) + 60]):
            fs.add('kwa:' + kw)
    return _norm(fs)


def prepare(work):
    rows, entries, by_file = common.load_world(work)
    firm = {}
    other = set()
    for r in rows:
        ent = common.anchor_entry(by_file.get(r['file'], []), r['line'])
        if ent is None:
            continue
        if r['read_by'] == 'both':
            firm.setdefault(ent['id'], []).append(r)
        else:
            other.add(ent['id'])
    items = []
    for e in entries:
        cands = common.candidates(e['text'])
        items.append({
            'e': e, 'cands': cands, 'ef': entry_feats(e, cands),
            'tf': [token_feats(e, cands, i) for i in range(len(cands))],
            'firm': firm.get(e['id'], []), 'other': e['id'] in other,
        })
    return items


def train(items, seed):
    ent, cls, tok = [], {c: [] for c in common.CLASSES}, []
    for it in items:
        if it['firm']:
            ent.append((it['ef'], 1, POS_WEIGHT))
            have = {r['cls'] for r in it['firm']}
            for c in common.CLASSES:
                cls[c].append((it['ef'], 1 if c in have else 0, 1.0))
            names = set()
            for r in it['firm']:
                names.update(r['names'])
            for i, c in enumerate(it['cands']):
                tok.append((it['tf'][i], 1 if common.nname(c[0]) in names else 0, 1.0))
        elif not it['other']:
            ent.append((it['ef'], 0, 1.0))
    m_ent = Logit().fit(ent, seed)
    m_cls = {c: Logit().fit(cls[c], seed + 1 + k) for k, c in enumerate(common.CLASSES)}
    m_tok = Logit().fit(tok, seed + 11)
    return m_ent, m_cls, m_tok


def propose(it, models):
    m_ent, m_cls, m_tok = models
    ps = m_ent.score(it['ef'])
    if ps < ENTRY_CUT or not it['cands']:
        return []
    best = max(common.CLASSES, key=lambda c: (m_cls[c].score(it['ef']), -common.CLASSES.index(c)))
    sc = [(m_tok.score(it['tf'][i]), -i, i) for i in range(len(it['cands']))]
    sc.sort(reverse=True)
    pick = [x for x in sc if x[0] >= TOKEN_CUT][:MAX_NAMES] or sc[:1]
    e = it['e']
    return [{'method': 'T', 'project': e['project'], 'file': e['file'], 'start': e['start'], 'end': e['end'],
             'name': it['cands'][i][0], 'cls': best, 'score': round(ps, 6)} for _, _, i in pick]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    work = sys.argv[1]
    items = prepare(work)
    projects = sorted({it['e']['project'] for it in items})
    if len(projects) < 2:
        raise SystemExit('need at least two measured projects for leave-one-project-out')
    props = []
    for k, p in enumerate(projects):
        tr = [it for it in items if it['e']['project'] != p]
        te = [it for it in items if it['e']['project'] == p]
        models = train(tr, common.SEED + k)
        n0 = len(props)
        for it in te:
            props.extend(propose(it, models))
        print('fold %s: train entries %d, test entries %d, proposals %d' % (p, len(tr), len(te), len(props) - n0))
    common.write_jsonl(os.path.join(work, 'proposals-T.jsonl'), props)
    print('T proposals %d' % len(props))


if __name__ == '__main__':
    main()
