"""Shared helpers for the notes-kind measurement tools (python3 stdlib only)."""
import csv
import json
import os
import re

SEED = 20261228
CLASSES = ('removed', 'renamed', 'changed', 'other')
# label table change word -> change class; anything else is refused (fail closed)
CLASS_OF = {'removed': 'removed', 'renamed': 'renamed', 'changed': 'changed', 'deprecated': 'other'}
WINDOW = 3  # a proposal counts for a row when the row line is within the entry span plus or minus this

RAW_RE = re.compile(r'^https://raw\.githubusercontent\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+$')


def nname(s):
    """Name normalisation, copied unchanged from the label comparison script."""
    s = s.lower().replace('`', '').strip()
    return re.sub(r'^-+', '', s)


def split_link(link):
    """Return (url, anchor_line) from a link cell; url is None unless a plain raw address."""
    parts = link.strip().split()
    if not parts:
        return None, None
    u = parts[0]
    anchor = None
    if '#' in u:
        u, frag = u.split('#', 1)
        m = re.match(r'^L(\d+)$', frag)
        if m:
            anchor = int(m.group(1))
    if not RAW_RE.match(u):
        return None, anchor
    return u, anchor


def parse_line(saved, anchor):
    """Line number of a row in the original text: an explicit original line, else the link anchor, else the saved line."""
    m = re.search(r'original line (\d+)', saved)
    if m:
        return int(m.group(1))
    if anchor:
        return anchor
    m = re.search(r':(\d+)', saved) or re.search(r'lines? (\d+)', saved)
    if m:
        return int(m.group(1))
    return None


def load_table(path):
    """Read one label table. Returns a list of dicts. Refuses unknown shapes."""
    with open(path, newline='', encoding='utf-8') as f:
        rd = csv.reader(f, delimiter='\t')
        hdr = next(rd)
        need = ['project', 'read_by', 'kind', 'name', 'change', 'sentence', 'link', 'saved_file_and_line']
        for n in need:
            if n not in hdr:
                raise SystemExit('table %s lacks column %s' % (path, n))
        ix = {n: hdr.index(n) for n in hdr}
        rows = []
        for r in rd:
            if len(r) != len(hdr):
                raise SystemExit('table %s has a row with %d cells, expected %d' % (path, len(r), len(hdr)))
            d = {n: r[ix[n]] for n in hdr}
            rows.append(d)
    return rows


def row_names(d):
    s = {nname(d['name'])}
    for x in d.get('names_in_change', '').split(' | '):
        x = nname(x)
        if x:
            s.add(x)
    return sorted(x for x in s if x not in ('(unnamed)', 'unnamed', ''))


def read_jsonl(path):
    out = []
    with open(path, encoding='utf-8') as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                out.append(json.loads(ln))
    return out


def write_jsonl(path, items):
    with open(path, 'w', encoding='utf-8') as f:
        for it in items:
            f.write(json.dumps(it, sort_keys=True, ensure_ascii=False) + '\n')


def read_lines(path):
    with open(path, 'rb') as f:
        data = f.read()
    return data.decode('utf-8', errors='replace').split('\n')


# ---------------- entries ----------------

_HEAD = re.compile(r'^(#{1,6})\s+(.*)$')
_BULLET = re.compile(r'^\s*(?:[-*+]|\d+[.)])\s+\S')
_SEP = re.compile(r'^\|?[\s:|-]+\|?$')


def split_entries(lines):
    """Split saved text into entries: bullets, paragraphs, table rows. Returns list of dicts
    {start, end, kind, section, text}; line numbers start at 1. Code fences are skipped."""
    out = []
    heads = []
    cur = None
    fence = False

    def flush():
        nonlocal cur
        if cur is not None:
            cur['text'] = '\n'.join(cur.pop('buf')).strip()
            if len(cur['text']) >= 3:
                out.append(cur)
            cur = None

    for n, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith('```') or s.startswith('~~~'):
            flush()
            fence = not fence
            continue
        if fence:
            continue
        if not s:
            flush()
            continue
        m = _HEAD.match(s)
        if m:
            flush()
            lvl = len(m.group(1))
            heads = [h for h in heads if h[0] < lvl] + [(lvl, m.group(2).strip())]
            continue
        sect = ' / '.join(h[1] for h in heads[-3:])
        if s.startswith('|'):
            flush()
            if _SEP.match(s):
                continue
            out.append({'start': n, 'end': n, 'kind': 'table', 'section': sect, 'text': s})
            continue
        if _BULLET.match(line):
            flush()
            cur = {'start': n, 'end': n, 'kind': 'bullet', 'section': sect, 'buf': [s]}
            continue
        if cur is not None:
            cur['buf'].append(s)
            cur['end'] = n
        else:
            cur = {'start': n, 'end': n, 'kind': 'para', 'section': sect, 'buf': [s]}
    flush()
    return out


# ---------------- name-shaped tokens ----------------

_BT = re.compile(r'`([^`\n]{1,120})`')
_FLAG = re.compile(r'(?<![\w-])(--?[A-Za-z][\w]*(?:[._-][\w]+)*)')
_ENV = re.compile(r'\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b')
_SNAKE = re.compile(r'\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b')
_DOT = re.compile(r'(?<![\w./:@-])([A-Za-z][A-Za-z0-9_]+(?:\.[A-Za-z0-9_-]{2,})+)(?![\w])')
_EXT = {'md', 'yaml', 'yml', 'json', 'go', 'txt', 'html', 'sh', 'toml', 'png', 'io', 'com', 'org', 'net', 'dev', 'svg', 'proto', 'mod', 'sum'}
_CAMEL = re.compile(r'[a-z][A-Z]')


def _clean(t):
    t = t.strip().strip('"\'()[]{}<>,;:')
    t = t.rstrip('.')
    if t.endswith('()'):
        t = t[:-2]
    return t


def _flag_ok(t):
    if t.startswith('--'):
        return len(t) > 3
    return '.' in t or '-' in t[1:]


def _dot_ok(t):
    if re.match(r'^[vV]\d', t):
        return False
    segs = t.split('.')
    if segs[-1].lower() in _EXT:
        return False
    if all(re.fullmatch(r'\d+', x) for x in segs[1:]):
        return False
    return True


def candidates(text):
    """Name-shaped tokens of an entry in text order: list of (token, shape, in_backtick, pos).
    Shapes: flag, env, snake, dotted, bt_key (backticked with - _ . or camel case), bt_word (other backticked word)."""
    found = []
    for m in _BT.finditer(text):
        raw = m.group(1).strip()
        if ' ' in raw or '\t' in raw:
            # a backticked phrase: look for a flag or key shaped part inside
            for mm in _FLAG.finditer(raw):
                t = _clean(mm.group(1).split('=')[0])
                if _flag_ok(t):
                    found.append((m.start(1) + mm.start(1), t, 'flag', 1))
            continue
        t = _clean(raw)
        if t.startswith('-'):
            t = t.split('=')[0]
            if _flag_ok(t):
                found.append((m.start(1), t, 'flag', 1))
            continue
        t = t.split('=')[0] if '=' in t else t
        if len(t) < 2 or not re.search(r'[A-Za-z]', t) or re.fullmatch(r'[vV]?\d[\d.]*', t):
            continue
        if t.lower() in ('true', 'false', 'null', 'none', 'yes', 'no'):
            continue
        if '.' in t and not _dot_ok(t):
            continue
        if re.search(r'[-_.]', t) or _CAMEL.search(t):
            found.append((m.start(1), t, 'bt_key', 1))
        elif re.fullmatch(r'[A-Za-z][A-Za-z0-9]+', t):
            found.append((m.start(1), t, 'bt_word', 1))
    stripped = _BT.sub(lambda m: ' ' * len(m.group(0)), text)
    for m in _FLAG.finditer(stripped):
        t = _clean(m.group(1).split('=')[0])
        if _flag_ok(t):
            found.append((m.start(1), t, 'flag', 0))
    for m in _ENV.finditer(stripped):
        found.append((m.start(1), m.group(1), 'env', 0))
    for m in _SNAKE.finditer(stripped):
        found.append((m.start(1), m.group(1), 'snake', 0))
    for m in _DOT.finditer(stripped):
        t = _clean(m.group(1))
        if _dot_ok(t):
            found.append((m.start(1), t, 'dotted', 0))
    found.sort(key=lambda x: (x[0], x[2]))
    seen = set()
    out = []
    for pos, t, shape, bt in found:
        k = nname(t)
        if not k or k in seen:
            continue
        seen.add(k)
        out.append((t, shape, bt, pos))
    return out


STRICT_SHAPES = ('flag', 'env', 'snake', 'dotted', 'bt_key')

KEYWORDS = ('removed', 'deprecated', 'renamed', 'replaced', 'no longer', 'default', 'now', 'instead')
_KW = re.compile(r'\b(removed|deprecated|renamed|replaced|no longer|default|now|instead)\b', re.I)
KW_CLASS = {'removed': 'removed', 'no longer': 'removed', 'renamed': 'renamed', 'replaced': 'renamed',
            'deprecated': 'other', 'default': 'changed', 'now': 'changed', 'instead': 'changed'}


def first_keyword(text):
    m = _KW.search(text)
    return m.group(1).lower() if m else None


# ---------------- world: rows and entries ----------------

def load_world(work):
    rows = read_jsonl(os.path.join(work, 'rows.jsonl'))
    entries = read_jsonl(os.path.join(work, 'entries.jsonl'))
    by_file = {}
    for e in entries:
        by_file.setdefault(e['file'], []).append(e)
    for v in by_file.values():
        v.sort(key=lambda e: e['start'])
    return rows, entries, by_file


def anchor_entry(file_entries, line):
    """The entry holding a line; else the nearest entry within WINDOW lines; else None."""
    if line is None:
        return None
    best = None
    bd = None
    for e in file_entries:
        if e['start'] <= line <= e['end']:
            return e
        d = e['start'] - line if line < e['start'] else line - e['end']
        if d <= WINDOW and (bd is None or d < bd):
            best, bd = e, d
    return best


def row_matches(prop, row):
    """FOUND criterion: same file, row line within the entry span plus or minus WINDOW, same name after
    normalisation, same change class."""
    if row['line'] is None or prop['file'] != row['file']:
        return False
    if not (prop['start'] - WINDOW <= row['line'] <= prop['end'] + WINDOW):
        return False
    return nname(prop['name']) in row['names'] and prop['cls'] == row['cls']
