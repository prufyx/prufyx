"""Offline test with invented text. Run: python3 test_offline.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import baseline_k  # noqa: E402
import common  # noqa: E402
import model_t  # noqa: E402
import sample_l  # noqa: E402
import score  # noqa: E402

TEXT = """# Changelog

## 2.0.0

### Breaking changes

* The `--old-flag` option was removed, use `--new-flag`.
* Fixed a typo in the guide.
  It continued on a second line.

Some paragraph about the release.
It has two lines.

| key | note |
|---|---|
| `max_conns` | default is now 10 |

```
--ignored-in-fence removed
```
"""


def make_text(tag, n):
    lines = ['# Notes %s' % tag, '', '## 1.0.0', '', '### Changes', '']
    for i in range(n):
        lines.append('* The `--opt-%s-%d` flag was removed in this release.' % (tag, i))
        lines.append('* Fixed a typo in the guide number %d and improved the wording.' % i)
        lines.append('* Added a new dashboard panel for the overview page %d.' % i)
    return '\n'.join(lines) + '\n'


class Offline(unittest.TestCase):
    def test_entries(self):
        es = common.split_entries(TEXT.split('\n'))
        kinds = [(e['kind'], e['start'], e['end']) for e in es]
        self.assertIn(('bullet', 7, 7), kinds)
        self.assertIn(('bullet', 8, 9), kinds)
        self.assertIn(('para', 11, 12), kinds)
        self.assertIn(('table', 16, 16), kinds)
        self.assertEqual(len(es), 5)
        self.assertNotIn('ignored-in-fence', ' '.join(e['text'] for e in es))

    def test_candidates(self):
        c = common.candidates('Removed `--old-flag` and the max_conns key; see v1.2.3 and CHANGELOG.md, set HTTP_PROXY.')
        names = [x[0] for x in c]
        self.assertEqual(names[0], '--old-flag')
        self.assertIn('max_conns', names)
        self.assertIn('HTTP_PROXY', names)
        self.assertNotIn('v1.2.3', names)
        self.assertNotIn('CHANGELOG.md', names)

    def test_k(self):
        e = {'text': 'The `--old-flag` option was removed.', 'project': 'p', 'file': 'f', 'start': 1, 'end': 1}
        pr = baseline_k.propose(e)
        self.assertEqual(pr[0]['name'], '--old-flag')
        self.assertEqual(pr[0]['cls'], 'removed')
        self.assertEqual(baseline_k.propose({'text': 'Nothing here.', 'project': 'p', 'file': 'f', 'start': 1, 'end': 1}), [])

    def test_normalisation(self):
        self.assertEqual(common.nname('`--Foo-Bar`'), 'foo-bar')
        raw = 'https://raw.githubusercontent.com/a/b/v1/C.md'
        self.assertEqual(common.resolve_link('https://raw.githubusercontent.com/a/b/v1/C.md#L9 (line 9)'),
                         (raw, 'raw', 9))
        self.assertEqual(common.resolve_link('https://github.com/a/b/blob/v1/C.md'), (raw, 'raw', None))
        rel = 'https://api.github.com/repos/a/b/releases/tags/v1.0'
        self.assertEqual(common.resolve_link('https://github.com/a/b/releases/tag/v1.0#Changelog'), (rel, 'release', None))
        self.assertEqual(common.resolve_link(rel), (rel, 'release', None))
        self.assertIsNone(common.resolve_link('https://example.org/x.md')[0])
        self.assertIsNone(common.resolve_link('some sentence')[0])

    def test_lines(self):
        self.assertEqual(common.table_line('/x/y/C.md:22 (line 22; original line 20)', None, 'raw', 'u/C.md'), 20)
        self.assertEqual(common.table_line('/x/other.md:22', None, 'raw', 'u/C.md'), None)
        self.assertEqual(common.table_line('/x/C.md:22', None, 'raw', 'u/C.md'), 22)
        self.assertEqual(common.table_line('line 82 of saved file', None, 'raw', 'u/C.md'), 82)
        self.assertEqual(common.table_line('x.json line 2 of saved file', None, 'release', 'u'), None)
        lines = ['a', '', 'Remove the old flag, which', 'was deprecated long ago.', 'z']
        self.assertEqual(common.locate(lines, 'Remove the old flag, which was deprecated', None), 3)
        self.assertIsNone(common.locate(lines, 'text that is nowhere to be seen', None))

    def test_pipeline(self):
        with tempfile.TemporaryDirectory() as d:
            rows = []
            entries = []
            for tag in ('a', 'b', 'c'):
                path = os.path.join(d, 'f%s.md' % tag)
                text = make_text(tag, 12)
                with open(path, 'w') as f:
                    f.write(text)
                for e in common.split_entries(text.split('\n')):
                    e.update(file=path, project=tag, id='f%s.md:%d' % (tag, e['start']))
                    entries.append(e)
                for i, ln in enumerate(text.split('\n'), 1):
                    if 'was removed' in ln:
                        nm = ln.split('`')[1]
                        rows.append({'project': tag, 'read_by': 'both', 'url': 'u', 'line': i, 'cls': 'removed',
                                     'kind': 'flag', 'name': nm, 'names': [common.nname(nm)], 'sentence': ln,
                                     'link': 'u', 'file': path})
            common.write_jsonl(os.path.join(d, 'rows.jsonl'), rows)
            common.write_jsonl(os.path.join(d, 'entries.jsonl'), entries)
            for script in ('baseline_k.py', 'model_t.py', 'sample_l.py', 'score.py'):
                r = subprocess.run([sys.executable, os.path.join(HERE, script), d], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(d, 'RESULT-C.tsv')) as f:
                lines = [ln.rstrip('\n').split('\t') for ln in f]
            res = {(r[0], r[1], r[2]): r for r in lines[1:]}
            self.assertEqual(res[('all', 'POOLED', 'K')][3], '36')
            self.assertEqual(res[('all', 'POOLED', 'K')][4], '36')
            self.assertEqual(res[('all', 'POOLED', 'K')][8], '0')
            self.assertGreaterEqual(int(res[('all', 'POOLED', 'T')][4]), 30)
            with open(os.path.join(d, 'sample-L.json')) as f:
                self.assertEqual(json.load(f)['seed'], 20261228)

    def test_sample_repeatable(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'x.md')
            text = make_text('x', 20)
            with open(path, 'w') as f:
                f.write(text)
            entries = []
            for e in common.split_entries(text.split('\n')):
                e.update(file=path, project='x', id='x.md:%d' % e['start'])
                entries.append(e)
            by_file = {path: entries}
            rows = [{'project': 'x', 'read_by': 'both', 'line': e['start'], 'file': path, 'name': 'n', 'cls': 'removed',
                     'names': ['n']} for e in entries if 'removed' in e['text']]
            a = sample_l.draw(rows, entries, by_file)
            b = sample_l.draw(rows, entries, by_file)
            self.assertEqual(a[:3], b[:3])


if __name__ == '__main__':
    unittest.main()
