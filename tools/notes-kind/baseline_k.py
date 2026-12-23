"""Method K: keywords. Fixed rules, no training.

usage: baseline_k.py WORK_DIR
An entry is flagged when it holds one of the keywords (removed, deprecated, renamed, replaced, no longer,
default, now, instead). The name is the first flag, key or variable shaped token of the entry (shapes in
common.STRICT_SHAPES). The change class comes from the first keyword (common.KW_CLASS). One proposal per
entry; an entry with a keyword and no such token yields no proposal. Writes WORK_DIR/proposals-K.jsonl.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402


def propose(entry):
    kw = common.first_keyword(entry['text'])
    if kw is None:
        return []
    for tok, shape, bt, pos in common.candidates(entry['text']):
        if shape in common.STRICT_SHAPES:
            return [{'method': 'K', 'project': entry['project'], 'file': entry['file'], 'start': entry['start'],
                     'end': entry['end'], 'name': tok, 'cls': common.KW_CLASS[kw], 'score': 1.0}]
    return []


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    work = sys.argv[1]
    entries = common.read_jsonl(os.path.join(work, 'entries.jsonl'))
    props = []
    for e in entries:
        props.extend(propose(e))
    common.write_jsonl(os.path.join(work, 'proposals-K.jsonl'), props)
    print('K proposals %d on %d entries' % (len(props), len(entries)))


if __name__ == '__main__':
    main()
