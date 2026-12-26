#!/usr/bin/env python3
"""No network: fake image layers are built in memory."""
import gzip
import hashlib
import io
import os
import sys
import tarfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_env as oe  # noqa: E402

NAME = b"MY_SETTING"


def layer(files, whiteouts=()):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for path, data in files.items():
            ti = tarfile.TarInfo(path)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for path in whiteouts:
            ti = tarfile.TarInfo(path)
            ti.size = 0
            tf.addfile(ti, io.BytesIO(b""))
    blob = gzip.compress(raw.getvalue())
    return blob, "sha256:" + hashlib.sha256(blob).hexdigest()


def scan_image(layers, chunk=oe.CHUNK):
    res = []
    for blob, dg in layers:
        res.append(oe.scan_blob(io.BytesIO(blob), dg, [NAME], chunk))
    out, _ = oe.finish(res, [NAME])
    return out[NAME]


IMG_WITH = [layer({"etc/app.conf": b"a=1\nMY_SETTING=on\n", "bin/x": b"zz"})]
IMG_WITHOUT = [layer({"etc/app.conf": b"a=1\n"})]
IMG_LONGER = [layer({"etc/app.conf": b"a=1\nMY_SETTING_V2=on\nPRE_MY_SETTING=1\n"})]


class T(unittest.TestCase):
    def test_three_verdicts(self):
        w, wo = scan_image(IMG_WITH), scan_image(IMG_WITHOUT)
        self.assertEqual(w["exact"], "yes")
        self.assertEqual(w["first3"], "etc/app.conf")
        self.assertEqual(wo["exact"], "no")
        self.assertEqual(wo["loose"], "no")
        self.assertEqual(oe.verdict(w, wo), "candidate_gone")
        self.assertEqual(oe.verdict(w, w), "not_gone")
        self.assertEqual(oe.verdict(wo, wo), "unknown")

    def test_longer_identifier_is_not_exact(self):
        lo = scan_image(IMG_LONGER)
        self.assertEqual(lo["loose"], "yes")
        self.assertEqual(lo["exact"], "no")
        self.assertEqual(oe.verdict(scan_image(IMG_WITH), lo), "candidate_gone")
        self.assertEqual(oe.verdict(lo, scan_image(IMG_WITHOUT)), "unknown")

    def test_chunk_boundaries(self):
        for pre in range(0, 14):
            for post in (b"", b"\n", b"X", b"_"):
                data = b"." * pre + NAME + post
                im = [layer({"f": data})]
                want = "no" if post in (b"X", b"_") else "yes"
                for ch in (3, 5, 11, 4096):
                    self.assertEqual(scan_image(im, ch)["exact"], want, (pre, post, ch))
        im = [layer({"f": b"AMY_SETTING"})]
        self.assertEqual(scan_image(im, 4)["exact"], "no")

    def test_whiteout_and_replace(self):
        base = layer({"etc/a": b"MY_SETTING", "etc/b": b"MY_SETTING", "d/c": b"MY_SETTING"})
        gone = layer({}, whiteouts=["etc/.wh.a"])
        repl = layer({"etc/b": b"nothing"})
        opq = layer({}, whiteouts=["d/.wh..wh..opq"])
        r = scan_image([base, gone, repl, opq])
        self.assertEqual(r["exact"], "no")
        r = scan_image([base, gone])
        self.assertEqual(r["files_exact"], 2)

    def test_blob_digest_checked(self):
        blob, dg = IMG_WITH[0]
        with self.assertRaises(oe.NotRun):
            oe.scan_blob(io.BytesIO(blob), "sha256:" + "0" * 64, [NAME])
        with self.assertRaises(oe.NotRun):
            oe.scan_blob(io.BytesIO(b"not a tar"), dg, [NAME])

    def test_run_rows(self):
        class Fake:
            def scan_image(self, image, digest, names):
                im = IMG_WITH if digest.endswith("a" * 64) else IMG_WITHOUT
                res = [oe.scan_blob(io.BytesIO(b), d, list(names)) for b, d in im]
                return oe.finish(res, list(names))

        a, b = "sha256:" + "a" * 64, "sha256:" + "b" * 64

        def row(name, do, dn, exp="gone"):
            return {"set": "T", "project": "p", "step": "1->2", "name": name,
                    "image": "docker.io/x/y", "digest_old": do, "digest_new": dn, "expected": exp}

        rows = [row("MY_SETTING", a, b), row("MY_SETTING", a, a, "works"),
                row("<COMPONENT>_X", a, b), row("MY_SETTING", "no tag", b),
                row("MY_SETTING", b, b, "not detectable")]
        out, notes = oe.run(rows, Fake(), log=lambda s: None)
        self.assertEqual([r["verdict"] for r in out],
                         ["skipped", "not_run", "candidate_gone", "not_gone", "unknown"])
        txt = oe.summary_text(out, notes)
        self.assertIn("found 1", txt)
        self.assertIn("wrong (candidate_gone) 0", txt)

    def test_unknown_input_fails_closed(self):
        r = oe.Registry()
        for img, dg in (("evil.example/x/y", "sha256:" + "a" * 64), ("docker.io/../x", "sha256:" + "a" * 64)):
            with self.assertRaises(oe.NotRun):
                r.layers(img, dg)


class SyntheticData(unittest.TestCase):
    def test_testdata_rows_never_reach_the_network(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testdata", "rows.tsv")
        rows = oe.read_rows(path)
        self.assertEqual(len(rows), 6)
        self.assertEqual(sorted({r["set"] for r in rows}), ["S1", "S2", "S3"])
        # the registry host is not on the allowed list, so nothing is fetched
        out, notes = oe.run(rows, oe.Registry(), log=lambda s: None)
        self.assertEqual(len(out), 6)
        self.assertEqual(notes, [])
        self.assertEqual(sorted({r["verdict"] for r in out}), ["not_run", "skipped"])
        self.assertEqual(sum(1 for r in out if r["verdict"] == "skipped"), 1)


if __name__ == "__main__":
    unittest.main()
