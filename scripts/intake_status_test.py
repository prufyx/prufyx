# SPDX-License-Identifier: AGPL-3.0-only
"""Script test of scripts/intake-status.py: a fixture feed and a mocked API. No network, no token.

Run: python3 -I scripts/intake_status_test.py   (the Go test cli/internal/maintainer/intakestatusworkflow runs it in CI)
"""
import copy
import datetime
import importlib.util
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("intake_status", os.path.join(HERE, "intake-status.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

NOW = datetime.datetime(2026, 11, 20, 12, 0, 0, tzinfo=datetime.timezone.utc)
GEN = "2026-11-20T11:50:00Z"
HOSTILE = "PWNED @everyone <script>alert(1)</script> $(touch /tmp/x) https://evil.example/x"


def item(n, iid, aid, state="received", reason="", project=""):
    return {"issueNumber": n, "issueId": iid, "authorId": aid, "project": project, "state": state, "reason": reason,
            "updatedAt": "2026-11-20T11:00:00Z"}


def feed(items, **over):
    d = {"schema": "prufyx.io/intake-status", "version": 1, "generatedAt": GEN, "items": items}
    d.update(over)
    return d


def raw(d):
    return json.dumps(d).encode()


class FakeApi:
    """Mocked GitHub API. Issue and comment objects carry hostile title/body text on purpose: it must never be written back."""

    def __init__(self):
        self.issues = {}
        self.comments = {}
        self.calls = []
        self.next_id = 9000

    def add_issue(self, n, iid, aid, labels=("maintainer-intake",), state="open", pr=False, utype="User", locked=False):
        o = {"number": n, "id": iid, "state": state, "locked": locked, "title": HOSTILE, "body": HOSTILE,
             "user": {"id": aid, "login": "someone", "type": utype}, "labels": [{"name": l} for l in labels]}
        if pr:
            o["pull_request"] = {"url": "x"}
        self.issues[n] = o
        self.comments.setdefault(n, [])

    def add_comment(self, n, body, login=S.BOT_LOGIN, uid=S.BOT_ID, utype="Bot"):
        self.next_id += 1
        self.comments[n].append({"id": self.next_id, "body": body, "user": {"login": login, "id": uid, "type": utype}})
        return self.next_id

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if not any(m == method and rx.match(path) for m, rx in S._ALLOWED):
            raise PermissionError("outside allow-list")
        parts = path.split("?")[0].split("/")
        if method == "GET" and parts[-2] == "issues":
            n = int(parts[-1])
            return (200, copy.deepcopy(self.issues[n])) if n in self.issues else (404, None)
        if method == "GET" and parts[-1] == "comments":
            n = int(parts[-2])
            page = int(path.rsplit("page=", 1)[1])
            return 200, copy.deepcopy(self.comments.get(n, [])[(page - 1) * 100:page * 100])
        if method == "POST":
            n = int(parts[-2])
            self.add_comment(n, body["body"])
            return 201, {"id": self.next_id}
        if method == "PATCH":
            cid = int(parts[-1])
            for lst in self.comments.values():
                for c in lst:
                    if c["id"] == cid:
                        c["body"] = body["body"]
                        return 200, {"id": cid}
            return 404, None
        raise AssertionError(method + path)

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


def run_main(fetch_bytes, api, token="t"):
    return S.main(env={"GITHUB_REPOSITORY": "prufyx/prufyx", "GH_TOKEN": token}, fetch=lambda: fetch_bytes,
                  api_factory=lambda tok: api, now=NOW)


class ValidateFeed(unittest.TestCase):
    def ok(self, d):
        return S.validate_feed(raw(d), NOW)

    def bad(self, d_or_bytes, exc=S.FeedError):
        data = d_or_bytes if isinstance(d_or_bytes, (bytes, bytearray)) else raw(d_or_bytes)
        with self.assertRaises(exc):
            S.validate_feed(data, NOW)

    def test_valid(self):
        got = self.ok(feed([item(3, 30, 300), item(5, 50, 500, "refused", "repo-is-fork"), item(7, 70, 700, "accepted", "", "sample")]))
        self.assertEqual([i["issueNumber"] for i in got], [3, 5, 7])
        self.assertEqual(self.ok(feed([])), [])

    def test_bad_schema(self):
        base = [item(3, 30, 300)]
        self.bad(feed(base, schema="prufyx.io/other"))
        self.bad(feed(base, version=2))
        self.bad(feed(base, version=True))
        self.bad(feed(base, version=1.0 + 0.5))
        self.bad(feed(base, extra="x"))
        d = feed(base)
        del d["generatedAt"]
        self.bad(d)
        self.bad(feed(base, generatedAt="yesterday"))
        self.bad(feed(base, generatedAt="2026-11-20T11:50:00+00:00"))
        self.bad(feed(None))
        self.bad(feed({"a": 1}))
        self.bad(b"")
        self.bad(b"not json")
        self.bad(b"[]")
        self.bad(b'{"schema":"prufyx.io/intake-status","version":1,"version":1,"generatedAt":"%s","items":[]}' % GEN.encode())
        self.bad(b'{"schema":"prufyx.io/intake-status","version":NaN,"generatedAt":"%s","items":[]}' % GEN.encode())
        self.bad(raw(feed([])) + b"{}")
        self.bad(b"\xff\xfe")
        self.bad(b"x" * (S.MAX_FEED_BYTES + 1))

    def test_bad_items(self):
        def mut(**kw):
            i = item(3, 30, 300)
            i.update(kw)
            return feed([i])
        self.bad(mut(state="approved"))
        self.bad(mut(state="Received"))
        self.bad(mut(reason="other"))                      # a reason on a state without reasons
        self.bad(mut(state="refused", reason=""))          # a state with reasons needs one
        self.bad(mut(state="refused", reason="tag-prefix"))  # a reason of another state
        self.bad(mut(state="held", reason="because"))
        self.bad(mut(issueNumber=0))
        self.bad(mut(issueNumber="3"))
        self.bad(mut(issueNumber=True))
        self.bad(mut(issueId=0))
        self.bad(mut(issueId=2 ** 53 + 1))
        self.bad(mut(authorId=-1))
        self.bad(mut(authorId=300.0))
        self.bad(mut(project="Sample"))
        self.bad(mut(project="a b"))
        self.bad(mut(project="@everyone"))
        self.bad(mut(project=None))
        self.bad(mut(updatedAt="2026-11-20"))
        self.bad(mut(updatedAt="2026-13-40T00:00:00Z"))
        i = item(3, 30, 300)
        i["title"] = "text"
        self.bad(feed([i]))
        i = item(3, 30, 300)
        del i["authorId"]
        self.bad(feed([i]))
        self.bad(feed([item(5, 50, 500), item(3, 30, 300)]))   # not ordered
        self.bad(feed([item(3, 30, 300), item(3, 31, 301)]))   # duplicate number
        self.bad(feed([item(3, 30, 300), item(4, 30, 301)]))   # duplicate issue id
        self.bad(feed([item(n, 100 + n, 5) for n in range(1, S.MAX_ITEMS + 2)]))

    def test_stale_and_future(self):
        self.bad(feed([], generatedAt="2026-11-20T10:00:00Z"), S.FeedStale)
        self.bad(feed([], generatedAt="2026-11-20T13:00:00Z"), S.FeedStale)

    def test_held_park_reasons(self):
        generic = S.comment_body(item(4, 40, 400, "held", "no-crds", "sample"))
        for word in ("crd-copy-differs", "dropped-crd-file", "tag-row-stale", "duplicate-of", "group-owned-by-existing",
                     "squat-known-project"):
            with self.subTest(word=word):
                held = item(4, 40, 400, "held", word, "sample")
                self.assertEqual(self.ok(feed([held]))[0]["reason"], word)
                self.assertEqual(S.comment_body(held), generic.replace("Reason code: no-crds", "Reason code: " + word))
                self.bad(feed([item(4, 40, 400, "held", word + "s", "sample")]))
                self.bad(feed([item(4, 40, 400, "held", word.replace("-", "_"), "sample")]))
                self.bad(feed([item(4, 40, 400, "held", word.upper(), "sample")]))
                self.bad(feed([item(4, 40, 400, "refused", word, "sample")]))
                self.bad(feed([held, item(5, 50, 500, "held", "unknown-reason", "sample")]))

    def test_comment_text_is_closed(self):
        for state in S.STATES:
            reason = S.REASONS[state][0] if state in S.REASONS else ""
            body = S.comment_body(item(4, 40, 400, state, reason, "sample"))
            self.assertTrue(body.startswith("<!-- prufyx-intake-status:v1 #4 -->"))
            self.assertNotIn("@", body)
            self.assertLessEqual(len(body), S.MAX_BODY)
            self.assertEqual(body.count("<"), 1)
            self.assertNotIn("endorse", body.lower())
            self.assertIn("not a compatibility claim", body)


class Process(unittest.TestCase):
    def setUp(self):
        self.api = FakeApi()
        self.api.add_issue(3, 30, 300)
        self.items = [item(3, 30, 300, "accepted", "", "sample")]

    def test_creates_one_comment(self):
        self.assertEqual(run_main(raw(feed(self.items)), self.api), 0)
        w = self.api.writes()
        self.assertEqual([c[0] for c in w], ["POST"])
        self.assertEqual(w[0][1], "/repos/prufyx/prufyx/issues/3/comments")
        self.assertTrue(w[0][2]["body"].startswith(S.marker(3)))
        self.assertIn("Catalogue name: sample", w[0][2]["body"])

    def test_duplicate_run_writes_nothing(self):
        self.assertEqual(run_main(raw(feed(self.items)), self.api), 0)
        self.api.calls.clear()
        self.assertEqual(run_main(raw(feed(self.items)), self.api), 0)
        self.assertEqual(self.api.writes(), [])
        self.assertEqual(len(self.api.comments[3]), 1)

    def test_state_change_edits_the_same_comment(self):
        run_main(raw(feed(self.items)), self.api)
        cid = self.api.comments[3][0]["id"]
        self.api.calls.clear()
        run_main(raw(feed([item(3, 30, 300, "onboarded", "", "sample")])), self.api)
        w = self.api.writes()
        self.assertEqual([(c[0], c[1]) for c in w], [("PATCH", "/repos/prufyx/prufyx/issues/comments/%d" % cid)])
        self.assertEqual(len(self.api.comments[3]), 1)
        self.assertIn("onboarded", self.api.comments[3][0]["body"])

    def test_bad_schema_writes_nothing(self):
        for data in (raw(feed(self.items, version=2)), raw(feed(self.items, extra=1)), b"garbage"):
            self.assertEqual(run_main(data, self.api), 1)
        self.assertEqual(self.api.calls, [])

    def test_unknown_state_refuses_the_whole_document(self):
        bad = [item(3, 30, 300, "approved"), item(4, 40, 400)]
        self.api.add_issue(4, 40, 400)
        self.assertEqual(run_main(raw(feed(bad)), self.api), 1)
        self.assertEqual(self.api.calls, [])

    def test_id_mismatch_writes_nothing(self):
        for it in (item(3, 31, 300), item(3, 30, 301)):
            self.api.calls.clear()
            self.assertEqual(run_main(raw(feed([it])), self.api), 0)
            self.assertEqual(self.api.writes(), [])
        # the number names another issue than the one the ids belong to
        self.api.add_issue(8, 88, 800)
        self.api.calls.clear()
        run_main(raw(feed([item(8, 30, 300)])), self.api)
        self.assertEqual(self.api.writes(), [])

    def test_wrong_kind_of_target_is_skipped(self):
        cases = {"pull request": dict(pr=True), "closed": dict(state="closed"), "no label": dict(labels=("bug",)),
                 "bot author": dict(utype="Bot"), "locked": dict(locked=True)}
        for name, kw in cases.items():
            api = FakeApi()
            api.add_issue(3, 30, 300, **kw)
            self.assertEqual(run_main(raw(feed(self.items)), api), 0, name)
            self.assertEqual(api.writes(), [], name)
        api = FakeApi()  # the issue does not exist
        self.assertEqual(run_main(raw(feed(self.items)), api), 0)
        self.assertEqual(api.writes(), [])

    def test_issue_absent_from_the_feed_is_never_touched(self):
        self.api.add_issue(4, 40, 400)
        self.api.add_issue(5, 50, 500)
        run_main(raw(feed(self.items)), self.api)
        touched = {c[1].split("/")[5] for c in self.api.calls if "/issues/" in c[1] and "comments/" not in c[1]}
        self.assertEqual(touched, {"3"})
        self.assertEqual(self.api.comments[4], [])
        self.assertEqual(self.api.comments[5], [])

    def test_hostile_issue_text_never_reaches_a_write(self):
        self.api.add_comment(3, "hostile comment " + HOSTILE, login="attacker", uid=1, utype="User")
        run_main(raw(feed(self.items)), self.api)
        for c in self.api.writes():
            body = c[2]["body"]
            for frag in ("PWNED", "everyone", "script", "$(", "evil", "attacker", "hostile"):
                self.assertNotIn(frag, body)

    def test_marker_comment_of_another_author_is_not_adopted_or_edited(self):
        theirs = self.api.add_comment(3, S.marker(3) + "\nfake status", login="attacker", uid=1, utype="User")
        wrong_id = self.api.add_comment(3, S.marker(3) + "\nfake status", login=S.BOT_LOGIN, uid=12345, utype="Bot")
        run_main(raw(feed(self.items)), self.api)
        w = self.api.writes()
        self.assertEqual([c[0] for c in w], ["POST"])
        by_id = {c["id"]: c["body"] for c in self.api.comments[3]}
        self.assertEqual(by_id[theirs], S.marker(3) + "\nfake status")
        self.assertEqual(by_id[wrong_id], S.marker(3) + "\nfake status")

    def test_never_changes_labels_closes_or_edits_the_issue(self):
        self.api.add_issue(4, 40, 400)
        run_main(raw(feed(self.items + [item(4, 40, 400)])), self.api)
        for method, path, _ in self.api.calls:
            self.assertNotIn("/labels", path)
            if method != "GET":
                self.assertTrue(path.endswith("/comments") or "/issues/comments/" in path, path)
        with self.assertRaises(PermissionError):
            S.Api("t").request("POST", "/repos/prufyx/prufyx/issues/3/labels", {"labels": ["x"]})
        with self.assertRaises(PermissionError):
            S.Api("t").request("PATCH", "/repos/prufyx/prufyx/issues/3", {"state": "closed"})
        with self.assertRaises(PermissionError):
            S.Api("t").request("GET", "/repos/other/repo/issues/3")
        with self.assertRaises(PermissionError):
            S.Api("t").request("DELETE", "/repos/prufyx/prufyx/issues/comments/1")

    def test_write_cap(self):
        items = []
        for n in range(1, 31):
            self.api.add_issue(n, 100 + n, 200 + n)
            items.append(item(n, 100 + n, 200 + n))
        run_main(raw(feed(items)), self.api)
        self.assertEqual(len(self.api.writes()), S.MAX_WRITES)

    def test_stale_or_missing_feed(self):
        self.assertEqual(run_main(raw(feed(self.items, generatedAt="2026-11-20T09:00:00Z")), self.api), 0)
        self.assertEqual(self.api.calls, [])
        self.assertEqual(run_main(None, self.api), 0)  # no feed yet
        self.assertEqual(self.api.calls, [])

    def test_unreachable_feed_and_missing_token_fail(self):
        def boom():
            raise OSError("down")
        self.assertEqual(S.main(env={"GITHUB_REPOSITORY": "prufyx/prufyx", "GH_TOKEN": "t"}, fetch=boom, api_factory=lambda t: self.api, now=NOW), 1)
        self.assertEqual(S.main(env={"GITHUB_REPOSITORY": "prufyx/prufyx"}, fetch=lambda: raw(feed(self.items)), now=NOW), 1)

    def test_runs_only_in_the_main_repository(self):
        self.assertEqual(S.main(env={"GITHUB_REPOSITORY": "someone/fork", "GH_TOKEN": "t"}, fetch=lambda: raw(feed(self.items)),
                                api_factory=lambda t: self.api, now=NOW), 1)
        self.assertEqual(self.api.calls, [])

    def test_failed_write_is_an_error(self):
        class Failing(FakeApi):
            def request(self, method, path, body=None):
                if method == "POST":
                    return 500, None
                return super().request(method, path, body)
        api = Failing()
        api.add_issue(3, 30, 300)
        self.assertEqual(run_main(raw(feed(self.items)), api), 1)


class Transport(unittest.TestCase):
    def test_feed_url_is_fixed_https(self):
        self.assertTrue(S.FEED_URL.startswith("https://"))
        self.assertNotIn("FEED_URL", os.environ.get("X", ""))

    def test_redirects_are_not_followed(self):
        self.assertIsNone(S.NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1/"))

    def test_the_script_imports_only_the_standard_library(self):
        with open(os.path.join(HERE, "intake-status.py"), encoding="utf-8") as fh:
            src = fh.read()
        mods = {l.split()[1].split(".")[0] for l in src.splitlines() if l.startswith(("import ", "from "))}
        self.assertEqual(mods, {"datetime", "json", "os", "re", "sys", "urllib"})
        for banned in ("subprocess", "os.system", "eval(", "exec(", "__import__", "shell=True", "/labels", "event.issue", "GITHUB_EVENT"):
            self.assertNotIn(banned, src)


class FakeResp:
    def __init__(self, data, status=200):
        self.data, self.status = data, status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self.data if n < 0 else self.data[:n]


class FakeOpener:
    def __init__(self, result):
        self.result, self.requests = result, []

    def open(self, req, timeout=None):
        self.requests.append(req)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FeedLocation(unittest.TestCase):
    """The feed is read from one fixed raw URL of the public data branch (design: intake-status-feed)."""
    WANT = "https://raw.githubusercontent.com/prufyx/prufyx/refs/heads/intake-status-feed/intake-status/v1.json"

    def setUp(self):
        self.saved = (S.FEED_URL, S._opener)

    def tearDown(self):
        S.FEED_URL, S._opener = self.saved

    def fetch_with(self, result):
        op = FakeOpener(result)
        S._opener = lambda: op
        return S.fetch_feed(), op

    def test_feed_url_is_the_data_branch_file(self):
        self.assertEqual(S.FEED_URL, self.WANT)

    def test_feed_url_host_scheme_and_shape(self):
        import urllib.parse
        u = urllib.parse.urlsplit(S.FEED_URL)
        self.assertEqual(u.scheme, "https")
        self.assertEqual(u.hostname, "raw.githubusercontent.com")
        self.assertIsNone(u.port)
        self.assertEqual(u.username, None)
        self.assertNotIn("@", S.FEED_URL)
        self.assertEqual(u.query, "")
        self.assertEqual(u.fragment, "")
        self.assertEqual(u.path, "/prufyx/prufyx/refs/heads/intake-status-feed/intake-status/v1.json")
        self.assertIn("/refs/heads/", u.path)

    def test_feed_host_is_the_one_fixed_host(self):
        import urllib.parse
        self.assertEqual(urllib.parse.urlsplit(S.FEED_URL).hostname, "raw.githubusercontent.com")
        self.assertEqual(urllib.parse.urlsplit(self.WANT).hostname, "raw.githubusercontent.com")
        self.assertEqual(S.FEED_URL.count("://"), 1)

    def test_schema_v1_key_sets_are_frozen(self):
        self.assertEqual(S.SCHEMA, "prufyx.io/intake-status")
        self.assertEqual(S.VERSION, 1)
        self.assertEqual(S.TOP_KEYS, frozenset(("schema", "version", "generatedAt", "items")))
        self.assertEqual(S.ITEM_KEYS, frozenset(("issueNumber", "issueId", "authorId", "project", "state", "reason", "updatedAt")))
        extra = item(3, 30, 300)
        extra["login"] = "someone"
        with self.assertRaises(S.FeedError):
            S.validate_feed(raw(feed([extra])), NOW)
        short = item(3, 30, 300)
        del short["updatedAt"]
        with self.assertRaises(S.FeedError):
            S.validate_feed(raw(feed([short])), NOW)

    def test_fetch_timeout_is_twenty_seconds(self):
        seen = []
        class Op:
            def open(self, req, timeout=None):
                seen.append(timeout)
                return FakeResp(b"{}")
        S._opener = lambda: Op()
        S.fetch_feed()
        self.assertEqual(seen, [20])

    def test_fetch_requests_exactly_the_fixed_url(self):
        data, op = self.fetch_with(FakeResp(b"{}"))
        self.assertEqual(data, b"{}")
        self.assertEqual([r.full_url for r in op.requests], [self.WANT])

    def test_fetch_refuses_plain_http(self):
        S.FEED_URL = self.WANT.replace("https://", "http://", 1)
        S._opener = lambda: FakeOpener(FakeResp(b"{}"))
        with self.assertRaises(AssertionError):
            S.fetch_feed()

    def test_staleness_bound_is_one_hour(self):
        self.assertEqual(S.MAX_AGE_SECONDS, 3600)
        base = NOW - datetime.timedelta(seconds=3601)
        stale = base.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaises(S.FeedStale):
            S.validate_feed(raw(feed([], generatedAt=stale)), NOW)
        edge = (NOW - datetime.timedelta(seconds=3599)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(S.validate_feed(raw(feed([], generatedAt=edge)), NOW), [])

    def test_future_dated_feed_is_refused(self):
        future = (NOW + datetime.timedelta(seconds=301)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaises(S.FeedStale):
            S.validate_feed(raw(feed([], generatedAt=future)), NOW)
        near = (NOW + datetime.timedelta(seconds=299)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(S.validate_feed(raw(feed([], generatedAt=near)), NOW), [])

    def test_feed_ids_must_match_the_live_issue(self):
        api = FakeApi()
        api.add_issue(3, 30, 300)
        for it in (item(3, 31, 300), item(3, 30, 301)):
            api.calls.clear()
            self.assertEqual(run_main(raw(feed([it])), api), 0)
            self.assertEqual(api.writes(), [])

    def test_a_404_means_no_feed_yet(self):
        err = S.urllib.error.HTTPError(S.FEED_URL, 404, "Not Found", {}, None)
        data, _ = self.fetch_with(err)
        self.assertIsNone(data)
        self.assertEqual(run_main(None, FakeApi()), 0)

    def test_other_http_errors_and_redirect_statuses_fail(self):
        for code in (301, 302, 403, 500):
            err = S.urllib.error.HTTPError(S.FEED_URL, code, "x", {}, None)
            with self.subTest(code=code):
                with self.assertRaises(OSError):
                    self.fetch_with(err)

    def test_redirect_handler_is_installed(self):
        handlers = [h for h in S._opener().handlers if isinstance(h, S.NoRedirect)]
        self.assertEqual(len(handlers), 1)

    def test_response_bound(self):
        self.assertEqual(S.MAX_FEED_BYTES, 256 * 1024)
        self.assertEqual(S.MAX_ITEMS, 500)
        with self.assertRaises(OSError):
            self.fetch_with(FakeResp(b"x" * (S.MAX_FEED_BYTES + 1)))
        data, _ = self.fetch_with(FakeResp(b"x" * S.MAX_FEED_BYTES))
        self.assertEqual(len(data), S.MAX_FEED_BYTES)
        with self.assertRaises(S.FeedError):
            S.validate_feed(raw(feed([item(n, 100 + n, 5) for n in range(1, S.MAX_ITEMS + 2)])), NOW)


if __name__ == "__main__":
    unittest.main(verbosity=1)
