"""The one commit whose rule table may excuse an UNKNOWN for a withdrawn rule (crd_oracle.rule_withdrawn_pair reads it as a git blob).

run.sh asks here and exports the answer itself as QA_WITHDRAWN_AUTH; the variable is never inherited from the environment.
  gate/batch mode (QA_BASE given): the base commit, only when it is the tip of main right now (main_tip comes from `git ls-remote`),
      so a head that predates a later withdrawal, or a hand-given base, excuses nothing;
  no QA_BASE: the commit of the run, only when it is the tip of main by default (QA_SHA and QA_PRE_BUILD unset): a run of any other
      commit, or one whose checkout a hook alters, excuses nothing.
Anything else is the empty string: nothing is excused.

usage: withdrawn_authority.py --sha SHA [--base BASE] [--main-tip TIP] [--qa-sha-set] [--pre-build-set]"""
import argparse, re, sys

SHA40 = re.compile(r"[0-9a-f]{40}")


def resolve(sha, base, main_tip, qa_sha_set, pre_build_set):
    """The authority commit, or "" when nothing may be excused."""
    if not SHA40.fullmatch(main_tip or ""):
        return ""
    if base:
        return base if SHA40.fullmatch(base) and base == main_tip else ""
    if qa_sha_set or pre_build_set:
        return ""
    return sha if SHA40.fullmatch(sha or "") and sha == main_tip else ""


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sha", default="")
    ap.add_argument("--base", default="")
    ap.add_argument("--main-tip", default="")
    ap.add_argument("--qa-sha-set", action="store_true")
    ap.add_argument("--pre-build-set", action="store_true")
    a = ap.parse_args(argv)
    sys.stdout.write(resolve(a.sha, a.base, a.main_tip, a.qa_sha_set, a.pre_build_set))
    return 0


if __name__ == "__main__":
    sys.exit(main())
