#!/usr/bin/env python3
"""Is this Dependabot PR only first-party SHA pin moves? (infra-commons/meta#2014)

Operator decision 2026-12-07: Dependabot bumps of `uses: infra-commons/...@<sha>`
in workflow files may merge without a human; third-party action bumps in workflow
files may not. Dependabot reports SHA bumps with update-type null/unknown, so the
reusable cannot decide from metadata; it decides from the diff, here.

The rule is a copy of auto-merge-churn's and daily-health-check's (each composite
ships on its own pin); test_pin_bump.py holds the three in parity. Fail-closed:
anything unreadable or unexpected writes eligible=false.
"""
import json
import os
import re
import subprocess

WORKFLOWS = ".github/workflows/"
FILES_PAGE = 100
_IC_USES_RE = re.compile(
    r"^(?P<lead> *(?:- +)?uses: +)(?P<path>infra-commons/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)"
    r"@(?P<ref>[0-9a-f]{40})(?P<tail> +#[ A-Za-z0-9._/()@:#+=,\u2013\u2014-]*)? *$")
_COMMENT_VER_RE = re.compile(r"v(\d+)(?:\.\d+)*\)? *$")
# A changed line must be printable ASCII, tab, en or em dash (real pin comments
# carry dashes: klsjapan-com legal-capture callers). The patch is split on "\n"
# alone, so any other line break stays inside the changed line it sits in, and is
# refused here (infra-commons/security#223 review). Context may carry any text.
_LINE_CHARS_RE = re.compile(r"[\t\x20-\x7e\u2013\u2014]*")
_HUNK_RE = re.compile(r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")


def _comment_major(tail):
    m = _COMMENT_VER_RE.search(tail or "")
    return int(m.group(1)) if m else None


def patch_is_uses_only(patch: str):
    """None if every changed line of one file's patch is an infra-commons `uses:`
    SHA move, else why not. Splits on "\\n" only. A run of k removed lines must be
    followed directly by k added lines, paired in order, so each pair is one
    position in the file; within a pair only the ref and its comment may differ."""
    pairs, rem, add, hunks = [], [], [], 0
    for line in patch.split("\n") + [" "]:  # the sentinel flushes the last run
        if not hunks and not line.startswith("@@"):
            return "the patch does not start with a hunk header"
        if line.startswith("\\"):
            continue
        if line.startswith(("+", "-")):
            line = line[:-1] if line.endswith("\r") else line  # one CRLF ending only
            if not _LINE_CHARS_RE.fullmatch(line):
                return "a changed line has a control or non-ASCII character"
        if line.startswith("+"):
            add.append(line[1:])
            continue
        if line.startswith("-") and not add:
            rem.append(line[1:])
            continue
        if rem or add:
            if len(rem) != len(add):
                return "a hunk adds or removes lines rather than replacing a ref"
            pairs += zip(rem, add)
            rem, add = [], []
        if line.startswith("-"):
            rem.append(line[1:])
        elif line.startswith("@@"):
            if not _HUNK_RE.match(line):
                return "an unreadable hunk header"
            hunks += 1
        elif line and not line.startswith(" "):
            return "an unreadable diff line"
    if not pairs:
        return "the patch shows no changed lines"
    for old, new in pairs:
        mo, mn = _IC_USES_RE.match(old), _IC_USES_RE.match(new)
        if not (mo and mn):
            return f"a changed line is not an infra-commons uses: ref ({new.strip()[:80]!r})"
        if mo["lead"] != mn["lead"] or mo["path"] != mn["path"]:
            return f"a uses: line changes more than its ref ({mn['path']})"
        a, b = _comment_major(mo["tail"]), _comment_major(mn["tail"])
        if a is not None and b is not None and b > a:
            return f"major version bump in a pin comment (v{a} -> v{b})"
    return None


def pin_bump_reason(api_files):
    """None when the REST `pulls/{n}/files` list is workflow-only first-party SHA
    moves, else why not. `api_files is None` means unreadable."""
    if not isinstance(api_files, list) or not api_files:
        return "the diff could not be read"
    if len(api_files) >= FILES_PAGE:
        return "too many changed files to read the diff in one page"
    for f in api_files:
        name = f.get("filename") or ""
        if not name.startswith(WORKFLOWS):
            return f"{name} is outside {WORKFLOWS}"
        if f.get("status") != "modified" or not f.get("patch"):
            return f"{name} is not a plain modification with a readable patch"
        why = patch_is_uses_only(f["patch"])
        if why:
            return f"{name}: {why}"
    return None


def gh_json(path: str):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def evaluate(repo: str, num: str):
    """(eligible, reason, head_sha). The head is read BEFORE the files, so a push
    between the two reads makes `--match-head-commit head_sha` refuse to arm."""
    try:
        head = (gh_json(f"repos/{repo}/pulls/{num}").get("head") or {}).get("sha") or ""
        files = gh_json(f"repos/{repo}/pulls/{num}/files?per_page={FILES_PAGE}")
    except Exception as exc:  # fail closed on anything at all
        return False, f"could not read the PR: {str(exc)[:120]}", ""
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        return False, "no head commit reported", ""
    why = pin_bump_reason(files)
    return why is None, why or "first-party infra-commons SHA pin bump", head


def main() -> None:
    try:
        ok, reason, head = evaluate(os.environ["GH_REPO"], os.environ["PR_NUMBER"])
    except Exception as exc:
        ok, reason, head = False, f"check failed: {str(exc)[:120]}", ""
    reason = reason.replace("\n", " ")
    print(f"pin-bump check: {'ELIGIBLE' if ok else 'NOT ELIGIBLE'} — {reason}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"eligible={'true' if ok else 'false'}\nreason={reason}\nhead-sha={head}\n")


if __name__ == "__main__":
    main()
