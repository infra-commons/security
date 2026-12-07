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
    r"^(?P<lead>\s*(?:-\s+)?uses:\s+)(?P<path>infra-commons/[A-Za-z0-9._-]+/[^@\s]+)"
    r"@(?P<ref>[0-9a-f]{40})(?P<tail>\s+#.*)?\s*$")
_COMMENT_VER_RE = re.compile(r"v(\d+)(?:\.\d+)*\)?\s*$")


def _comment_major(tail):
    m = _COMMENT_VER_RE.search(tail or "")
    return int(m.group(1)) if m else None


def patch_is_uses_only(patch: str):
    """None if every changed line of one file's patch is an infra-commons `uses:`
    SHA move, else why not. Lines pair per hunk; within a pair only the ref and its
    comment may differ."""
    hunks = []
    for line in patch.splitlines():
        if line.startswith("@@"):
            hunks.append(([], []))
        elif not hunks or line.startswith("\\"):
            continue
        elif line.startswith("-"):
            hunks[-1][0].append(line[1:])
        elif line.startswith("+"):
            hunks[-1][1].append(line[1:])
    changed = [h for h in hunks if h[0] or h[1]]
    if not changed:
        return "the patch shows no changed lines"
    for removed, added in changed:
        if len(removed) != len(added):
            return "a hunk adds or removes lines rather than replacing a ref"
        for old, new in zip(removed, added):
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
