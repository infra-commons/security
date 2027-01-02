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
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess

# What CI runs: the shape check covers all of it, not only workflow files.
CI_DIRS = (".github/workflows/", ".github/actions/")
CI_FILES = ("action.yml", "action.yaml")
FILES_PAGE = 100
_IC_USES_RE = re.compile(
    r"^(?P<lead> *(?:- +)?uses: +)"
    r"(?P<path>(?:infra-commons/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+|"
    r"(?:[Aa]ctions|[Aa]zure)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*))"
    r"@(?P<ref>[0-9a-f]{40})"
    r"(?P<tail> +#[ A-Za-z0-9._/()@:#+=,;\u2013\u2014-]*)? *$"
)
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
    """None if every changed line of one file's patch is an allowlisted `uses:`
    SHA move (infra-commons/* or official actions/*, azure/*), else why not.
    Splits on "\\n" only. A run of k removed lines must be followed directly by
    k added lines, paired in order, so each pair is one position in the file;
    within a pair only the ref and its comment may differ."""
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
            return f"a changed line is not an infra-commons or official actions/azure uses: ref ({new.strip()[:80]!r})"
        if mo["lead"] != mn["lead"] or mo["path"] != mn["path"]:
            return f"a uses: line changes more than its ref ({mn['path']})"
        if any(seg in ("", ".", "..") for seg in mn["path"].split("/")):
            return f"a uses: path has an invalid segment ({mn['path']})"
        parts = mn["path"].split("/")
        owner = parts[0].lower()
        a, b = _comment_major(mo["tail"]), _comment_major(mn["tail"])
        if owner == "infra-commons":
            if a is not None and b is not None and b > a:
                return f"major version bump in a pin comment (v{a} -> v{b})"
        else:
            repo_slug = f"{owner}/{parts[1].lower()}"
            if repo_slug not in _ALLOWED_OFFICIAL_ACTIONS:
                return f"a changed line is not an infra-commons or allowlisted official action ({mn['path']})"
            if a is None or b is None:
                return "external action pin bump requires matching major version comments"
            if b != a:
                return f"major version change in a pin comment (v{a} -> v{b})"
    return None


DEPENDABOT = "dependabot[bot]"
# GitHub signs the commits Dependabot makes; their committer is `web-flow`.
WEB_FLOW = "web-flow"
SHA_RE = re.compile(r"[0-9a-f]{40}")


def is_ci_file(name):
    return name.startswith(CI_DIRS) or name.rsplit("/", 1)[-1] in CI_FILES


def pin_bump_reason(api_files, others_allowed=False):
    """None when every workflow or action file in a REST file list is only first-party
    SHA moves, else why not. Any other file refuses unless
    `others_allowed` (the daily lane judges those by update type). Unreadable or
    possibly truncated lists refuse."""
    if not isinstance(api_files, list) or not api_files:
        return "the diff could not be read"
    if len(api_files) >= FILES_PAGE:
        return "too many changed files to read the diff in one page"
    seen = 0
    for f in api_files:
        name = f.get("filename") or ""
        if not is_ci_file(name):
            if others_allowed:
                continue
            return f"{name} is not a workflow or action file"
        if f.get("status") != "modified" or not f.get("patch"):
            return f"{name} is not a plain modification with a readable patch"
        why = patch_is_uses_only(f["patch"])
        if why:
            return f"{name}: {why}"
        seen += 1
    return None if seen else "the diff has no workflow or action file"


def commits_reason(pr, cmp, repo):
    """None when Dependabot opened the PR from this repository and every commit in
    `cmp` (compare base...head) is Dependabot's, committed by GitHub and verified."""
    if (pr.get("user") or {}).get("login") != DEPENDABOT:
        return "the PR was not opened by Dependabot"
    if ((pr.get("head") or {}).get("repo") or {}).get("full_name") != repo:
        return "the head branch is not in this repository"
    commits = cmp.get("commits")
    if not isinstance(commits, list) or not commits or len(commits) != cmp.get("total_commits"):
        return "the PR's commits could not all be read"
    if commits[-1].get("sha") != pr["head"]["sha"]:
        return "the compared commits do not end at the head"
    for c in commits:
        verified = ((c.get("commit") or {}).get("verification") or {}).get("verified")
        if ((c.get("author") or {}).get("login") != DEPENDABOT
                or (c.get("committer") or {}).get("login") != WEB_FLOW
                or verified is not True):
            return f"commit {str(c.get('sha'))[:12]} is not a verified Dependabot commit"
    return None


def pin_moves(api_files):
    """(owner, repo, old sha, new sha, major) for every allowlisted pin the diff
    moves, or None if a file adds, drops, or changes target repo: its removed and
    added allowlisted uses: counts must match, so every added ref is paired. The
    k-th removed ref is the k-th added's old."""
    moves = set()
    for f in api_files:
        refs = {"-": [], "+": []}
        for line in (f.get("patch") or "").split("\n"):
            m = _IC_USES_RE.match(line[1:].removesuffix("\r")) if line[:1] in refs else None
            if m:
                parts = m["path"].split("/")
                refs[line[0]].append((parts[0].lower(), parts[1], m["ref"], _comment_major(m["tail"])))
        if len(refs["-"]) != len(refs["+"]):
            return None
        for (o_owner, o_name, old, _), (n_owner, n_name, new, major) in zip(refs["-"], refs["+"]):
            if o_owner != n_owner or o_name != n_name:
                return None
            moves.add((n_owner, n_name, old, new, major))
    return moves


_ALLOWED_OFFICIAL_ACTIONS = frozenset({
    "actions/cache",
    "actions/checkout",
    "actions/create-github-app-token",
    "actions/download-artifact",
    "actions/github-script",
    "actions/setup-node",
    "actions/setup-python",
    "actions/upload-artifact",
    "azure/login",
})
_MAX_TAG_PAGES = 5
_MIN_RELEASE_AGE_HOURS = 72


def _parse_semver(tag: str, major: int):
    if not re.fullmatch(rf"v{major}\.\d+(?:\.\d+)*", tag):
        return None
    parts = [int(p) for p in tag[1:].split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _verify_pin_moves(fetch, moves):
    """None when every (owner, repo, old, sha, major) move is verified, else why not."""
    for owner, name, old, sha, major in sorted(
            moves, key=lambda m: (m[0], m[1], m[2], m[3], -1 if m[4] is None else m[4])):
        if name in (".", ".."):
            return f"{owner}/{name}@{sha[:12]}: invalid repository name"
        if owner == "infra-commons":
            default = fetch(f"repos/infra-commons/{name}").get("default_branch") or ""
            status = (fetch(f"repos/infra-commons/{name}/compare/{default}...{sha}")
                      .get("status") if default else None)
            if status not in ("behind", "identical"):
                return f"infra-commons/{name}@{sha[:12]} is not on its default branch"
            if fetch(f"repos/infra-commons/{name}/compare/{old}...{sha}").get("status") != "ahead":
                return f"infra-commons/{name}@{sha[:12]}: the pin must move forward"
        elif f"{owner}/{name.lower()}" in _ALLOWED_OFFICIAL_ACTIONS:
            if old == sha:
                return f"{owner}/{name}@{sha[:12]}: the pin must move forward"
            if major is None:
                return f"{owner}/{name}@{sha[:12]}: external action pin bump requires matching major version comments"
            new_vers, old_vers = {}, []
            for page in range(1, _MAX_TAG_PAGES + 1):
                path = (f"repos/{owner}/{name}/tags?per_page=100"
                        if page == 1 else f"repos/{owner}/{name}/tags?per_page=100&page={page}")
                tags = fetch(path)
                if not isinstance(tags, list):
                    return f"could not read tags for {owner}/{name}"
                for t in tags:
                    if not isinstance(t, dict):
                        continue
                    tname = t.get("name")
                    tcommit = t.get("commit")
                    tsha = tcommit.get("sha") if isinstance(tcommit, dict) else None
                    if not isinstance(tname, str) or not isinstance(tsha, str):
                        continue
                    ver = _parse_semver(tname, major)
                    if ver is None:
                        continue
                    if tsha == sha:
                        prev_tag = new_vers.get(ver)
                        if prev_tag is None or tname.count(".") > prev_tag.count("."):
                            new_vers[ver] = tname
                    if tsha == old:
                        old_vers.append(ver)
                if len(tags) < 100:
                    break
            if not new_vers:
                return f"{owner}/{name}@{sha[:12]} is not a tagged v{major}.x release"
            if not old_vers:
                return f"{owner}/{name}@{old[:12]}: old pin has no v{major}.x release tag"
            best_ver = max(new_vers)
            if best_ver <= max(old_vers):
                return f"{owner}/{name}@{sha[:12]}: the pin must not downgrade"
            best_tag = new_vers[best_ver]
            rel = fetch(f"repos/{owner}/{name}/releases/tags/{best_tag}")
            if not isinstance(rel, dict) or rel.get("tag_name") != best_tag:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} has no matching GitHub release"
            if rel.get("draft") is not False or rel.get("prerelease") is not False:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} is a draft or prerelease"
            target = rel.get("target_commitish")
            if isinstance(target, str) and re.fullmatch(r"[0-9a-f]{40}", target) and target != sha:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} release target_commitish does not match pinned SHA"
            pub_raw = rel.get("published_at")
            if not isinstance(pub_raw, str) or not pub_raw:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} release has no published_at"
            try:
                pub = datetime.fromisoformat(pub_raw.replace("Z", "+00:00"))
            except ValueError:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} has invalid published_at"
            if pub.tzinfo is None:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} published_at has no timezone"
            commit = fetch(f"repos/{owner}/{name}/commits/{sha}")
            cdate_raw = (((commit.get("commit") or {}).get("committer") or {}).get("date")
                         if isinstance(commit, dict) else None)
            if not isinstance(cdate_raw, str) or not cdate_raw:
                return f"{owner}/{name}@{sha[:12]}: commit has no committer date"
            try:
                cdate = datetime.fromisoformat(cdate_raw.replace("Z", "+00:00"))
            except ValueError:
                return f"{owner}/{name}@{sha[:12]}: commit has invalid committer date"
            if cdate.tzinfo is None:
                return f"{owner}/{name}@{sha[:12]}: commit date has no timezone"
            if cdate > pub + timedelta(minutes=5):
                return f"{owner}/{name}@{sha[:12]}: commit postdates {best_tag} release published_at"
            now = datetime.now(timezone.utc)
            min_age = timedelta(hours=_MIN_RELEASE_AGE_HOURS)
            if now - pub < min_age or now - cdate < min_age:
                return f"{owner}/{name}@{sha[:12]}: {best_tag} is within the {_MIN_RELEASE_AGE_HOURS}h release cooldown"
        else:
            return f"{owner}/{name}@{sha[:12]}: action repo is not allowlisted"
    return None


def pin_bump_verdict(fetch, repo, num, others_allowed=False):
    """(why, head): `why` is None when PR `num` is eligible. `fetch(path)` returns
    parsed REST JSON or raises. Base and head come from ONE pulls read and the diff
    judged is compare(base...head), so it is the diff of exactly the head returned.
    Each new pin must be on its repo's default branch and move forward. Fails closed."""
    try:
        pr = fetch(f"repos/{repo}/pulls/{num}")
        head = (pr.get("head") or {}).get("sha") or ""
        base = (pr.get("base") or {}).get("sha") or ""
        if not (SHA_RE.fullmatch(head) and SHA_RE.fullmatch(base)):
            return "no base or head commit reported", ""
        cmp = fetch(f"repos/{repo}/compare/{base}...{head}")
        why = (commits_reason(pr, cmp, repo)
               or pin_bump_reason(cmp.get("files"), others_allowed))
        if why:
            return why, head
        moves = pin_moves(cmp["files"])
        if moves is None:
            return "a pin is added or dropped, not moved", head
        why = _verify_pin_moves(fetch, moves)
        if why:
            return why, head
        return None, head
    except Exception as exc:  # fail closed on anything at all
        return f"could not read the PR: {str(exc)[:120]}", ""


def gh_json(path: str):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


# The one changed line a workflow or action file may carry down the minor/patch
# arm: a third-party SHA pin, at most a version comment, nothing else. Any other
# changed line there can change what an UNCHANGED line means (an alias, or the
# edge of a run: block), so it counts as touching even though it names nothing.
_THIRD_PARTY_PIN_RE = re.compile(
    r" *(?:- +)?uses: +[A-Za-z0-9-]+/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*"
    r"@[0-9a-f]{40}(?: +# v[0-9]+(?:\.[0-9]+)*)? *")


def touches_infra_commons(api_files):
    """False only when the diff cannot touch a first-party ref. Deliberately broader
    than the pin regex: a changed line naming infra-commons in any case, quoting or
    punctuation, or carrying an escape (backslash, %), counts; in a workflow or
    action file so does any changed line but a plain third-party SHA pin; and so do
    an unreadable list or a workflow or action file without a patch. Gates the
    minor/patch arm, which skips the pin check."""
    if not isinstance(api_files, list) or not api_files or len(api_files) >= FILES_PAGE:
        return True
    for f in api_files:
        patch = f.get("patch")
        if not isinstance(patch, str) or not patch:
            if is_ci_file(f.get("filename") or ""):
                return True
            # A `uses:` ref only takes effect from a workflow or action file, so a
            # patchless file elsewhere (a large lockfile, routinely) cannot carry a
            # live first-party pin. A patchless workflow or action file is touching.
            continue
        ci = is_ci_file(f.get("filename") or "")
        for line in patch.split("\n"):
            if line[:1] not in ("+", "-"):
                continue
            text = line[1:].removesuffix("\r")
            if ("\\" in text or "%" in text
                    or "infracommons" in re.sub(r"[^a-z0-9]", "", text.lower())
                    or (ci and not _THIRD_PARTY_PIN_RE.fullmatch(text))):
                return True
    return False


def evaluate(repo: str, num: str):
    """(eligible, reason, head_sha, touches_infra_commons), all from the same reads:
    the detector judges the compare of exactly the head the verdict returned."""
    seen = {}

    def fetch(path):
        seen[path] = gh_json(path)
        return seen[path]
    why, head = pin_bump_verdict(fetch, repo, num)
    base = ((seen.get(f"repos/{repo}/pulls/{num}") or {}).get("base") or {}).get("sha")
    files = (seen.get(f"repos/{repo}/compare/{base}...{head}") or {}).get("files") if head else None
    return (why is None, why or "first-party infra-commons SHA pin bump", head,
            touches_infra_commons(files))


def _clean(text: str) -> str:
    """Printable ASCII only: the reason quotes filenames and diff text."""
    return re.sub(r"[^\x20-\x7e]", "?", text)[:200]


def main() -> None:
    try:
        ok, reason, head, touches = evaluate(os.environ["GH_REPO"], os.environ["PR_NUMBER"])
    except Exception as exc:
        ok, reason, head, touches = False, f"check failed: {str(exc)[:120]}", "", True
    ok = ok and bool(SHA_RE.fullmatch(head))
    head, reason = (head if SHA_RE.fullmatch(head) else ""), _clean(reason)
    print(f"pin-bump check: {'ELIGIBLE' if ok else 'NOT ELIGIBLE'} — {reason}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            # `eligible` last, so nothing written before it can stand in for it.
            fh.write(f"head-sha={head}\nreason={reason}\n"
                     f"touches-infra-commons={'false' if touches is False else 'true'}\n"
                     f"eligible={'true' if ok else 'false'}\n")


if __name__ == "__main__":
    main()
