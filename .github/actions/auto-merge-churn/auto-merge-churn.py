#!/usr/bin/env python3
"""
Evaluate a single PR for auto-merge-churn eligibility and, if eligible,
approve it and enable native auto-merge.

This is DETECTION + APPROVAL, not a merge itself: it only approves the PR and
calls `gh pr merge --auto`, so the full required-check gauntlet (adversarial,
legal, tests, pin-check) still gates the actual merge exactly as it does for a
human-reviewed PR.

── Bound to the commit it evaluated ────────────────────────────────────────
The approval names the head commit whose files were evaluated, and auto-merge
is armed with `--match-head-commit` on that same SHA. A later push that makes
the PR ineligible re-runs this script (callers trigger on `synchronize`), and
it then REVOKES: it dismisses this action's own approvals and disables
auto-merge. Without that, someone with write access could push arbitrary code
onto an armed bot branch and it would merge on green (infra-commons/meta#1778,
M-churn).

── Eligibility (ALL must hold) ─────────────────────────────────────────────
  1. PR author is in { rolliqdotcom, infra-commons-bot, dependabot[bot] }
  2. NONE of the changed files hit a hard-exclusion guardrail (below)
  3. EITHER every changed file matches the path allowlist
     (suppressions + confidential-terms, plus any caller-supplied globs)
     OR the PR carries the label `autofix:security`
Anything else is a silent no-op — the PR simply waits for Kevin as before.

── Hard exclusions (cannot be overridden by any allowlist) ─────────────────
  - .github/workflows/**   <- self-privilege-escalation guard. NOTE: this is why
    "action-pin sync" PRs (pins live inside workflow files) are NOT auto-merged
    -- they fall through to Kevin by design. ONE exception (meta#2014, operator
    2026-11-30): a PR Dependabot both authored and triggered, touching only
    workflow or action files, every changed line an `uses: infra-commons/...@<sha>`
    40-hex SHA move forward along that repo's default branch, in verified Dependabot
    commits — see `pin_bump_verdict()`. Anything unreadable fails closed.
  - .github/actions/**, action.yml, action.yaml, Dockerfile   <- the same guard: also what CI runs
  - **/branch-rulesets.json, **/CODEOWNERS, scripts/apply-branch-rulesets.sh
  - clients-config repo entirely (belt-and-braces; callers also simply omit it)
  - dependabot major bumps never match the allowlist or carry the label, so
    they naturally fall through (daily-health-check already handles the
    minor/patch dependabot lane; dependabot is listed here only for parity).

── Why the decision is a pure function ─────────────────────────────────────
`decide()` takes everything it needs as arguments and touches neither the
environment nor the network, so every branch is reachable from a unit test.
This action decides which PRs get auto-approved and auto-merged across 13+
repos, and until infra-commons/security#61 it had no tests at all: the module
read `os.environ[...]` at import, so it could not even be imported without a
full CI environment. The same split is used by adversarial-review-gate/gate.py
for the same reason.

Required env vars:
  GH_TOKEN       gh CLI token (approve + merge rights; caller resolves App vs
                 GITHUB_TOKEN fallback before invoking this script)
  GH_REPO        owner/repo slug
  PR_NUMBER      pull request number to evaluate
  PR_AUTHOR      login of the PR author
  RUN_URL        workflow-run URL, included in the approval comment (optional)
  ALLOWED_GLOBS  newline-separated extra path globs (optional)
"""
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

ALLOWED_AUTHORS = {"rolliqdotcom", "infra-commons-bot", "dependabot[bot]"}

# Hard exclusions — self-privilege-escalation surface. Never auto-merged
# even if an allowlist glob would otherwise match.
HARD_EXCLUDE = [
    ".github/workflows/**",
    ".github/actions/**", "action.yml", "action.yaml", "**/action.yml", "**/action.yaml",
    "Dockerfile", "**/Dockerfile",  # a container action's image is code CI runs too
    "**/branch-rulesets.json", "branch-rulesets.json",
    "**/CODEOWNERS", "CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS",
    "scripts/apply-branch-rulesets.sh",
]
# Built-in path allowlist — the low-risk sync-managed churn files.
DEFAULT_ALLOW = [
    ".github/*-suppressions.yml",
    ".github/confidential-terms-allow.txt",
]

EXCLUDED_REPOS = {"clients-config"}


def glob_to_re(pat: str) -> "re.Pattern":
    # ** -> any (incl. /); * -> any except /; ? -> single non-/.
    out, i = ["^"], 0
    while i < len(pat):
        if pat[i:i + 2] == "**":
            out.append(".*"); i += 2; continue
        c = pat[i]
        if c == "*":   out.append("[^/]*")
        elif c == "?": out.append("[^/]")
        else:          out.append(re.escape(c))
        i += 1
    out.append("$")
    return re.compile("".join(out))


HARD_RE = [glob_to_re(p) for p in HARD_EXCLUDE]

# Suppression files carry accepted-risk edits. When one documents an accepted
# CRITICAL, the legal/adversarial gate stays red BY DESIGN — a suppression
# cannot green a genuine CRITICAL; that needs a repo-owner bypass merge, and the
# bypass IS the sign-off. Enabling native auto-merge on such a PR HIDES GitHub's
# manual "merge without waiting for requirements" button, stranding the PR
# against a gate that will never go green (this bit us on the consent-removal
# suppression, rolliq solution-rrc #711). So we still auto-APPROVE suppression
# PRs (they satisfy reviews:1 and merge in one click when green), but never
# auto-ENABLE auto-merge on them — the human keeps the bypass button.
SUPPRESSION_RE = glob_to_re(".github/*-suppressions.yml")


@dataclass(frozen=True)
class Decision:
    """What to do with this PR, and why.

    `eligible` gates the approval. `enable_auto_merge` is a SEPARATE decision:
    a suppression PR is approved but must never have auto-merge enabled, so the
    two must not be collapsed into one boolean.
    """
    eligible: bool
    reason: str
    basis: str = ""
    enable_auto_merge: bool = False
    suppression_files: tuple = field(default_factory=tuple)


def precheck(repo: str, author: str):
    """The rejections that need no API call, or None to keep going.

    Split out so `main()` can skip the `gh pr view` for an unlisted author
    without re-implementing the test — two copies of this rule could disagree,
    and the copy that runs in production would be the one nobody tested.
    """
    if repo.split("/")[-1] in EXCLUDED_REPOS:
        return Decision(False, "clients-config is excluded entirely")
    if author not in ALLOWED_AUTHORS:
        return Decision(False, f"author {author!r} not in allowlist")
    return None


NOT_EVALUATED = "not evaluated"

# The same rule daily-health-check and dependabot-auto-merge apply (infra-commons/meta#2014).
# Kept as a copy, not a shared module, because each composite is released on its own
# pin; dependabot-auto-merge/test_pin_bump.py holds the copies in parity. Owner is the
# literal `infra-commons/` and both refs must be full commit SHAs (no tag, no branch).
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



def is_pin_bump_candidate(author: str, actor: str, files) -> bool:
    """Worth reading the diff for: Dependabot opened AND triggered it, CI files only."""
    files = list(files)
    return (author == DEPENDABOT and actor == DEPENDABOT and bool(files)
            and all(is_ci_file(f) for f in files))


def decide(repo: str, author: str, files, labels, extra_globs=(), *, actor: str = "",
           pin_bump_why=NOT_EVALUATED) -> Decision:
    """Pure eligibility decision. No environment, no network, no side effects.

    `pin_bump_why` is the reason `pin_bump_verdict()` gives, read by the caller only
    when `is_pin_bump_candidate()`; None means the diff passed."""
    early = precheck(repo, author)
    if early is not None:
        return early

    files = list(files)
    if not files:
        # An empty file list means the API told us nothing, not that the PR is
        # harmless. Approving on no evidence is the one thing this must not do.
        return Decision(False, "no changed files reported")

    if is_pin_bump_candidate(author, actor, files):
        if pin_bump_why is None:
            basis = "dependabot infra-commons pin bump"
            return Decision(True, f"eligible ({basis})", basis=basis, enable_auto_merge=True)
        return Decision(False, f"dependabot workflow change refused: {pin_bump_why}")

    hit = next((f for f in files for rx in HARD_RE if rx.match(f)), None)
    if hit:
        return Decision(False, f"guardrail: changed file {hit!r} is a hard-exclusion")

    allow_re = [glob_to_re(p) for p in list(DEFAULT_ALLOW) + list(extra_globs)]
    all_allowed = all(any(rx.match(f) for rx in allow_re) for f in files)
    has_autofix = "autofix:security" in set(labels)
    if not (all_allowed or has_autofix):
        offending = [f for f in files if not any(rx.match(f) for rx in allow_re)]
        return Decision(
            False,
            "not eligible — no autofix:security label and these files are "
            f"outside the allowlist: {offending}",
        )

    basis = "autofix:security label" if has_autofix else "all files within path allowlist"
    supp = tuple(f for f in files if SUPPRESSION_RE.match(f))
    return Decision(
        eligible=True,
        reason=f"eligible ({basis})",
        basis=basis,
        # See SUPPRESSION_RE: approve, but leave the manual bypass button intact.
        enable_auto_merge=not supp,
        suppression_files=supp,
    )


def gh_json(*args):
    r = subprocess.run(["gh", *args], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


# Every approval this action posts starts with this, which is how a later run
# recognises its own approvals to dismiss. A forged body only gets a review
# dismissed, which can make a PR stricter but never looser.
APPROVAL_PREFIX = "Auto-approved by auto-merge-churn"
REVIEWS_PAGE = 100
MAX_REVIEW_PAGES = 10


def _fetch_all_reviews(repo: str, num: str) -> tuple[list[dict], bool, bool]:
    """Fetch PR reviews across pages. Returns (reviews, complete, fetch_ok)."""
    all_reviews: list[dict] = []
    for page in range(1, MAX_REVIEW_PAGES + 1):
        path = f"repos/{repo}/pulls/{num}/reviews?per_page={REVIEWS_PAGE}"
        if page > 1:
            path = f"{path}&page={page}"
        if page == 1:
            batch = gh_json("api", path)
        else:
            try:
                batch = gh_json("api", path)
            except subprocess.CalledProcessError as exc:
                print(
                    f"  ERROR: could not read reviews page {page}: "
                    f"{(exc.stderr or '').strip()[:120]}",
                    file=sys.stderr,
                )
                return all_reviews, False, False
        if not isinstance(batch, list):
            print(
                f"  ERROR: unexpected reviews response on page {page}",
                file=sys.stderr,
            )
            return all_reviews, False, False
        all_reviews.extend(batch)
        if len(batch) < REVIEWS_PAGE:
            return all_reviews, True, True
    return all_reviews, False, True


def _is_our_review(r: dict) -> bool:
    return (
        (r.get("user") or {}).get("type") == "Bot"
        and (r.get("body") or "").startswith(APPROVAL_PREFIX)
    )


def revoke(repo: str, num: str, auto_merge_armed: bool) -> bool:
    """Undo a previous run's approval and auto-merge on a PR that is no longer
    eligible. Returns False if anything that should have been undone was not.

    Only disables auto-merge when this action has ever approved the PR (active
    or already dismissed, e.g. via `dismiss_stale_reviews: true`), so it never
    disarms auto-merge enabled by another workflow (such as
    dependabot-auto-merge) or a human.
    """
    reviews, reviews_complete, fetch_ok = _fetch_all_reviews(repo, num)
    ok = fetch_ok
    ours = [r for r in reviews if r.get("state") == "APPROVED" and _is_our_review(r)]
    ever_approved_by_us = any(_is_our_review(r) for r in reviews)
    for r in ours:
        try:
            subprocess.run(
                ["gh", "api", "-X", "PUT",
                 f"repos/{repo}/pulls/{num}/reviews/{r['id']}/dismissals",
                 "-f", "message=auto-merge-churn: a later push made this PR "
                       "ineligible; the earlier auto-approval no longer applies.",
                 "-f", "event=DISMISS"],
                capture_output=True, text=True, check=True)
            print(f"  dismissed auto-approval {r['id']}")
        except subprocess.CalledProcessError as exc:
            print(f"  ERROR: could not dismiss approval {r['id']}: "
                  f"{exc.stderr.strip()[:120]}", file=sys.stderr)
            ok = False
    if auto_merge_armed and (ever_approved_by_us or not reviews_complete):
        if not ever_approved_by_us and not reviews_complete:
            print("  review history incomplete/truncated; disabling auto-merge fail-closed")
        try:
            subprocess.run(
                ["gh", "pr", "merge", num, "--repo", repo, "--disable-auto"],
                capture_output=True, text=True, check=True)
            print("  auto-merge disabled")
        except subprocess.CalledProcessError as exc:
            print(f"  ERROR: could not disable auto-merge: {exc.stderr.strip()[:120]}",
                  file=sys.stderr)
            ok = False
    elif auto_merge_armed:
        print("  auto-merge was armed by another workflow (never approved by "
              "auto-merge-churn); leaving it untouched")
    return ok


def main() -> None:
    repo = os.environ["GH_REPO"]
    num = os.environ["PR_NUMBER"]
    author = os.environ["PR_AUTHOR"]
    run_url = os.environ.get("RUN_URL", "")
    extra = [g.strip() for g in os.environ.get("ALLOWED_GLOBS", "").splitlines() if g.strip()]

    # Cheap checks first, so a PR from an unlisted author costs no API call.
    early = precheck(repo, author)
    if early is not None:
        print(f"auto-merge-churn: NO-OP — {early.reason}")
        return

    # Files and head SHA from ONE read, so the SHA approved is the SHA whose
    # files were evaluated.
    data = gh_json("pr", "view", num, "--repo", repo,
                   "--json", "files,labels,headRefOid,autoMergeRequest")
    files = [f["path"] for f in data.get("files", [])]
    labels = [lbl["name"] for lbl in data.get("labels", [])]
    head_sha = data.get("headRefOid") or ""
    actor = os.environ.get("PR_ACTOR", "")

    pin_why = NOT_EVALUATED
    if is_pin_bump_candidate(author, actor, files):
        pin_why, judged = pin_bump_verdict(lambda path: gh_json("api", path), repo, num)
        if pin_why is None and judged != head_sha:
            pin_why = "the head moved between reads"

    decision = decide(repo, author, files, labels, extra, actor=actor, pin_bump_why=pin_why)
    if decision.eligible and not head_sha:
        decision = Decision(False, "no head commit reported")
    if not decision.eligible:
        print(f"auto-merge-churn: NOT ELIGIBLE — {decision.reason}; revoking any "
              "earlier auto-approval")
        if not revoke(repo, num, bool(data.get("autoMergeRequest"))):
            sys.exit(1)
        return

    print(f"auto-merge-churn: ELIGIBLE ({decision.basis}) — approving #{num} "
          f"@ {head_sha[:12]} in {repo}")

    # Approve (satisfies reviews:1; bot != PR author so it counts). REST rather
    # than `gh pr review`, which cannot name the commit being approved.
    approved = False
    try:
        subprocess.run(
            ["gh", "api", "-X", "POST", f"repos/{repo}/pulls/{num}/reviews",
             "-f", "event=APPROVE", "-f", f"commit_id={head_sha}",
             "-f", f"body={APPROVAL_PREFIX} ({decision.basis}) at {head_sha}. "
                   f"Required checks still gate the merge. Run: {run_url}"],
            capture_output=True, text=True, check=True)
        print("  approved")
        approved = True
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or "").lower()
        if ("already" in err or "can't approve" in err or "cannot approve" in err
                or "can not approve" in err):
            print("  already approved")
            approved = True
        else:
            print(f"  WARNING: approval failed: {exc.stderr.strip()[:120]}", file=sys.stderr)

    # The reusable workflow's own docs promise that a genuine approval failure
    # "fails soft (the PR simply waits for a human)" — i.e. auto-merge must NOT
    # get armed on a PR nobody has actually approved yet. Enabling `--auto`
    # anyway would silently defeat the distinct-4th-identity approval gate: the
    # very next incidental human review approval would fire the merge
    # immediately, with no one realizing auto-merge was already switched on.
    if not approved:
        print("  approval did not succeed; leaving auto-merge OFF so the PR waits "
              "for a human, as documented.", file=sys.stderr)
        return

    if not decision.enable_auto_merge:
        print(f"  suppression file(s) touched ({list(decision.suppression_files)}); leaving "
              "auto-merge OFF so the manual bypass button stays available. Approved only.")
        return

    # Enable native auto-merge — merges only once required checks pass, and
    # only if the head is still the commit evaluated above.
    try:
        subprocess.run(
            ["gh", "pr", "merge", num, "--repo", repo, "--auto", "--squash",
             "--match-head-commit", head_sha],
            capture_output=True, text=True, check=True)
        print("  auto-merge enabled (squash)")
    except subprocess.CalledProcessError as exc:
        print(f"  WARNING: could not enable auto-merge: {exc.stderr.strip()[:120]}; "
              f"PR is approved — Kevin can merge manually", file=sys.stderr)


if __name__ == "__main__":
    main()
