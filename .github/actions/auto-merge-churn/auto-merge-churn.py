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
    workflow files, whose every changed line is an `uses: infra-commons/...@<sha>`
    40-hex SHA move (same path; only ref + version comment differ; no major) — see
    `pin_bump_reason()`. An unreadable diff fails closed.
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


DEPENDABOT = "dependabot[bot]"
WORKFLOWS = ".github/workflows/"
NOT_EVALUATED = "not evaluated"

# The same rule daily-health-check and dependabot-auto-merge apply (infra-commons/meta#2014).
# Kept as a copy, not a shared module, because each composite is released on its own
# pin; dependabot-auto-merge/test_pin_bump.py holds the copies in parity. Owner is the
# literal `infra-commons/` and both refs must be full commit SHAs (no tag, no branch).
_IC_USES_RE = re.compile(
    r"^(?P<lead> *(?:- +)?uses: +)(?P<path>infra-commons/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)"
    r"@(?P<ref>[0-9a-f]{40})(?P<tail> +#[ A-Za-z0-9._/()@:#+=,-]*)? *$")
_COMMENT_VER_RE = re.compile(r"v(\d+)(?:\.\d+)*\)? *$")
# Printable ASCII, tab and "\n" only. Any other line break would let text sit
# inside what this parser reads as one line (infra-commons/security#223 review).
_PATCH_CHARS_RE = re.compile(r"[\t\n\x20-\x7e]*")
_HUNK_RE = re.compile(r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
FILES_PAGE = 100


def _comment_major(tail):
    m = _COMMENT_VER_RE.search(tail or "")
    return int(m.group(1)) if m else None


def patch_is_uses_only(patch: str):
    """None if every changed line of one file's patch is an infra-commons `uses:`
    SHA move, else why not. Splits on "\\n" only. A run of k removed lines must be
    followed directly by k added lines, paired in order, so each pair is one
    position in the file; within a pair only the ref and its comment may differ."""
    if not _PATCH_CHARS_RE.fullmatch(patch):
        return "the patch has a control or non-ASCII character"
    pairs, rem, add, hunks = [], [], [], 0
    for line in patch.split("\n") + [" "]:  # the sentinel flushes the last run
        if not hunks and not line.startswith("@@"):
            return "the patch does not start with a hunk header"
        if line.startswith("\\"):
            continue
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
    """None when the PR's diff (the REST `pulls/{n}/files` list) is workflow-only
    infra-commons ref moves, else why not. `api_files is None` = unreadable."""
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


def is_pin_bump_candidate(author: str, actor: str, files) -> bool:
    """Worth reading the diff for: Dependabot opened AND triggered it, workflows only."""
    files = list(files)
    return (author == DEPENDABOT and actor == DEPENDABOT and bool(files)
            and all(f.startswith(WORKFLOWS) for f in files))


def decide(repo: str, author: str, files, labels, extra_globs=(), *, actor: str = "",
           pin_bump_why=NOT_EVALUATED) -> Decision:
    """Pure eligibility decision. No environment, no network, no side effects.

    `pin_bump_why` is `pin_bump_reason()` of the PR's diff, read by the caller only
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


def read_api_files(repo: str, num: str):
    """The PR's REST file list (with patches), or None if it could not be read."""
    try:
        return gh_json("api", f"repos/{repo}/pulls/{num}/files?per_page={FILES_PAGE}")
    except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"  could not read the diff: {exc}", file=sys.stderr)
        return None


# Every approval this action posts starts with this, which is how a later run
# recognises its own approvals to dismiss. A forged body only gets a review
# dismissed, which can make a PR stricter but never looser.
APPROVAL_PREFIX = "Auto-approved by auto-merge-churn"


def revoke(repo: str, num: str, auto_merge_armed: bool) -> bool:
    """Undo a previous run's approval and auto-merge on a PR that is no longer
    eligible. Returns False if anything that should have been undone was not.
    """
    ok = True
    reviews = gh_json("api", f"repos/{repo}/pulls/{num}/reviews?per_page=100")
    ours = [
        r for r in reviews
        if r.get("state") == "APPROVED"
        and (r.get("user") or {}).get("type") == "Bot"
        and (r.get("body") or "").startswith(APPROVAL_PREFIX)
    ]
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
    if auto_merge_armed:
        try:
            subprocess.run(
                ["gh", "pr", "merge", num, "--repo", repo, "--disable-auto"],
                capture_output=True, text=True, check=True)
            print("  auto-merge disabled")
        except subprocess.CalledProcessError as exc:
            print(f"  ERROR: could not disable auto-merge: {exc.stderr.strip()[:120]}",
                  file=sys.stderr)
            ok = False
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
        pin_why = pin_bump_reason(read_api_files(repo, num))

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
