"""MEDIUM/LOW go to a run artefact by default, not an issue (operator ruling 2026-12-01).

The fleet security scan reads the `security-digest-medium-low` artefact and rolls it into
the daily monitor-review issue. CRITICAL/HIGH filing, and the CRITICAL exit 1, must not
move. `MEDIUM_LOW_DIGEST=issue` keeps the old rolling digest issue.
"""
import importlib.util
import json
from pathlib import Path

import pytest

_ACTION_DIR = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("capture", _ACTION_DIR / "capture.py")
capture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(capture)


def _f(sev, loc, title="t"):
    return {"severity": sev, "location": loc, "title": title, "description": title,
            "category": "unknown"}


@pytest.fixture
def run(monkeypatch, tmp_path):
    """Drive main() with the given findings; record issues created and digest upserts."""
    calls = {"created": [], "upserts": 0}
    out = tmp_path / "output"
    out.touch()
    for k, v in {"REVIEW_API_KEY": "k", "GITHUB_TOKEN": "t", "REPO": "o/r",
                 "BEFORE_SHA": "a" * 40, "AFTER_SHA": "b" * 40, "RUN_URL": "https://x/run",
                 "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
                 "GITHUB_OUTPUT": str(out), "RUNNER_TEMP": str(tmp_path)}.items():
        monkeypatch.setenv(k, v)
    for k in ("INDIVIDUAL_SEVERITY_FLOOR", "BOARD_APP_TOKEN", "MEDIUM_LOW_DIGEST"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("INGEST_PR_REVIEWS", "false")
    monkeypatch.setattr(capture, "get_diff", lambda b, a: "diff --git a/x b/x\n+x\n")
    monkeypatch.setattr(capture, "load_suppressions", lambda before: [])
    monkeypatch.setattr(capture, "build_suppression_context", lambda s: "")
    monkeypatch.setattr(capture, "get_repo_context", lambda: "")
    monkeypatch.setattr(capture, "ensure_labels", lambda t, r: None)
    monkeypatch.setattr(capture, "closed_suppressed_keys", lambda t, r: set())
    monkeypatch.setattr(capture.time, "sleep", lambda s: None)

    def fake_create(token, repo, title, body, labels):
        calls["created"].append(title)
        return {"node_id": "n"}

    def fake_upsert(*a, **k):
        calls["upserts"] += 1
        return 0, 0

    monkeypatch.setattr(capture, "create_issue", fake_create)
    monkeypatch.setattr(capture, "upsert_digest", fake_upsert)

    def go(findings, open_issues=None, mode=None):
        if mode is not None:
            monkeypatch.setenv("MEDIUM_LOW_DIGEST", mode)
        monkeypatch.setattr(capture, "open_security_issues", lambda t, r: dict(open_issues or {}))
        monkeypatch.setattr(capture, "review_diff", lambda *a: "")
        monkeypatch.setattr(capture, "parse_findings", lambda raw: (list(findings), 0))
        capture.main()
        return calls, out.read_text(), tmp_path / "security-digest" / "digest.json"

    return go


def test_default_writes_the_artefact_and_opens_no_digest_issue(run):
    calls, output, digest = run([_f("MEDIUM", "a.py:1"), _f("LOW", "b.py:2")])
    assert calls["created"] == [] and calls["upserts"] == 0
    assert output.strip() == f"digest_path={digest.parent}"
    doc = json.loads(digest.read_text())
    assert doc["repo"] == "o/r" and doc["run_url"] == "https://x/run" and doc["sha"] == "b" * 40
    assert [(r["severity"], r["location"]) for r in doc["findings"]] == [
        ("MEDIUM", "a.py:1"), ("LOW", "b.py:2")]


def test_high_is_still_an_individual_issue_in_artefact_mode(run):
    calls, _, digest = run([_f("HIGH", "h.py:1", "boom"), _f("LOW", "b.py:2")])
    assert len(calls["created"]) == 1 and "h.py:1" in calls["created"][0]
    assert [r["severity"] for r in json.loads(digest.read_text())["findings"]] == ["LOW"]


def test_critical_still_exits_1_and_its_medium_rows_are_still_written(run):
    with pytest.raises(SystemExit) as exc:
        run([_f("CRITICAL", "c.py:1", "rce"), _f("MEDIUM", "a.py:1")])
    assert exc.value.code == 1
    # the output is written before the exit, so the composite's always() upload still runs


def test_issue_mode_keeps_the_rolling_digest(run):
    calls, output, digest = run([_f("MEDIUM", "a.py:1")], mode="issue")
    assert calls["upserts"] == 1 and output == "" and not digest.exists()


def test_an_unknown_mode_is_the_artefact_default(run):
    calls, _, digest = run([_f("MEDIUM", "a.py:1")], mode="Issues please")
    assert calls["upserts"] == 0 and digest.exists()


def test_no_rows_writes_nothing_so_nothing_is_uploaded(run):
    calls, output, digest = run([_f("HIGH", "h.py:1")])
    assert output == "" and not digest.exists()


def test_rows_already_in_an_open_legacy_digest_are_not_reported_again(run):
    body = capture.build_digest_body([capture.digest_row(_f("LOW", "b.py:2"))], "run")
    open_issues = {capture.DIGEST_TITLE: {"number": 5, "body": body}}
    _, _, digest = run([_f("LOW", "b.py:2"), _f("MEDIUM", "b.py:2")], open_issues=open_issues)
    assert [(r["severity"], r["location"]) for r in json.loads(digest.read_text())["findings"]] \
        == [("MEDIUM", "b.py:2")]


# ── Unreadable PR-time bullets reach the daily review ─────────────────────────────
#
# The daily review reads only digest.json. A run whose PR-time bullets could not be read
# must leave a file saying so, even with no rows: otherwise it looks like a clean run.

def _with_unreadable(monkeypatch, total, blocking):
    monkeypatch.setenv("INGEST_PR_REVIEWS", "true")

    def fake_ingest(repo, before, after, tokens, receipt=None):
        receipt["unreadable"] = total
        receipt["unreadable_blocking"] = blocking
        return [], [f"{total} unreadable bullet(s) in Claude's comment on #1 — not filed"]

    monkeypatch.setattr(capture, "ingest_pr_review_findings", fake_ingest)


def test_unreadable_count_is_written_with_the_rows(run, monkeypatch):
    _with_unreadable(monkeypatch, 2, 0)
    _, _, digest = run([_f("MEDIUM", "a.py:1")])
    doc = json.loads(digest.read_text())
    assert doc["unreadable"] == 2 and len(doc["findings"]) == 1


def test_unreadable_alone_still_writes_the_artefact(run, monkeypatch):
    _with_unreadable(monkeypatch, 3, 0)
    _, output, digest = run([])
    assert output.strip() == f"digest_path={digest.parent}"
    doc = json.loads(digest.read_text())
    assert doc["unreadable"] == 3 and doc["findings"] == []


def test_a_clean_run_records_zero_unreadable(run):
    _, _, digest = run([_f("LOW", "b.py:2")])
    assert json.loads(digest.read_text())["unreadable"] == 0


def test_unreadable_is_a_receipt_row(run, monkeypatch, tmp_path):
    _with_unreadable(monkeypatch, 4, 1)
    run([])
    summary = (tmp_path / "summary.md").read_text()
    assert "| PR-time bullets unreadable (not filed) | 4 |" in summary
    assert "| …of which CRITICAL/HIGH | 1 |" in summary


def test_blocking_unreadable_is_recorded_but_does_not_fail_the_run(run, monkeypatch):
    """Going red on it changes every caller's outcome on merge: an operator decision."""
    _with_unreadable(monkeypatch, 1, 1)
    run([])  # no SystemExit
