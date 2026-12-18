"""The keyless adversarial review reusable picks a Foundry account by name, default rolliq.

Runs the real "Choose the Foundry account" step out of the workflow file, so a caller that
passes nothing is shown to reach the review action with `rolliq`, as before the choice.
"""
import os
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / "workflows" / "adversarial-review-foundry-reusable.yml"
JOBS = ["claude", "openai"]


def _doc():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _run(step, account, tmp_path):
    out = tmp_path / "out"
    out.write_text("", encoding="utf-8")
    rc = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, timeout=30,
                        env={"PATH": os.environ["PATH"], "ACCOUNT": account, "GITHUB_OUTPUT": str(out)}).returncode
    return rc, out.read_text(encoding="utf-8").strip()


@pytest.mark.parametrize("job", JOBS)
def test_caller_passing_nothing_still_gets_rolliq(job, tmp_path):
    doc = _doc()
    spec = doc[True]["workflow_call"]["inputs"]["foundry-account"]  # YAML 1.1 reads `on` as True
    assert spec["required"] is False
    steps = doc["jobs"][job]["steps"]
    assert steps[0]["env"] == {"ACCOUNT": "${{ inputs.foundry-account }}"}
    assert _run(steps[0], spec["default"], tmp_path) == (0, "account=rolliq")


@pytest.mark.parametrize("job", JOBS)
@pytest.mark.parametrize("bad", ["", "Cashbucket", "evil.example.com", "rolliq\nx"])
def test_unknown_account_stops_before_sign_in(job, bad, tmp_path):
    steps = _doc()["jobs"][job]["steps"]
    assert steps[0]["id"] == "foundry" and steps[1]["name"] == "Azure login (OIDC)"
    rc, out = _run(steps[0], bad, tmp_path)
    assert rc != 0 and out == ""


@pytest.mark.parametrize("job", JOBS)
def test_choice_reaches_the_review_action(job, tmp_path):
    steps = _doc()["jobs"][job]["steps"]
    assert _run(steps[0], "cashbucket", tmp_path) == (0, "account=cashbucket")
    review = next(s for s in steps if s.get("id") == "review")
    assert review["with"]["foundry-account"] == "${{ steps.foundry.outputs.account }}"
    assert review["uses"].split("@")[1].startswith("c22b5c67")
