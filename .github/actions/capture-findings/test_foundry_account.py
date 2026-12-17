"""The keyless reusables pick a Foundry account by name, and default to Rolliq's.

Runs the real "Choose the Foundry account" step out of each workflow file, so existing
callers (which pass nothing) are shown to get the same endpoint as before the choice.
"""
import os
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / "workflows"
FILES = ["capture-findings-foundry-reusable.yml"]
ROLLIQ = "https://rolliq-foundry-claude.services.ai.azure.com/anthropic"
CASHBUCKET = "https://cashbucket-foundry-claude.services.ai.azure.com/anthropic"


def _load(name):
    doc = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    inputs = doc[True]["workflow_call"]["inputs"]  # YAML 1.1 reads the key `on` as True
    steps = next(j["steps"] for j in doc["jobs"].values()
                 if any(s.get("id") == "foundry" for s in j.get("steps", [])))
    return inputs, steps


def _choose(steps, account, tmp_path):
    step = next(s for s in steps if s.get("id") == "foundry")
    assert step["env"] == {"ACCOUNT": "${{ inputs.foundry_account }}"}
    out = tmp_path / "out"
    out.touch()
    rc = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, timeout=30,
                        env={"PATH": os.environ["PATH"], "ACCOUNT": account, "GITHUB_OUTPUT": str(out)}).returncode
    return rc, out.read_text(encoding="utf-8").strip()


@pytest.mark.parametrize("name", FILES)
def test_caller_passing_nothing_still_gets_rolliq(name, tmp_path):
    inputs, steps = _load(name)
    assert inputs["foundry_account"]["required"] is False
    assert _choose(steps, inputs["foundry_account"]["default"], tmp_path) == (0, f"base_url={ROLLIQ}")


@pytest.mark.parametrize("name", FILES)
def test_cashbucket_gets_its_own_account(name, tmp_path):
    assert _choose(_load(name)[1], "cashbucket", tmp_path) == (0, f"base_url={CASHBUCKET}")


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("bad", ["", "Cashbucket", "evil.example.com/#", "rolliq\nx"])
def test_unknown_account_stops_before_sign_in(name, bad, tmp_path):
    steps = _load(name)[1]
    rc, out = _choose(steps, bad, tmp_path)
    assert rc != 0 and out == ""
    ids = [s.get("id") for s in steps]
    assert ids.index("foundry") < ids.index("foundry_token")


@pytest.mark.parametrize("name", FILES)
def test_chosen_endpoint_reaches_the_reviewer(name):
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    assert "${{ steps.foundry.outputs.base_url }}" in text
    assert ROLLIQ not in text, "an endpoint is still hard-coded"
