"""Bind dast-scan-reusable.yml's health check to its `health_path` input.

An input that never reaches the step that uses it reads exactly like one that
works (security#209), and nothing but the workflow file crosses that boundary.
So these tests load the YAML, check the wiring, then run the health step's own
`run:` script under bash with a stub `curl` to prove what URL it actually hits.

The default must stay byte-for-byte what callers ran before the input existed:
`$TARGET_URL/health`.
"""
import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOW = _ROOT / ".github/workflows/dast-scan-reusable.yml"
_TARGET = "https://staging.example.rolliq.com"


def _load():
    return yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))


def _inputs():
    # PyYAML reads the bare `on:` key as boolean True.
    doc = _load()
    return (doc.get("on") or doc[True])["workflow_call"]["inputs"]


def _health_step():
    for step in _load()["jobs"]["nuclei"]["steps"]:
        if step.get("name") == "Health-check target before scanning":
            return step
    raise AssertionError("the reusable has no health-check step")


def test_health_path_is_optional_and_defaults_to_the_old_path():
    spec = _inputs()["health_path"]
    assert spec["type"] == "string"
    assert spec.get("required") is False
    assert spec["default"] == "/health"


def test_health_path_reaches_the_step_through_env_not_interpolation():
    step = _health_step()
    assert step["env"]["HEALTH_PATH"] == "${{ inputs.health_path }}"
    assert "${{" not in step["run"], "never splice an expression into run:"


def _run(tmp_path, health_path, status="200"):
    """Run the health step's script with a stub curl that logs its URL arg."""
    log = tmp_path / "curl.log"
    stub = tmp_path / "bin" / "curl"
    stub.parent.mkdir()
    stub.write_text(
        '#!/usr/bin/env bash\n'
        'printf "%s\\n" "${@: -1}" >> "$CURL_LOG"\n'
        'printf "%s" "$STUB_STATUS"\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    env = {
        "PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}",
        "CURL_LOG": str(log),
        "STUB_STATUS": status,
        "TARGET_URL": _TARGET,
        "HEALTH_PATH": health_path,
    }
    proc = subprocess.run(
        ["bash", "-e", "-c", _health_step()["run"]],
        env=env, capture_output=True, text=True,
    )
    urls = log.read_text().splitlines() if log.exists() else []
    return proc, urls


def test_default_hits_exactly_the_url_it_always_did(tmp_path):
    proc, urls = _run(tmp_path, _inputs()["health_path"]["default"])
    assert proc.returncode == 0, proc.stderr
    assert urls == [f"{_TARGET}/health"]


@pytest.mark.parametrize("path", ["/healthz", "/", "/api/dashboard"])
def test_a_custom_path_is_the_one_checked(tmp_path, path):
    proc, urls = _run(tmp_path, path)
    assert proc.returncode == 0, proc.stderr
    assert urls == [f"{_TARGET}{path}"]


def test_a_non_200_answer_still_aborts_the_scan(tmp_path):
    proc, urls = _run(tmp_path, "/healthz", status="503")
    assert proc.returncode != 0
    assert urls == [f"{_TARGET}/healthz"]
    assert "/healthz returned HTTP 503" in proc.stderr


@pytest.mark.parametrize(
    "path",
    ["", "healthz", "@evil.example/health", "/x?y=1", "/a b", "/a\nb", "/a#b"],
)
def test_a_malformed_path_fails_before_any_request(tmp_path, path):
    # The negative control: these must never reach curl, so a validator that
    # silently accepted everything would fail here rather than pass above.
    proc, urls = _run(tmp_path, path)
    assert proc.returncode != 0
    assert urls == []
    assert "health_path must start with /" in proc.stderr
