import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from patchloop.cli import app
from patchloop.schedule import ScheduleError, check_cron, cron_for, describe, workflow_text


@pytest.mark.parametrize(
    ("every", "day", "at", "cron", "words"),
    [
        ("week", "mon", "06:00", "0 6 * * 1", "every Monday at 06:00 UTC"),
        ("week", "Friday", "7:30", "30 7 * * 5", "every Friday at 07:30 UTC"),
        ("day", "mon", "23:59", "59 23 * * *", "every day at 23:59 UTC"),
        ("month", "mon", "00:05", "5 0 1 * *", "on the 1st of every month at 00:05 UTC"),
    ],
)
def test_cron_for(every: str, day: str, at: str, cron: str, words: str) -> None:
    assert cron_for(every, day, at) == cron
    assert describe(cron) == words


@pytest.mark.parametrize(
    ("every", "day", "at"), [("week", "funday", "06:00"), ("hour", "mon", "06:00"),
                             ("day", "mon", "25:00"), ("day", "mon", "6pm")],
)  # fmt: skip
def test_bad_schedules_are_refused(every: str, day: str, at: str) -> None:
    with pytest.raises(ScheduleError):
        cron_for(every, day, at)


def test_cron_lines() -> None:
    assert check_cron(" 0  6 * * 1-5 ") == "0 6 * * 1-5"
    with pytest.raises(ScheduleError):
        check_cron("0 6 * *")
    with pytest.raises(ScheduleError):
        check_cron("0 6 * * mon; rm -rf /")


def test_workflow_is_valid_yaml_with_the_action() -> None:
    doc = yaml.safe_load(workflow_text("0 6 * * 1", "apps/web", "medium"))
    triggers = doc[True]  # PyYAML (YAML 1.1) reads the key `on` as True; GitHub does not
    assert triggers["schedule"] == [{"cron": "0 6 * * 1"}] and "workflow_dispatch" in triggers
    assert doc["permissions"] == {"contents": "write", "pull-requests": "write"}
    action = doc["jobs"]["fix"]["steps"][1]
    assert action["uses"] == "AyushSingh012/PatchLoop@v0"
    assert action["with"] == {
        "command": "${{ inputs.command || 'fix' }}",
        "min-severity": "${{ inputs.severity || 'MEDIUM' }}",  # scheduled runs: MEDIUM
        "packages": "${{ inputs.packages }}",  # empty on schedule: every vulnerable package
        "path": "apps/web",
    }
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert inputs["command"] == {
        "description": "fix: upgrade, test and open or update one PR. scan: only report.",
        "type": "choice",
        "options": ["fix", "scan"],
        "default": "fix",
    }
    assert inputs["severity"]["options"] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert inputs["severity"]["default"] == "MEDIUM"
    assert inputs["packages"] == {
        "description": "fix only these packages (comma-separated), at any severity; empty: all",
        "type": "string",
        "default": "",
    }
    assert doc["concurrency"] == {"group": "${{ github.workflow }}", "cancel-in-progress": False}


def test_default_severity_is_left_to_the_project_on_schedule() -> None:
    action = yaml.safe_load(workflow_text("0 6 * * 1"))["jobs"]["fix"]["steps"][1]
    # No --min-severity: a scheduled run passes nothing (patchloop.yml, else HIGH); a run
    # started by hand passes the chosen one, HIGH (critical and high) by default.
    assert action["with"]["min-severity"] == "${{ inputs.severity }}"
    doc = yaml.safe_load(workflow_text("0 6 * * 1"))
    assert doc[True]["workflow_dispatch"]["inputs"]["severity"]["default"] == "HIGH"


def test_manual_only_has_no_schedule() -> None:
    text = workflow_text(None, results_url="https://dash.example/api/results")
    doc = yaml.safe_load(text)
    assert "schedule" not in doc[True] and "workflow_dispatch" in doc[True]
    assert "patchloop schedule --manual" in text and "id-token: write" in text


def _repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    (tmp_path / "web").mkdir()
    return tmp_path


def test_cli_writes_the_workflow_and_refuses_to_overwrite(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    runner = CliRunner()
    first = runner.invoke(app, ["schedule", str(repo / "web"), "--every", "day", "--at", "05:00"])
    assert first.exit_code == 0, first.output
    workflow = repo / ".github" / "workflows" / "patchloop-web.yml"
    assert '- cron: "0 5 * * *"' in workflow.read_text("utf-8")
    assert "every day at 05:00 UTC" in first.output and "git add" in first.output
    again = runner.invoke(app, ["schedule", str(repo / "web")])
    assert again.exit_code == 2 and "--force" in again.output
    forced = runner.invoke(app, ["schedule", str(repo / "web"), "--cron", "0 4 * * 2", "--force"])
    assert forced.exit_code == 0 and '"0 4 * * 2"' in workflow.read_text("utf-8")


def test_cli_manual(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    runner = CliRunner()
    done = runner.invoke(app, ["schedule", str(repo), "--manual"])
    assert done.exit_code == 0, done.output
    assert "only when started by hand" in done.output
    text = (repo / ".github" / "workflows" / "patchloop.yml").read_text("utf-8")
    assert "cron" not in text
    both = runner.invoke(app, ["schedule", str(repo), "--manual", "--cron", "0 6 * * 1", "--force"])
    assert both.exit_code == 2 and "don't go together" in both.output


def test_cli_root_project_and_bad_severity(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["schedule", str(repo)]).exit_code == 0
    assert (repo / ".github" / "workflows" / "patchloop.yml").is_file()
    bad = runner.invoke(app, ["schedule", str(repo), "--min-severity", "urgent", "--force"])
    assert bad.exit_code == 2
