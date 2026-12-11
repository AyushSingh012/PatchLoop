"""Running tools the same way on macOS, Linux and Windows."""

import stat
from pathlib import Path

import pytest

from patchloop import proc
from patchloop.files import remove_tree


def test_commands_run_unchanged_outside_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(proc, "WINDOWS", False)
    assert proc.resolve(["npm", "install"]) == ["npm", "install"]


def test_windows_finds_the_tool_on_the_commands_own_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(proc, "WINDOWS", True)
    venv = tmp_path / "venv-bin"
    venv.mkdir()
    (venv / "npm.cmd").write_text("")
    monkeypatch.setenv("PATHEXT", ".EXE;.CMD")
    assert proc.resolve(["npm", "ci"], {"PATH": str(venv)}) == [str(venv / "npm.cmd"), "ci"]
    with pytest.raises(proc.ToolNotFoundError):
        proc.resolve(["pnpm", "install"], {"PATH": str(venv)})


def test_windows_never_runs_a_tool_planted_in_the_current_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Windows looks in the current folder first; a repo could plant osv-scanner.exe."""
    repo, tools = tmp_path / "repo", tmp_path / "tools"
    repo.mkdir()
    tools.mkdir()
    (repo / "osv-scanner.exe").write_text("")
    (tools / "osv-scanner.exe").write_text("")
    monkeypatch.chdir(repo)
    found = proc.find_on_path("osv-scanner", str(tools), pathext=".EXE;.CMD")
    assert found == str(tools / "osv-scanner.exe")
    assert proc.find_on_path("osv-scanner", "", pathext=".EXE") is None
    assert proc.find_on_path("osv-scanner.exe", str(tools), pathext=".EXE") == found


def test_an_unsafe_batch_argument_fails_the_command_instead_of_crashing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(proc, "WINDOWS", True)
    monkeypatch.setattr(
        proc, "resolve", lambda cmd, env=None: [str(tmp_path / "npm.cmd"), *cmd[1:]]
    )
    result = proc.run(["npm", "test", "--", "50%"])
    assert not result.ok and "refusing to pass '50%' to npm" in result.stderr


def test_batch_files_get_every_argument_quoted() -> None:
    line = proc.batch_command_line(
        [r"C:\Program Files\nodejs\npm.cmd", "set", "lodash@npm:^4.17.0", "a&b|c", "dir\\"],
        comspec=r"C:\Windows\system32\cmd.exe",
    )
    assert line == (
        r'"C:\Windows\system32\cmd.exe" /d /e:ON /v:OFF /c '
        r'""C:\Program Files\nodejs\npm.cmd" "set" "lodash@npm:^4.17.0" "a&b|c" "dir\\""'
    )


@pytest.mark.parametrize("arg", ['x"y', "%PATH%", "a\nb"])
def test_batch_files_refuse_what_cmd_would_still_read(arg: str) -> None:
    with pytest.raises(proc.UnsafeArgumentError):
        proc.batch_command_line([r"C:\nodejs\npm.cmd", "test", arg])


def test_configured_commands_keep_windows_backslashes(monkeypatch: pytest.MonkeyPatch) -> None:
    command = r'python -m pytest tests\unit -k "not slow" #1'
    monkeypatch.setattr(proc, "WINDOWS", True)
    assert proc.split_command(command) == [
        "python", "-m", "pytest", r"tests\unit", "-k", "not slow", "#1",
    ]  # fmt: skip
    monkeypatch.setattr(proc, "WINDOWS", False)
    assert proc.split_command(command) == [
        "python", "-m", "pytest", "testsunit", "-k", "not slow", "#1",
    ]  # fmt: skip


def test_remove_tree_deletes_read_only_files(tmp_path: Path) -> None:
    folder = tmp_path / "wt" / ".git" / "objects"
    folder.mkdir(parents=True)
    obj = folder / "ab12"
    obj.write_bytes(b"x")
    obj.chmod(stat.S_IREAD)
    remove_tree(tmp_path / "wt")
    assert not (tmp_path / "wt").exists()
    remove_tree(tmp_path / "missing")  # nothing to delete is fine
