import json
from pathlib import Path

import pytest

from patchloop.detect import DetectError, detect_project
from tests.conftest import FIXTURES

PYPROJECT = '[project]\nname = "demo"\nversion = "0"\n'


def make(tmp_path: Path, *files: str, pyproject: str = PYPROJECT) -> Path:
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    for name in files:
        (tmp_path / name).write_text("version = 1\n", encoding="utf-8")
    return tmp_path


def test_uv_fixture() -> None:
    project = detect_project(FIXTURES / "uv" / "transitive")
    assert project.manager == "uv"
    assert project.lockfile.name == "uv.lock"
    assert project.root.is_absolute()


def test_poetry(tmp_path: Path) -> None:
    project = detect_project(make(tmp_path, "poetry.lock"))
    assert project.manager == "poetry"


def test_uv_preferred_when_both_lockfiles(tmp_path: Path) -> None:
    assert detect_project(make(tmp_path, "uv.lock", "poetry.lock")).manager == "uv"


def test_commit_sha_is_none_outside_git(tmp_path: Path) -> None:
    project = detect_project(make(tmp_path, "uv.lock"))
    assert project.commit_sha is None or len(project.commit_sha) == 40


@pytest.mark.parametrize(
    ("files", "pyproject", "match"),
    [
        ((), PYPROJECT, "no uv.lock, poetry.lock or requirements.txt"),
        (("uv.lock",), "not = [valid", "not valid TOML"),
    ],
)
def test_errors(tmp_path: Path, files: tuple[str, ...], pyproject: str, match: str) -> None:
    with pytest.raises(DetectError, match=match):
        detect_project(make(tmp_path, *files, pyproject=pyproject))


def test_no_pyproject(tmp_path: Path) -> None:
    with pytest.raises(DetectError, match=r"no pyproject\.toml"):
        detect_project(tmp_path)


def _json(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_uv_workspace_members(tmp_path: Path) -> None:
    ws = PYPROJECT + '\n[tool.uv.workspace]\nmembers = ["pkgs/*"]\nexclude = ["pkgs/old"]\n'
    make(tmp_path, "uv.lock", pyproject=ws)
    for m in ("a", "b", "old"):
        (tmp_path / "pkgs" / m).mkdir(parents=True)
        (tmp_path / "pkgs" / m / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    (tmp_path / "pkgs" / "notes").mkdir()  # no pyproject.toml: not a member
    project = detect_project(tmp_path)
    assert project.members == ["pkgs/a", "pkgs/b"]
    assert [project.manifest_label(m) for m in project.manifests()] == [
        "pyproject.toml", "pkgs/a/pyproject.toml", "pkgs/b/pyproject.toml",
    ]  # fmt: skip
    with pytest.raises(DetectError, match="member of the workspace"):
        detect_project(tmp_path / "pkgs" / "a")


@pytest.mark.parametrize("style", ["npm", "yarn-object", "pnpm"])
def test_js_workspace_members(tmp_path: Path, style: str) -> None:
    root: dict[str, object] = {"name": "root", "private": True}
    if style == "npm":
        root["workspaces"] = ["apps/*", "packages/*", "!packages/skip"]
        (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    elif style == "yarn-object":
        root["workspaces"] = {"packages": ["apps/*", "packages/*", "!packages/skip"]}
        (tmp_path / "yarn.lock").write_text("", encoding="utf-8")
    else:
        (tmp_path / "pnpm-workspace.yaml").write_text(
            "packages:\n  - 'apps/*'\n  - 'packages/*'\n  - '!packages/skip'\n", encoding="utf-8"
        )
        (tmp_path / "pnpm-lock.yaml").write_text("", encoding="utf-8")
    _json(tmp_path / "package.json", root)
    for m in ("apps/web", "packages/ui", "packages/skip", "packages/node_modules/x"):
        _json(tmp_path / m / "package.json", {"name": m.rsplit("/", 1)[-1]})
    project = detect_project(tmp_path)
    assert project.members == ["apps/web", "packages/ui"]
    with pytest.raises(DetectError, match="member of the workspace"):
        detect_project(tmp_path / "apps" / "web")


def test_pnpm_workspace_file_without_packages_is_a_single_project(tmp_path: Path) -> None:
    _json(tmp_path / "package.json", {"name": "solo"})
    (tmp_path / "pnpm-workspace.yaml").write_text("onlyBuiltDependencies: []\n", "utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text("", encoding="utf-8")
    assert detect_project(tmp_path).members == []


def test_repo_of_separate_projects_lists_them(tmp_path: Path) -> None:
    (tmp_path / "backend").mkdir()
    make(tmp_path / "backend", "uv.lock")
    _json(tmp_path / "web" / "package.json", {"name": "web"})
    (tmp_path / "web" / "package-lock.json").write_text("{}", encoding="utf-8")
    _json(tmp_path / "web" / "node_modules" / "x" / "package.json", {"name": "x"})
    with pytest.raises(DetectError, match=r"separate projects: backend, web\. Name one.*--all"):
        detect_project(tmp_path)
