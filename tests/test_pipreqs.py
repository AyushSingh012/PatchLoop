"""requirements.txt projects: reading, resolving output, and editing lines."""

from pathlib import Path

import pytest

from patchloop import pipreqs
from patchloop.detect import detect_project
from patchloop.hints import hint_for

COMPILED = """certifi==2026.11.20
    # via requests
flask==2.2.2
    # via -r requirements.txt
markupsafe==3.0.4
    # via
    #   jinja2
    #   werkzeug
requests==2.31.0
    # via -r requirements.txt
urllib3==2.8.0
    # via requests
"""


def test_parse_compiled_reads_versions_and_parents() -> None:
    r = pipreqs.parse_compiled(COMPILED)
    assert r.versions["urllib3"] == "2.8.0" and r.versions["flask"] == "2.2.2"
    assert r.parents["markupsafe"] == {"jinja2", "werkzeug"}
    assert r.parents["urllib3"] == {"requests"}
    assert "flask" not in r.parents  # "-r requirements.txt" is not a package


@pytest.mark.parametrize(
    ("line", "target", "expected"),
    [
        ("requests==2.31.0", "2.32.4", "requests==2.32.4"),
        ("requests >= 2.25, < 2.32  # http", "2.32.4", "requests >=2.32.4,<2.33  # http"),
        ("urllib3", "2.5.0", "urllib3>=2.5.0"),
        ("urllib3<3", "2.5.0", "urllib3>=2.5.0,<3"),
        (
            "Django[bcrypt]==4.0 ; python_version>='3.8'",
            "4.2.16",
            "Django[bcrypt]==4.2.16 ; python_version>='3.8'",
        ),
    ],
)
def test_raise_keeps_the_line_style(line: str, target: str, expected: str) -> None:
    path = Path("requirements.txt")
    name = line.split("[")[0].split("=")[0].split("<")[0].split(">")[0].split()[0]
    texts, changes = pipreqs.raise_in_files({path: line + "\n"}, name, target)
    assert texts[path] == expected + "\n"
    assert changes == [("requirements.txt", line, expected)]


def test_comments_urls_and_options_are_left_alone() -> None:
    text = "# pinned for prod\n-r base.txt\n-e ./lib\nmylib @ https://x/y.whl\nflask==2.2.2\n"
    path = Path("requirements.txt")
    texts, changes = pipreqs.raise_in_files({path: text}, "mylib", "9.9")
    assert texts[path] == text and changes == []


def test_floors_for_unlisted_packages_go_in_one_block() -> None:
    once = pipreqs.with_floors("flask==2.2.2\n", {"Jinja2": "3.1.6"})
    twice = pipreqs.with_floors(once, {"werkzeug": "3.0.6", "jinja2": "3.1.7"})
    assert twice.count(pipreqs.FLOOR_HEADER) == 1
    assert twice.endswith(f"{pipreqs.FLOOR_HEADER}\njinja2>=3.1.7\nwerkzeug>=3.0.6\n")
    assert pipreqs.allows(twice, "jinja2", "3.1.7") and not pipreqs.allows(twice, "jinja2", "3.1.6")


def test_files_follow_includes_inside_the_project(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("-r base.txt\n-c ../outside.txt\nflask\n")
    (tmp_path / "base.txt").write_text("-c constraints.txt\nrequests\n")
    (tmp_path / "constraints.txt").write_text("urllib3==2.2.1\n")
    (tmp_path.parent / "outside.txt").write_text("x==1\n")
    names = [p.name for p in pipreqs.files(tmp_path)]
    assert names == ["requirements.txt", "base.txt", "constraints.txt"]
    assert pipreqs.names(pipreqs.files(tmp_path)) == {"flask", "requests", "urllib3"}
    (tmp_path / "requirements-dev.txt").write_text("pytest\n")
    assert [p.name for p in pipreqs.dev_files(tmp_path)] == ["requirements-dev.txt"]


def test_url_lines_are_not_from_the_index(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("mylib @ https://x/y.whl\nflask==2.2.2\n")
    assert pipreqs.not_from_index([tmp_path / "requirements.txt"]) == {"mylib"}


def test_installed_ok() -> None:
    r = pipreqs.parse_compiled("urllib3==2.8.0\n")
    assert pipreqs.installed_ok(r, "urllib3", "2.2.2", "2.2.1")
    assert not pipreqs.installed_ok(r, "urllib3", "2.9.0", "2.2.1")
    assert not pipreqs.installed_ok(r, "requests", "2.32.4", "2.31.0")


def test_detection_prefers_lockfiles_then_requirements(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask\n")
    assert detect_project(tmp_path).manager == "pip"
    (tmp_path / "package.json").write_text("{}")  # a frontend without its own lockfile
    assert detect_project(tmp_path).manager == "pip"
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "0"\n')
    (tmp_path / "uv.lock").write_text("version = 1\n")
    assert detect_project(tmp_path).manager == "uv"


def test_resolve_errors_get_their_own_hint() -> None:
    hint = hint_for(pipreqs.ResolveError("No solution found"))
    assert hint is not None and "uv pip compile" in hint


def test_fixer_adds_a_floor_for_an_unlisted_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from patchloop.fixers.base import LockError
    from patchloop.fixers.pip_fix import PipFixer
    from patchloop.lockgraph import LockGraph
    from patchloop.models import Upgrade

    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.33.0\n")
    seen: list[str] = []

    def fake_resolve(project_dir: Path, paths: list[Path], env: object = None) -> pipreqs.Resolved:
        text = req.read_text()
        seen.append(text)
        version = "2.6.0" if "urllib3>=2.6.0" in text else "2.2.1"
        return pipreqs.parse_compiled(f"requests==2.33.0\nurllib3=={version}\n")

    monkeypatch.setattr(pipreqs, "resolve", fake_resolve)
    graph = LockGraph(root="app", direct={"requests"}, edges={"requests": {"urllib3"}})
    fixer = PipFixer(tmp_path, graph, {})
    up = Upgrade(package="urllib3", from_version="2.2.1", to_version="2.6.0",
                 method="lock-upgrade", finding_keys=[])  # fmt: skip
    fixer.apply([up])
    assert req.read_text().endswith(f"{pipreqs.FLOOR_HEADER}\nurllib3>=2.6.0\n")
    assert fixer.manifest_changes["urllib3"] == [
        ("requirements.txt", "(not listed)", "urllib3>=2.6.0")
    ]
    fixer.restore()
    assert req.read_text() == "requests==2.33.0\n"
    too_new = up.model_copy(update={"to_version": "9.0.0"})
    with pytest.raises(LockError, match=r"resolves to 2\.2\.1, not 9\.0\.0"):
        fixer.apply([too_new])
    assert req.read_text() == "requests==2.33.0\n"  # restored after a failure


def test_windows_line_endings_are_kept() -> None:
    path = Path("requirements.txt")
    text = "fastapi==0.110.0\r\nrequests==2.31.0\r\n"
    texts, _ = pipreqs.raise_in_files({path: text}, "requests", "2.33.0")
    assert texts[path] == "fastapi==0.110.0\r\nrequests==2.33.0\r\n"
    floored = pipreqs.with_floors(texts[path], {"urllib3": "2.6.0"})
    assert "\n" not in floored.replace("\r\n", "")  # every line ends in CRLF
    assert floored.endswith("urllib3>=2.6.0\r\n")


def test_fixer_restores_crlf_files_byte_for_byte(tmp_path: Path) -> None:
    from patchloop.fixers.pip_fix import PipFixer
    from patchloop.lockgraph import LockGraph

    req = tmp_path / "requirements.txt"
    req.write_bytes(b"fastapi==0.110.0\r\nrequests==2.31.0\r\n")
    fixer = PipFixer(tmp_path, LockGraph(root="app"), {})
    req.write_bytes(b"changed\n")
    fixer.restore()
    assert req.read_bytes() == b"fastapi==0.110.0\r\nrequests==2.31.0\r\n"


def test_parent_is_upgraded_to_the_lowest_release_that_allows_the_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from patchloop.fixers.pip_fix import PipFixer
    from patchloop.lockgraph import LockGraph
    from patchloop.models import Upgrade

    req = tmp_path / "requirements.txt"
    req.write_text("fastapi==0.110.0\n")

    def fake_resolve(project_dir: Path, paths: list[Path], env: object = None, **kw: object):  # type: ignore[no-untyped-def]
        text = req.read_text()
        if kw.get("lowest_direct"):  # loosened fastapi + starlette>=0.49.1 constraint
            assert "fastapi>=0.110.0" in text and kw["constraints"] == ["starlette>=0.49.1"]
            return pipreqs.parse_compiled("fastapi==0.120.1\nstarlette==0.49.1\n")
        if "fastapi==0.120.1" in text:
            return pipreqs.parse_compiled("fastapi==0.120.1\nstarlette==0.49.3\n")
        if "starlette>=" in text:
            raise pipreqs.ResolveError("No solution found: fastapi==0.110.0 needs starlette<0.37")
        return pipreqs.parse_compiled("fastapi==0.110.0\nstarlette==0.36.3\n")

    monkeypatch.setattr(pipreqs, "resolve", fake_resolve)
    graph = LockGraph(
        root="app", direct={"fastapi"}, edges={"app": {"fastapi"}, "fastapi": {"starlette"}}
    )
    fixer = PipFixer(tmp_path, graph, {})
    up = Upgrade(package="starlette", from_version="0.36.3", to_version="0.49.1",
                 method="lock-upgrade", finding_keys=[])  # fmt: skip
    accepted, blocked = fixer.resolve_each([up])
    assert blocked == {}
    [lifted] = accepted
    assert (lifted.method, lifted.parents) == ("parent-upgrade", ["fastapi"])
    fixer.apply(accepted)
    assert req.read_text() == "fastapi==0.120.1\n"  # same style, no extra lines
    assert fixer.manifest_changes["starlette"] == [
        ("requirements.txt", "fastapi==0.110.0", "fastapi==0.120.1")
    ]


def test_a_parent_major_upgrade_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from patchloop.fixers.pip_fix import PipFixer
    from patchloop.lockgraph import LockGraph
    from patchloop.models import Upgrade

    req = tmp_path / "requirements.txt"
    req.write_text("parent==1.4.0\n")

    def fake_resolve(project_dir: Path, paths: list[Path], env: object = None, **kw: object):  # type: ignore[no-untyped-def]
        if kw.get("lowest_direct"):
            return pipreqs.parse_compiled("parent==2.0.0\nchild==3.1.0\n")
        if "parent==2.0.0" in req.read_text():
            return pipreqs.parse_compiled("parent==2.0.0\nchild==3.1.0\n")
        if "child>=" in req.read_text():
            raise pipreqs.ResolveError("conflict")
        return pipreqs.parse_compiled("parent==1.4.0\nchild==3.0.0\n")

    monkeypatch.setattr(pipreqs, "resolve", fake_resolve)
    graph = LockGraph(root="app", direct={"parent"}, edges={"app": {"parent"}, "parent": {"child"}})
    up = Upgrade(package="child", from_version="3.0.0", to_version="3.1.0",
                 method="lock-upgrade", finding_keys=[])  # fmt: skip
    accepted, blocked = PipFixer(tmp_path, graph, {}).resolve_each([up])
    assert accepted == [] and "parent does not allow child 3.1.0" in blocked["child"]
    accepted, _ = PipFixer(tmp_path, graph, {}, allow_major=True).resolve_each([up])
    assert accepted and accepted[0].method == "parent-upgrade"
