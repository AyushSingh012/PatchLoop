import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from patchloop.config import Config, ValidateConfig
from patchloop.js.lockfiles import load_js_graph
from patchloop.lockgraph import load_uv_graph
from patchloop.runner import pr_branch
from patchloop.validate import Validator
from patchloop.validate import test_commands as commands_for


def _json(path: Path, data: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_branch_per_project_folder() -> None:
    cfg = Config()
    assert pr_branch(cfg, "") == "patchloop/security-fixes"
    assert pr_branch(cfg, "apps/Web App") == "patchloop/security-fixes-apps-web-app"
    chosen = Config.model_validate({"pr": {"branch": "deps/fixes"}})
    assert pr_branch(chosen, "apps/web") == "deps/fixes"  # a configured branch is kept


def _js_workspace(tmp_path: Path, root_test: bool) -> Path:
    scripts_ok = {"test": "node --test"}
    scripts = scripts_ok if root_test else {}
    _json(tmp_path / "package.json", {"name": "root", "workspaces": ["p/*"], "scripts": scripts})
    deps_a = {"lodash": "^4.17.0", "b": "*"}
    _json(
        tmp_path / "p/a/package.json", {"name": "a", "scripts": scripts_ok, "dependencies": deps_a}
    )
    placeholder = {"test": 'echo "Error: no test specified"'}
    dev_b = {"mkdirp": "0.5.5"}
    _json(
        tmp_path / "p/b/package.json",
        {"name": "b", "scripts": placeholder, "devDependencies": dev_b},
    )
    return tmp_path


def test_js_workspace_tests_run_per_member_without_a_root_script(tmp_path: Path) -> None:
    root = _js_workspace(tmp_path, root_test=False)
    assert commands_for(ValidateConfig(), "npm", root, ["p/a", "p/b"]) == [("p/a", "npm test")]
    v = Validator(root, ValidateConfig(), "npm", {}, tmp_path / "logs", ["p/a", "p/b"])
    assert v.tests == [("p/a", ["npm", "test"])] and v.install_cmd == ["npm", "ci"]


def test_js_workspace_root_script_wins(tmp_path: Path) -> None:
    root = _js_workspace(tmp_path, root_test=True)
    assert commands_for(ValidateConfig(), "pnpm", root, ["p/a", "p/b"]) == [("", "pnpm test")]
    configured = ValidateConfig(test="make test")
    assert commands_for(configured, "npm", root, ["p/a"]) == [("", "make test")]


def test_uv_workspace_defaults(tmp_path: Path) -> None:
    v = Validator(tmp_path, ValidateConfig(), "uv", {}, tmp_path / "logs", ["pkgs/a"])
    assert v.install_cmd == ["uv", "sync", "--frozen", "--all-packages"]
    assert v.tests == [("", ["uv", "run", "--all-packages", "pytest", "-q"])]


def test_js_graph_joins_members(tmp_path: Path) -> None:
    root = _js_workspace(tmp_path, root_test=False)
    lock = {"packages": {"": {"name": "root"},
                         "node_modules/lodash": {"version": "4.17.20"},
                         "node_modules/mkdirp": {"version": "0.5.5",
                                                 "dependencies": {"minimist": "^1.2.5"}},
                         "node_modules/minimist": {"version": "1.2.5"}}}  # fmt: skip
    _json(root / "package-lock.json", lock)
    graph = load_js_graph(root, "npm", root / "package-lock.json", ["p/a", "p/b"])
    assert graph.direct == {"lodash"}  # 'b' is a workspace member, not a dependency
    assert graph.direct_dev == {"mkdirp"}
    assert graph.paths_to("minimist") == [["root", "mkdirp", "minimist"]]


def test_uv_graph_joins_members(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        """version = 1
[manifest]
members = ["api", "lib"]

[manifest.dependency-groups]
dev = [{ name = "pytest" }]

[[package]]
name = "api"
dependencies = [{ name = "lib" }, { name = "requests" }]

[[package]]
name = "lib"
dependencies = [{ name = "jinja2" }]

[[package]]
name = "requests"
dependencies = [{ name = "urllib3" }]
""",
        encoding="utf-8",
    )
    graph = load_uv_graph(lock, "root")
    assert graph.direct == {"requests", "jinja2"}
    assert graph.direct_dev == {"pytest"}
    assert graph.paths_to("urllib3") == [["root", "requests", "urllib3"]]


def test_berry_pin_skips_ranges_already_at_the_target(tmp_path: Path) -> None:
    from patchloop.js.yarn import berry_pin

    lock = tmp_path / "yarn.lock"
    lock.write_text(
        '__metadata:\n  version: 8\n\n"lodash@npm:4.18.1":\n  version: 4.18.1\n\n'
        '"lodash@npm:^4.17.0":\n  version: 4.17.20\n',
        encoding="utf-8",
    )
    calls: list[list[str]] = []
    assert berry_pin(calls.append, ["yarn"], lock, "lodash", "4.18.1") == 2
    assert calls == [["yarn", "set", "resolution", "lodash@npm:^4.17.0", "npm:4.18.1"]]


def test_untouched_package_json_keeps_its_formatting() -> None:
    from patchloop.js.manifest import raise_in_manifest, with_pins

    odd = '{"name":"x",  "dependencies": {"lodash":"^4.17.0"}}'
    assert with_pins(odd, "npm", {"minimist": "1.2.6"}, []) == odd
    assert raise_in_manifest(odd, "lodash", "4.17.21") == (odd, [])


def test_workspace_globs_handle_root_and_braces(tmp_path: Path) -> None:
    from patchloop.workspaces import expand

    for m in ("apps/web", "apps/docs", "libs/ui"):
        _json(tmp_path / m / "package.json", {"name": m})
    assert expand(tmp_path, [".", "apps/{web,docs}", "!apps/docs"], "package.json") == ["apps/web"]
    assert expand(tmp_path, ["{apps,libs}/*"], "package.json") == [
        "apps/docs", "apps/web", "libs/ui",
    ]  # fmt: skip


def test_raise_keeps_formatting_and_line_endings() -> None:
    from patchloop.js.manifest import raise_in_manifest

    text = '{\r\n  "files": ["dist", "lib"],\r\n  "dependencies": {"lodash": "4.17.20"}\r\n}\r\n'
    new, changes = raise_in_manifest(text, "lodash", "4.17.21")
    assert new == text.replace("4.17.20", "4.17.21")
    assert changes == [('"lodash": "4.17.20"', '"lodash": "4.17.21"')]


def test_nested_older_copy_of_a_direct_dependency_is_not_raised() -> None:
    from patchloop.js.manifest import manifest_allows

    text = '{"dependencies": {"debug": "^4.3.1"}}'
    # The planner only raises a range for the copy package.json asks for.
    assert not manifest_allows(text, "debug", "2.6.8")
    assert manifest_allows(text, "debug", "4.3.1")


def test_npm_names_keep_their_case_and_top_level_ignores_members(tmp_path: Path) -> None:
    from patchloop.js.lockfiles import npm_top_level, read_npm

    lock = tmp_path / "package-lock.json"
    _json(lock, {"packages": {
        "": {"name": "root"},
        "node_modules/JSONStream": {"version": "1.3.5",
                                    "resolved": "https://registry.npmjs.org/x.tgz"},
        "packages/a/node_modules/minimist": {"version": "1.2.5"},
        "node_modules/minimist": {"version": "1.2.8"},
    }})  # fmt: skip
    assert read_npm(lock).names["jsonstream"] == "JSONStream"
    assert npm_top_level(lock)["minimist"] == "1.2.8"


def test_deprecated_versions_kept_only_when_their_major_is_all_deprecated() -> None:
    from patchloop.js.registry import usable_versions

    doc = {"versions": {
        "1.0.0": {"deprecated": "old"}, "1.0.1": {"deprecated": "old"},
        "2.0.0": {"deprecated": "broken"}, "2.0.1": {}, "3.0.0-beta.1": {},
    }}  # fmt: skip
    assert usable_versions(doc) == ["1.0.0", "1.0.1", "2.0.1"]


def test_yarn_never_pins_a_newer_copy_down() -> None:
    from patchloop.js.yarn import _below

    assert _below("4.17.20", "4.17.21") and not _below("4.17.21", "4.17.21")
    assert not _below("5.0.0", "4.17.21") and _below(None, "1.0.0")


def test_yarn_classic_counts_entries_already_at_the_target(tmp_path: Path) -> None:
    from patchloop.js.yarn import classic_pin

    lock = tmp_path / "yarn.lock"
    text = (
        '# yarn lockfile v1\n\n\nlodash@4.18.1:\n  version "4.18.1"\n'
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.18.1.tgz#abc"\n'
    )
    lock.write_text(text, encoding="utf-8")
    assert classic_pin(lock, "lodash", "4.18.1") == 1
    assert lock.read_text("utf-8") == text  # untouched


def test_yarn_classic_keeps_crlf_line_endings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from patchloop.js import yarn

    lock = tmp_path / "yarn.lock"
    lock.write_bytes(
        b'# yarn lockfile v1\r\n\r\nlodash@^4.17.0:\r\n  version "4.17.20"\r\n'
        b'  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#abc"\r\n'
    )
    doc = {"dist": {"tarball": "https://r/lodash-4.17.21.tgz", "shasum": "def"}}
    monkeypatch.setattr(yarn, "version_doc", lambda name, version: doc)
    assert yarn.classic_pin(lock, "lodash", "4.17.21") == 1
    data = lock.read_bytes()
    assert b'version "4.17.21"' in data
    assert data.count(b"\n") == data.count(b"\r\n")  # every line still ends in CRLF
