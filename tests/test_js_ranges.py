import pytest

from patchloop.js.ranges import allows, is_range, raise_range
from patchloop.specifiers import SpecifierEditError


@pytest.mark.parametrize(
    ("spec", "inside", "outside"),
    [
        ("^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0"]),
        ("^0.2.3", ["0.2.9"], ["0.3.0"]),
        ("~1.2.3", ["1.2.9"], ["1.3.0"]),
        ("1.2.3", ["1.2.3"], ["1.2.4"]),
        ("=1.2.3", ["1.2.3"], ["1.2.4"]),
        ("1.x", ["1.0.0", "1.9.9"], ["2.0.0"]),
        ("1.2", ["1.2.7"], ["1.3.0"]),
        ("1.2.x", ["1.2.7"], ["1.3.0"]),
        ("*", ["0.0.1", "99.0.0"], []),
        (">=1.2.0 <2.0.0", ["1.5.0"], ["2.0.0", "1.1.9"]),
        ("1.2.0 - 1.4", ["1.4.9"], ["1.5.0"]),
        ("^1.0.0 || ^3.0.0", ["1.5.0", "3.1.0"], ["2.0.0"]),
    ],
)
def test_allows(spec: str, inside: list[str], outside: list[str]) -> None:
    assert all(allows(spec, v) for v in inside)
    assert not any(allows(spec, v) for v in outside)


@pytest.mark.parametrize(
    "spec", ["github:user/repo", "git+https://x/y.git", "file:../lib", "workspace:*", "npm:other@1"]
)
def test_not_ranges_are_left_alone(spec: str) -> None:
    assert not is_range(spec) and allows(spec, "9.9.9")


@pytest.mark.parametrize(
    ("spec", "target", "expected"),
    [
        ("^1.6.0", "2.0.1", "^2.0.1"),
        ("~1.6.0", "1.7.4", "~1.7.4"),
        ("1.6.0", "1.6.8", "1.6.8"),
        ("1.2.x", "1.3.1", "~1.3.1"),
        (">=1.2.0 <1.3.0", "1.3.2", ">=1.3.2 <1.3.3"),  # same precision as Python
    ],
)
def test_raise_range_keeps_the_style(spec: str, target: str, expected: str) -> None:
    new = raise_range(spec, target)
    assert new == expected and allows(new, target)


def test_raise_refuses_alternatives() -> None:
    with pytest.raises(SpecifierEditError):
        raise_range("^1.0.0 || ^3.0.0", "2.0.0")


@pytest.mark.parametrize(
    ("spec", "inside", "outside"),
    [
        (">= 1.2.3", ["1.3.0"], ["1.2.0"]),
        ("^ 1.2.3", ["1.9.0"], ["2.0.0"]),
        ("^v1.2.3", ["1.9.0"], ["2.0.0"]),
        ("<=1.2", ["1.2.5"], ["1.3.0"]),
        (">1.2", ["1.3.0"], ["1.2.5"]),
    ],
)
def test_npm_spacing_and_partial_comparators(
    spec: str, inside: list[str], outside: list[str]
) -> None:
    assert all(allows(spec, v) for v in inside)
    assert not any(allows(spec, v) for v in outside)


def test_unreadable_and_protocol_specs_do_not_crash() -> None:
    assert not is_range("patch:lodash@npm%3A4.17.21#./p.patch")
    assert not is_range("catalog:")
    assert allows("^1.2.3-next.0", "1.3.0")  # unreadable here: left to npm, no crash
    assert raise_range(">= 1.2.3 < 1.3", "1.3.1") == ">=1.3.1 <1.4"


def test_npm_overrides_also_key_by_the_range_parents_ask_for() -> None:
    """npm 10 applies an override only when its key matches the parent's range."""
    import json

    from patchloop.js.lockfiles import npm_requested_ranges
    from patchloop.js.manifest import with_pins

    lock = json.dumps(
        {
            "packages": {
                "": {"dependencies": {"mkdirp": "0.5.5", "minimist": "^1.2.0"}},
                "packages/web": {"dependencies": {"minimist": "1.x"}},
                "node_modules/mkdirp": {"version": "0.5.5", "dependencies": {"minimist": "^1.2.5"}},
                "node_modules/a": {"version": "1.0.0", "dependencies": {"Minimist": "~1.2.0"}},
                "node_modules/b": {"version": "1.0.0", "dependencies": {"minimist": "^0.2.0"}},
                "node_modules/c": {"version": "1.0.0", "dependencies": {"minimist": "*"}},
                "node_modules/d": {"version": "1.0.0", "dependencies": {"minimist": "file:../m"}},
                "node_modules/minimist": {"version": "1.2.5"},
            }
        }
    )
    ranges = npm_requested_ranges(lock, "minimist", "1.2.5")
    # not the project's own ranges (^1.2.0, 1.x), ^0.2.0 (another copy), * or file:
    assert ranges == ["^1.2.5", "~1.2.0"]
    text = with_pins(
        '{\n  "name": "x"\n}\n', "npm", {}, [("minimist", "1.2.5", "1.2.6")],
        npm_ranges={"minimist": ranges},
    )  # fmt: skip
    assert json.loads(text)["overrides"] == {
        "minimist@1.2.5": "1.2.6",
        "minimist@^1.2.5": "1.2.6",
        "minimist@~1.2.0": "1.2.6",
    }
