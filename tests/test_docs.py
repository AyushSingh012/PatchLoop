"""The docs site stays in step with the code: every command is documented, and every
patchloop.yml key appears on the settings page."""

import importlib.util
from pathlib import Path
from types import ModuleType

from typer.main import get_command

from patchloop.cli import app
from patchloop.config import Config, PRConfig, ValidateConfig

ROOT = Path(__file__).parent.parent
DOCS = ROOT / "docs"


def _hooks() -> ModuleType:
    spec = importlib.util.spec_from_file_location("hooks", ROOT / "scripts" / "mkdocs_hooks.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_reference_covers_every_command_and_option() -> None:
    page = _hooks().cli_reference()
    root = get_command(app)
    for name, cmd in root.commands.items():  # type: ignore[attr-defined]
        assert f"## `patchloop {name}`" in page
        for param in cmd.params:
            for opt in getattr(param, "opts", []):
                if opt.startswith("--") and opt != "--help":
                    assert f"`{opt}`" in page, (name, opt)


def test_every_command_is_on_the_which_command_page() -> None:
    text = (DOCS / "commands.md").read_text("utf-8")
    for name in get_command(app).commands:  # type: ignore[attr-defined]
        assert f"patchloop {name}" in text


def test_settings_page_lists_every_key() -> None:
    text = (DOCS / "configuration.md").read_text("utf-8")
    for model in (Config, ValidateConfig, PRConfig):
        for name, field in model.model_fields.items():
            assert f"{field.alias or name}:" in text, name


def test_every_page_is_in_the_menu() -> None:
    nav = (ROOT / "mkdocs.yml").read_text("utf-8")
    for page in DOCS.rglob("*.md"):
        assert page.relative_to(DOCS).as_posix() in nav, page
