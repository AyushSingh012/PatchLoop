"""MkDocs hook: build the command reference page from the CLI itself, so it never goes stale.

A page containing ``<!-- cli-reference -->`` gets that line replaced with every command's
description, usage, examples and options, read from the Typer app.
"""

from __future__ import annotations

from typing import Any

from typer.main import get_command

from patchloop.cli import app

MARKER = "<!-- cli-reference -->"


def _cell(text: str) -> str:
    text = " ".join(text.split()).replace("|", "\\|")
    return text.replace("<", "&lt;").replace(">", "&gt;")  # "<PATH>" is not an HTML tag


def _is_argument(param: Any) -> bool:
    return bool(param.param_type_name == "argument")


def _option_row(param: Any) -> str:
    if _is_argument(param):
        name = f"`{(param.metavar or param.name).lower()}`"
    else:
        name = ", ".join(f"`{o}`" for o in param.opts)
    help_text = _cell(getattr(param, "help", None) or "")
    default = param.default
    shown = (
        ""
        if default in (None, False, (), []) or callable(default) or getattr(param, "is_flag", False)
        else f"`{default}`"
    )
    if _is_argument(param) and str(default) == ".":
        shown = "`.` (this folder)"
    return f"| {name} | {help_text} | {shown} |"


def _epilog(text: str) -> str:
    """The command's examples, as a code block, and its closing note as a paragraph."""
    blocks = [b.strip() for b in text.split("\n\n") if b.strip()]
    examples = [b for b in blocks if b.startswith("patchloop ")]
    notes = [b for b in blocks if not b.startswith("patchloop ") and b != "Examples:"]
    out = []
    if examples:
        out += ["**Examples**", "", "```text", *examples, "```", ""]
    out += [*notes, ""]
    return "\n".join(out)


def cli_reference() -> str:
    root: Any = get_command(app)
    out: list[str] = []
    for name, cmd in root.commands.items():
        params = [p for p in cmd.params if p.name != "help"]
        out += [f"## `patchloop {name}`", "", (cmd.help or "").strip(), ""]
        args = " ".join(f"[{(p.metavar or p.name).lower()}]" for p in params if _is_argument(p))
        out += ["```text", f"patchloop {name} [OPTIONS] {args}".rstrip(), "```", ""]
        if cmd.epilog:
            out += [_epilog(cmd.epilog)]
        out += ["| Option | What it does | Default |", "|---|---|---|"]
        out += [_option_row(p) for p in params]
        out += [""]
    return "\n".join(out)


def on_page_markdown(markdown: str, **_: Any) -> str:
    return markdown.replace(MARKER, cli_reference()) if MARKER in markdown else markdown
