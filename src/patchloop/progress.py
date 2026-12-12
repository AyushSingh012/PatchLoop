"""Where a run is, as it happens: the runner calls a reporter at each step.

The CLI prints each step and, with ``--send-results``, sends it as a progress event
(:class:`patchloop.results.ProgressEvent`). The Python API takes any reporter.
"""

from __future__ import annotations

from collections.abc import Callable

from patchloop.results import Stage

Detail = dict[str, int | str]
Reporter = Callable[[Stage, str, Detail], None]
"""``(stage, message in plain words, numbers such as {"attempt": 2})``."""


def silent(stage: Stage, message: str, detail: Detail) -> None:
    """The reporter when nobody is listening."""


def count(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else plural or word + 's'}"
