"""Small file helpers that behave the same on macOS, Linux and Windows."""

from __future__ import annotations

import shutil
import stat
from collections.abc import Callable
from pathlib import Path


def remove_tree(path: Path) -> None:
    """Delete a folder, best effort.

    On Windows a read-only file (git makes its object files read-only) can't be deleted,
    so it is made writable and tried again. Anything still in use is left behind.
    """

    def retry_writable(func: Callable[[str], object], name: str, _exc: BaseException) -> None:
        try:
            Path(name).chmod(stat.S_IWRITE)
            func(name)
        except OSError:
            pass

    shutil.rmtree(path, onexc=retry_writable)
