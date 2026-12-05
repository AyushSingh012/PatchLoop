"""PatchLoop: scan -> prioritize -> fix -> test -> rescan -> one PR."""

from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # the real import happens on first use, in __getattr__ below
    from patchloop.api import fix, scan

try:
    __version__ = version("patchloop")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

__all__ = ["__version__", "fix", "scan"]


def __getattr__(name: str) -> object:
    # `from patchloop import scan, fix`, loaded on first use so `import patchloop` stays light.
    if name in ("scan", "fix"):
        from patchloop import api

        return getattr(api, name)
    raise AttributeError(f"module 'patchloop' has no attribute {name!r}")
