"""VulnPilot: scan -> prioritize -> fix -> test -> rescan -> one PR."""

from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # the real import happens on first use, in __getattr__ below
    from vulnpilot.api import fix, scan

try:
    __version__ = version("vulnpilot")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

__all__ = ["__version__", "fix", "scan"]


def __getattr__(name: str) -> object:
    # `from vulnpilot import scan, fix`, loaded on first use so `import vulnpilot` stays light.
    if name in ("scan", "fix"):
        from vulnpilot import api

        return getattr(api, name)
    raise AttributeError(f"module 'vulnpilot' has no attribute {name!r}")
