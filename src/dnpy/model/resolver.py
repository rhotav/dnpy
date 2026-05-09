"""
Cross-assembly resolution.

Provides an :class:`AssemblyResolver` protocol and a default
:class:`RuntimeAssemblyResolver` that locates referenced assemblies on
disk by walking a configurable list of search directories.

The resolver only finds files; it doesn't try to enforce strong-name
identity. Callers that care about an exact PublicKeyToken / version
match should compare the loaded assembly's metadata against the
``AssemblyRef`` themselves.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .assembly import AssemblyRef
    from .module import Module

__all__ = [
    "AssemblyResolver",
    "RuntimeAssemblyResolver",
]


class AssemblyResolver(Protocol):
    """Maps an :class:`AssemblyRef` to a loaded :class:`Module`."""

    def resolve(self, ref: "AssemblyRef") -> "Module | None": ...


def _candidate_runtime_dirs() -> list[Path]:
    """Best-effort list of directories where framework DLLs typically live.

    This is intentionally Windows-leaning since the corpus we've been
    testing against is .NET Framework. On other platforms we just
    contribute nothing and rely on caller-supplied search paths.
    """
    dirs: list[Path] = []
    if sys.platform == "win32":
        windir = os.environ.get("WINDIR", r"C:\Windows")
        # .NET Framework
        for sub in (
            r"Microsoft.NET\Framework64\v4.0.30319",
            r"Microsoft.NET\Framework\v4.0.30319",
            r"Microsoft.NET\Framework64\v4.0.30319\WPF",
            r"Microsoft.NET\Framework\v4.0.30319\WPF",
        ):
            p = Path(windir) / sub
            if p.is_dir():
                dirs.append(p)
        # Reference assemblies (compile-time facades)
        ref_root = Path(
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        ) / "Reference Assemblies" / "Microsoft" / "Framework" / ".NETFramework"
        if ref_root.is_dir():
            for entry in sorted(ref_root.iterdir(), reverse=True):
                if entry.is_dir():
                    dirs.append(entry)
                    facade = entry / "Facades"
                    if facade.is_dir():
                        dirs.append(facade)
    return dirs


class RuntimeAssemblyResolver:
    """Default :class:`AssemblyResolver` that searches the local filesystem.

    Search order:
      1. Directories explicitly passed to the constructor.
      2. The directory of any module already registered via
         :meth:`register_owner` (typically the assembly that started the
         resolution chain).
      3. A built-in list of common runtime directories (see
         :func:`_candidate_runtime_dirs`).

    Resolved modules are cached by name so repeated lookups are cheap and
    return the same :class:`Module` instance.
    """

    def __init__(self, search_paths: "list[str | Path] | None" = None):
        self._search_paths: list[Path] = [
            Path(p) for p in (search_paths or [])
        ]
        self._owner_dirs: list[Path] = []
        self._cache: dict[str, "Module | None"] = {}

    def register_owner(self, module: "Module") -> None:
        """Add the directory of an already-loaded module to the search set."""
        path = getattr(module, "path", None)
        if not path:
            return
        d = Path(path).resolve().parent
        if d not in self._owner_dirs:
            self._owner_dirs.append(d)

    def add_search_path(self, path: "str | Path") -> None:
        p = Path(path)
        if p not in self._search_paths:
            self._search_paths.append(p)

    def resolve(self, ref: "AssemblyRef") -> "Module | None":
        if not ref.name:
            return None
        key = ref.name
        if key in self._cache:
            return self._cache[key]

        from .module import Module

        candidates = (
            self._search_paths
            + self._owner_dirs
            + _candidate_runtime_dirs()
        )
        for ext in (".dll", ".exe"):
            for d in candidates:
                p = d / f"{ref.name}{ext}"
                if p.is_file():
                    try:
                        loaded = Module.from_path(p)
                    except Exception:
                        continue
                    self._cache[key] = loaded
                    return loaded

        self._cache[key] = None
        return None
