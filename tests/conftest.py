"""Shared pytest fixtures.

Integration tests need a real .NET assembly. We prefer
``Accessibility.dll`` from the Windows .NET Framework install because
it's small, ubiquitous on developer machines, and exercises a healthy
mix of metadata tables. Tests that require it are auto-skipped when the
file isn't present (e.g. on CI).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_FRAMEWORK_DLL = Path(
    r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\Accessibility.dll"
)


@pytest.fixture(scope="session")
def framework_assembly_path() -> Path:
    """Path to a small .NET Framework assembly used by integration tests."""
    if not (sys.platform == "win32" and _FRAMEWORK_DLL.is_file()):
        pytest.skip(
            f"Framework DLL not available: {_FRAMEWORK_DLL}"
        )
    return _FRAMEWORK_DLL


@pytest.fixture(scope="session")
def framework_module(framework_assembly_path: Path):
    """Loaded :class:`dnpy.Module` for ``framework_assembly_path``."""
    from dnpy import Module

    return Module.from_path(framework_assembly_path)
