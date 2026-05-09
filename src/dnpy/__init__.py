"""
dnpy - A Python library for reading .NET assemblies.

This package provides tools for parsing PE/NET binaries with a clean,
type-safe Python API.
"""

from .model.module import Module

__version__ = "0.1.0"
__all__ = ["Module"]
