"""
Assembly definition and reference.
"""

import hashlib
from dataclasses import dataclass
from enum import IntFlag

from ..metadata.tokens import Token


def _compute_public_key_token(public_key: bytes | None) -> bytes | None:
    """Public key token = last 8 bytes of SHA-1(public key), byte-reversed
    (ECMA-335 II.6.3)."""
    if not public_key:
        return None
    digest = hashlib.sha1(public_key).digest()
    return digest[-8:][::-1]

__all__ = [
    "AssemblyAttributes",
    "FileAttributes",
    "ManifestResourceAttributes",
    "Assembly",
    "AssemblyRef",
    "FileRef",
    "ExportedType",
    "ManifestResource",
]


class FileAttributes(IntFlag):
    """File row flags (ECMA-335 II.23.1.6)."""

    ContainsMetaData = 0x0000  # The file is another module of this assembly.
    ContainsNoMetaData = 0x0001  # The file is purely a resource.


class ManifestResourceAttributes(IntFlag):
    """Manifest resource visibility (ECMA-335 II.23.1.9)."""

    VisibilityMask = 0x0007
    Public = 0x0001
    Private = 0x0002


class AssemblyAttributes(IntFlag):
    """Assembly attributes (ECMA-335 II.23.1.2)."""

    PublicKey = 0x0001
    Retargetable = 0x0100
    WindowsRuntime = 0x0200
    DisableJITcompileOptimizer = 0x4000
    EnableJITcompileTracking = 0x8000


@dataclass(slots=True)
class Assembly:
    """Assembly definition (ECMA-335 II.22.2)."""

    token: Token
    hash_alg_id: int
    major_version: int
    minor_version: int
    build_number: int
    revision_number: int
    flags: AssemblyAttributes
    public_key: bytes | None
    name: str
    culture: str

    @property
    def version(self) -> str:
        """Get version string."""
        return f"{self.major_version}.{self.minor_version}.{self.build_number}.{self.revision_number}"

    @property
    def has_public_key(self) -> bool:
        """Check if assembly has a public key."""
        return bool(self.flags & AssemblyAttributes.PublicKey)

    @property
    def public_key_token(self) -> bytes | None:
        """The 8-byte strong name token (SHA-1 of the public key, reversed).

        Returns ``None`` if the assembly is not strong-named.
        """
        return _compute_public_key_token(self.public_key)


@dataclass(frozen=True, slots=True)
class AssemblyRef:
    """Assembly reference (ECMA-335 II.22.5)."""

    token: Token
    major_version: int
    minor_version: int
    build_number: int
    revision_number: int
    flags: AssemblyAttributes
    public_key_or_token: bytes | None
    name: str
    culture: str
    hash_value: bytes | None

    @property
    def version(self) -> str:
        """Get version string."""
        return f"{self.major_version}.{self.minor_version}.{self.build_number}.{self.revision_number}"

    @property
    def public_key_token(self) -> bytes | None:
        """Resolve ``public_key_or_token`` to an 8-byte token.

        When ``AssemblyAttributes.PublicKey`` is set the blob holds the full
        public key and we compute the token from it. Otherwise the blob is
        already the 8-byte token.
        """
        if not self.public_key_or_token:
            return None
        if self.flags & AssemblyAttributes.PublicKey:
            return _compute_public_key_token(self.public_key_or_token)
        return bytes(self.public_key_or_token)


@dataclass(frozen=True, slots=True)
class FileRef:
    """A row from the File table (ECMA-335 II.22.19).

    These are sibling modules of this assembly (when ``flags`` is
    ``ContainsMetaData``) or external resource files (when
    ``ContainsNoMetaData``). The ``hash_value`` is over the file's
    contents using the assembly's hash algorithm.
    """

    token: Token
    flags: FileAttributes
    name: str
    hash_value: bytes | None

    @property
    def has_metadata(self) -> bool:
        return not bool(self.flags & FileAttributes.ContainsNoMetaData)


@dataclass(frozen=True, slots=True)
class ExportedType:
    """A row from the ExportedType table (ECMA-335 II.22.14).

    Two flavours exist:
      - **Type forwarding** (``IsTypeForwarder`` flag set): the type lives
        in another assembly; ``implementation`` is an AssemblyRef token.
      - **Multi-module export**: ``implementation`` is a File token
        pointing at another module of this assembly that defines the
        type, or an ExportedType token for nested types.
    """

    token: Token
    flags: int
    type_def_id: int  # Hint into the target module's TypeDef table; 0 = none.
    name: str
    namespace: str
    implementation: Token | None

    @property
    def full_name(self) -> str:
        return f"{self.namespace}.{self.name}" if self.namespace else self.name

    @property
    def is_type_forwarder(self) -> bool:
        # TypeAttributes.IsTypeForwarder = 0x00200000
        return bool(self.flags & 0x00200000)


@dataclass(slots=True)
class ManifestResource:
    """Manifest resource entry (ECMA-335 II.22.24).

    ``implementation`` is the Implementation-coded-index decoded to a Token,
    or ``None`` when the resource is embedded in this module's PE. For
    embedded resources, ``data`` lazily fetches the bytes from the .NET
    Resources directory (4-byte little-endian length prefix at
    ``resources_rva + offset``).
    """

    token: Token
    offset: int
    flags: ManifestResourceAttributes
    name: str
    implementation: Token | None
    _module: object = None  # back-reference to Module (private)
    _data: bytes | None = None
    _data_loaded: bool = False

    @property
    def is_embedded(self) -> bool:
        return self.implementation is None

    @property
    def is_public(self) -> bool:
        return (
            self.flags & ManifestResourceAttributes.VisibilityMask
        ) == ManifestResourceAttributes.Public

    @property
    def data(self) -> bytes | None:
        """Embedded resource bytes; ``None`` for external resources."""
        if not self.is_embedded:
            return None
        if not self._data_loaded:
            self._data = (
                self._module._read_embedded_resource(self.offset)
                if self._module is not None
                else None
            )
            self._data_loaded = True
        return self._data
