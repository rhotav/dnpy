"""
NET metadata parsing.

Handles metadata root, stream headers, and table heap parsing according to ECMA-335 II.24.
"""

from dataclasses import dataclass

from ..util.buffers import BinaryReader
from .tokens import CodedIndexType, TokenType, coded_index_byte_size

__all__ = [
    "StreamHeader",
    "MetadataRoot",
    "TableInfo",
    "TableHeap",
]


@dataclass(slots=True)
class StreamHeader:
    """Metadata stream header (ECMA-335 II.24.2.2)."""

    offset: int
    size: int
    name: str


@dataclass(slots=True)
class MetadataRoot:
    """Metadata root structure (ECMA-335 II.24.2.1)."""

    signature: int
    major_version: int
    minor_version: int
    reserved: int
    version_length: int
    version: str
    flags: int
    streams: list[StreamHeader]

    @classmethod
    def parse(cls, data: bytes) -> "MetadataRoot":
        """Parse metadata root from bytes."""
        reader = BinaryReader(data)

        signature = reader.read_uint32()
        if signature != 0x424A5342:  # 'BSJB'
            raise ValueError(f"Invalid metadata signature: 0x{signature:08x}")

        major_version = reader.read_uint16()
        minor_version = reader.read_uint16()
        reserved = reader.read_uint32()
        version_length = reader.read_uint32()

        version_bytes = reader.read_bytes(version_length)
        version = version_bytes.rstrip(b"\x00").decode("utf-8")

        reader.align(4)

        flags = reader.read_uint16()
        stream_count = reader.read_uint16()

        # Parse stream headers
        streams = []
        for _ in range(stream_count):
            offset = reader.read_uint32()
            size = reader.read_uint32()

            # Read null-terminated stream name
            name = reader.read_null_terminated_string()
            reader.align(4)
            streams.append(StreamHeader(offset, size, name))

        return cls(
            signature=signature,
            major_version=major_version,
            minor_version=minor_version,
            reserved=reserved,
            version_length=version_length,
            version=version,
            flags=flags,
            streams=streams,
        )


@dataclass(slots=True)
class TableInfo:
    """Information about a metadata table."""

    row_count: int
    row_size: int


_REDIRECT_POINTERS: dict[TokenType, TokenType] = {
    TokenType.Field: TokenType.FieldPtr,
    TokenType.MethodDef: TokenType.MethodPtr,
    TokenType.Param: TokenType.ParamPtr,
    TokenType.Event: TokenType.EventPtr,
    TokenType.Property: TokenType.PropertyPtr,
}


class TableHeap:
    """Metadata table heap parser (ECMA-335 II.24.2.6).

    Both the optimized ``#~`` and the unoptimized ``#-`` streams use the same
    on-disk row layout. The unoptimized form may add five redirection tables
    (``FieldPtr``/``MethodPtr``/``ParamPtr``/``EventPtr``/``PropertyPtr``)
    that map logical row IDs to physical row IDs. Callers should treat the
    ``rid`` argument of :meth:`get_table_data` as logical; we resolve it
    through the pointer table when present.
    """

    # HeapSizes flag bits (II.24.2.6 / EnC extensions)
    _HAS_DELETE = 0x80
    _HAS_EXTRA_DATA = 0x40

    def __init__(self, data: bytes, optimized: bool = True):
        self.data = data
        self.reader = BinaryReader(data)
        self.optimized = optimized

        # Parse table heap header
        self.reserved1 = self.reader.read_uint32()
        self.major_version = self.reader.read_uint8()
        self.minor_version = self.reader.read_uint8()
        self.heap_offset_sizes = self.reader.read_uint8()
        self.reserved2 = self.reader.read_uint8()
        self.valid_mask = self.reader.read_uint64()
        self.sorted_mask = self.reader.read_uint64()

        self.tables: dict[TokenType, TableInfo] = {}
        self._parse_table_info()

        # ExtraData flag: an extra 4-byte field follows the row counts.
        if self.heap_offset_sizes & self._HAS_EXTRA_DATA:
            self.reader.read_uint32()

        self.table_data_offset = self.reader.position

    def _parse_table_info(self) -> None:
        """Parse row counts for present tables."""
        for table_idx in range(64):  # Maximum 64 tables
            if self.valid_mask & (1 << table_idx):
                try:
                    token_type = TokenType(table_idx)
                    row_count = self.reader.read_uint32()
                    row_size = self._calculate_row_size(token_type)
                    self.tables[token_type] = TableInfo(row_count, row_size)
                except ValueError:
                    # Unknown table type, skip
                    self.reader.read_uint32()

    def _calculate_row_size(self, table: TokenType) -> int:
        """Calculate the size of a row for the given table type.

        Layouts come straight from ECMA-335 II.22; coded-index widths use
        the per-coded-index calculation so each one tracks its own table
        list and tag-bit count.
        """
        s = self.string_index_size
        g = self.guid_index_size
        b = self.blob_index_size

        def ti(token_type: TokenType) -> int:
            """Single-table index width (4 bytes when row_count > 0xFFFF)."""
            row_count = (
                self.tables[token_type].row_count
                if token_type in self.tables
                else 0
            )
            return 4 if row_count > 0xFFFF else 2

        def ci(coded_index: CodedIndexType) -> int:
            return self.coded_index_size(coded_index)

        # Redirection / EnC pointer tables (only present in `#-`).
        if table == TokenType.FieldPtr:
            return ti(TokenType.Field)
        if table == TokenType.MethodPtr:
            return ti(TokenType.MethodDef)
        if table == TokenType.ParamPtr:
            return ti(TokenType.Param)
        if table == TokenType.EventPtr:
            return ti(TokenType.Event)
        if table == TokenType.PropertyPtr:
            return ti(TokenType.Property)

        if table == TokenType.Module:
            return 2 + s + g + g + g
        if table == TokenType.TypeRef:
            return ci(CodedIndexType.ResolutionScope) + s + s
        if table == TokenType.TypeDef:
            return (
                4
                + s
                + s
                + ci(CodedIndexType.TypeDefOrRef)
                + ti(TokenType.Field)
                + ti(TokenType.MethodDef)
            )
        if table == TokenType.Field:
            return 2 + s + b
        if table == TokenType.MethodDef:
            return 4 + 2 + 2 + s + b + ti(TokenType.Param)
        if table == TokenType.Param:
            return 2 + 2 + s
        if table == TokenType.InterfaceImpl:
            return ti(TokenType.TypeDef) + ci(CodedIndexType.TypeDefOrRef)
        if table == TokenType.MemberRef:
            return ci(CodedIndexType.MemberRefParent) + s + b
        if table == TokenType.Constant:  # may not be defined; guard below
            return 2 + ci(CodedIndexType.HasConstant) + b
        if table == TokenType.CustomAttribute:
            return (
                ci(CodedIndexType.HasCustomAttribute)
                + ci(CodedIndexType.CustomAttributeType)
                + b
            )
        if table == TokenType.FieldMarshal:
            return ci(CodedIndexType.HasFieldMarshal) + b
        if table == TokenType.DeclSecurity:
            return 2 + ci(CodedIndexType.HasDeclSecurity) + b
        if table == TokenType.ClassLayout:
            return 2 + 4 + ti(TokenType.TypeDef)
        if table == TokenType.FieldLayout:
            return 4 + ti(TokenType.Field)
        if table == TokenType.StandAloneSig:
            return b
        if table == TokenType.EventMap:
            return ti(TokenType.TypeDef) + ti(TokenType.Event)
        if table == TokenType.Event:
            return 2 + s + ci(CodedIndexType.TypeDefOrRef)
        if table == TokenType.PropertyMap:
            return ti(TokenType.TypeDef) + ti(TokenType.Property)
        if table == TokenType.Property:
            return 2 + s + b
        if table == TokenType.MethodSemantics:
            return (
                2 + ti(TokenType.MethodDef) + ci(CodedIndexType.HasSemantics)
            )
        if table == TokenType.MethodImpl:
            return (
                ti(TokenType.TypeDef)
                + ci(CodedIndexType.MethodDefOrRef)
                + ci(CodedIndexType.MethodDefOrRef)
            )
        if table == TokenType.ModuleRef:
            return s
        if table == TokenType.TypeSpec:
            return b
        if table == TokenType.ImplMap:
            return (
                2 + ci(CodedIndexType.MemberForwarded) + s + ti(TokenType.ModuleRef)
            )
        if table == TokenType.FieldRva:
            return 4 + ti(TokenType.Field)
        if table == TokenType.Assembly:
            return 4 + 2 + 2 + 2 + 2 + 4 + b + s + s
        if table == TokenType.AssemblyProcessor:
            return 4
        if table == TokenType.AssemblyOS:
            return 4 + 4 + 4
        if table == TokenType.AssemblyRef:
            return 2 + 2 + 2 + 2 + 4 + b + s + s + b
        if table == TokenType.AssemblyRefProcessor:
            return 4 + ti(TokenType.AssemblyRef)
        if table == TokenType.AssemblyRefOS:
            return 4 + 4 + 4 + ti(TokenType.AssemblyRef)
        if table == TokenType.File:
            return 4 + s + b
        if table == TokenType.ExportedType:
            return 4 + 4 + s + s + ci(CodedIndexType.Implementation)
        if table == TokenType.ManifestResource:
            return 4 + 4 + s + ci(CodedIndexType.Implementation)
        if table == TokenType.NestedClass:
            return ti(TokenType.TypeDef) + ti(TokenType.TypeDef)
        if table == TokenType.GenericParam:
            return 2 + 2 + ci(CodedIndexType.TypeOrMethodDef) + s
        if table == TokenType.MethodSpec:
            return ci(CodedIndexType.MethodDefOrRef) + b
        if table == TokenType.GenericParamConstraint:
            return ti(TokenType.GenericParam) + ci(CodedIndexType.TypeDefOrRef)
        return 6  # unknown / not modeled

    @property
    def string_index_size(self) -> int:
        """Size of string heap indexes (2 or 4 bytes)."""
        return 4 if (self.heap_offset_sizes & 0x01) else 2

    @property
    def guid_index_size(self) -> int:
        """Size of GUID heap indexes (2 or 4 bytes)."""
        return 4 if (self.heap_offset_sizes & 0x02) else 2

    @property
    def blob_index_size(self) -> int:
        """Size of blob heap indexes (2 or 4 bytes)."""
        return 4 if (self.heap_offset_sizes & 0x04) else 2

    def get_table_row_count(self, table: TokenType) -> int:
        """Get the (physical) number of rows in a table."""
        info = self.tables.get(table)
        return info.row_count if info else 0

    def get_logical_row_count(self, table: TokenType) -> int:
        """Number of logical rows visible to consumers.

        For tables with a redirection pointer table (Field/MethodDef/Param/
        Event/Property in ``#-`` streams), the logical count is the pointer
        table's row count. Otherwise the physical count.
        """
        ptr = _REDIRECT_POINTERS.get(table)
        if ptr is not None:
            ptr_info = self.tables.get(ptr)
            if ptr_info and ptr_info.row_count > 0:
                return ptr_info.row_count
        return self.get_table_row_count(table)

    def resolve_logical_rid(self, table: TokenType, logical_rid: int) -> int:
        """Translate a logical RID to a physical RID via the pointer table.

        In ``#~`` (and any ``#-`` without the matching pointer table) this is
        the identity. Returns 0 if the logical RID is out of range.
        """
        if logical_rid <= 0:
            return 0
        ptr = _REDIRECT_POINTERS.get(table)
        if ptr is None:
            return logical_rid
        ptr_info = self.tables.get(ptr)
        if ptr_info is None or ptr_info.row_count == 0:
            return logical_rid
        if logical_rid > ptr_info.row_count:
            return 0

        # Read the redirected RID directly from the pointer table row.
        ptr_row = self._read_physical_row(ptr, logical_rid)
        if ptr_row is None or len(ptr_row) < ptr_info.row_size:
            return 0
        return int.from_bytes(ptr_row[: ptr_info.row_size], "little")

    def coded_index_size(self, coded_index: CodedIndexType) -> int:
        """Return the on-disk byte width (2 or 4) for the given coded index."""
        return coded_index_byte_size(coded_index, self)

    def table_index_size(self, token_type: TokenType) -> int:
        """Return the on-disk byte width for a single-table index."""
        return 4 if self.get_table_row_count(token_type) > 0xFFFF else 2

    def _physical_row_offset(self, table: TokenType) -> int:
        """Byte offset of the first row of ``table`` within ``self.data``."""
        offset = self.table_data_offset
        for table_idx in range(64):
            if table_idx == table.value:
                break
            if self.valid_mask & (1 << table_idx):
                try:
                    tt = TokenType(table_idx)
                    info = self.tables.get(tt)
                    if info is not None:
                        offset += info.row_count * info.row_size
                except ValueError:
                    pass
        return offset

    def _read_physical_row(
        self, table: TokenType, physical_rid: int
    ) -> bytes | None:
        info = self.tables.get(table)
        if info is None or physical_rid <= 0 or physical_rid > info.row_count:
            return None
        base = self._physical_row_offset(table)
        start = base + (physical_rid - 1) * info.row_size
        return self.data[start : start + info.row_size]

    def get_table_data(self, table: TokenType, row: int) -> bytes | None:
        """Get raw data for a specific table row, given a logical RID.

        For tables that have a redirection pointer table in ``#-`` streams,
        the logical RID is resolved to a physical RID first; for everything
        else this is straight 1-based indexing.
        """
        if table not in self.tables or row == 0:
            return None

        physical_rid = self.resolve_logical_rid(table, row)
        if physical_rid == 0:
            return None
        return self._read_physical_row(table, physical_rid)
