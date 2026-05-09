"""Unit tests for :class:`dnpy.metadata.metadata.TableHeap`.

Exercises the ``#-`` (unoptimized) heap path with a synthetic FieldPtr
that swaps two rows. Validates that ``resolve_logical_rid`` follows the
pointer table and that ``get_table_data`` returns the redirected row.
"""

from __future__ import annotations

import struct

from dnpy.metadata.metadata import TableHeap
from dnpy.metadata.tokens import TokenType


def _build_synthetic_dash_heap() -> bytes:
    """Two Field rows + two FieldPtr rows that swap them.

    Layout matches ``#-`` exactly: standard table-heap header, then row
    counts in valid-mask order, then row data.
    """
    valid = (1 << TokenType.Field.value) | (1 << TokenType.FieldPtr.value)
    header = struct.pack(
        "<IBBBBQQ",
        0,  # reserved1
        2,  # major version
        0,  # minor version
        0,  # heap_offset_sizes (small everything)
        0,  # reserved2
        valid,
        0,  # sorted_mask
    )
    # Row counts in valid-mask order: FieldPtr (table 3) first, then Field (4).
    row_counts = struct.pack("<II", 2, 2)
    # FieldPtr rows: ptr[1]=2, ptr[2]=1 (swap).
    ptr1 = struct.pack("<H", 2)
    ptr2 = struct.pack("<H", 1)
    # Field rows: 6 bytes each (flags(2) + name(2) + sig(2)).
    field1 = struct.pack("<HHH", 0xAAAA, 0x0001, 0x0002)
    field2 = struct.pack("<HHH", 0xBBBB, 0x0003, 0x0004)
    return header + row_counts + ptr1 + ptr2 + field1 + field2


def test_dash_heap_marks_unoptimized():
    th = TableHeap(_build_synthetic_dash_heap(), optimized=False)
    assert th.optimized is False
    assert th.get_table_row_count(TokenType.Field) == 2
    assert th.get_table_row_count(TokenType.FieldPtr) == 2


def test_logical_row_count_uses_pointer_table():
    th = TableHeap(_build_synthetic_dash_heap(), optimized=False)
    # FieldPtr is what consumers should iterate; both have 2 rows here.
    assert th.get_logical_row_count(TokenType.Field) == 2


def test_resolve_logical_rid_follows_field_ptr():
    th = TableHeap(_build_synthetic_dash_heap(), optimized=False)
    # The pointer table swaps rows: logical 1 -> physical 2, logical 2 -> physical 1.
    assert th.resolve_logical_rid(TokenType.Field, 1) == 2
    assert th.resolve_logical_rid(TokenType.Field, 2) == 1
    # Out-of-range RIDs return 0.
    assert th.resolve_logical_rid(TokenType.Field, 0) == 0
    assert th.resolve_logical_rid(TokenType.Field, 99) == 0


def test_get_table_data_uses_logical_rid_with_redirect():
    th = TableHeap(_build_synthetic_dash_heap(), optimized=False)
    # Logical 1 should fetch the row whose flags == 0xBBBB (physical 2).
    row1 = th.get_table_data(TokenType.Field, 1)
    assert row1 is not None
    assert int.from_bytes(row1[:2], "little") == 0xBBBB
    # Logical 2 should fetch the row whose flags == 0xAAAA (physical 1).
    row2 = th.get_table_data(TokenType.Field, 2)
    assert row2 is not None
    assert int.from_bytes(row2[:2], "little") == 0xAAAA


def test_resolve_is_identity_when_no_pointer_table():
    """Tables that don't have a pointer table should pass through."""
    valid = 1 << TokenType.Field.value
    header = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 0, valid, 0)
    row_counts = struct.pack("<I", 1)
    field = struct.pack("<HHH", 0x1234, 0, 0)
    th = TableHeap(header + row_counts + field, optimized=False)
    assert th.resolve_logical_rid(TokenType.Field, 1) == 1
    row = th.get_table_data(TokenType.Field, 1)
    assert row is not None
    assert int.from_bytes(row[:2], "little") == 0x1234
