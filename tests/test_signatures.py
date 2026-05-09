"""Unit tests for :mod:`dnpy.metadata.signatures`.

Focuses on cases that have historically been tricky to get right:
LocalVarSig PINNED / BYREF flags, custom-modifier prefix handling, the
vararg SENTINEL byte, and CMOD skipping inside method signatures.
"""

from __future__ import annotations

from dnpy.metadata.signatures import (
    CallingConvention,
    CorLibTypeSig,
    ElementType,
    LocalVar,
    PtrSig,
    SignatureParser,
    SignatureReader,
)


class _StubBlobHeap:
    """Minimal BlobHeap stub for tests that hand-craft blobs."""

    def __init__(self, blobs: dict[int, bytes]):
        self._blobs = blobs

    def get_blob(self, index: int) -> bytes:
        return self._blobs.get(index, b"")


def _parser(blobs: dict[int, bytes] | None = None) -> SignatureParser:
    return SignatureParser(_StubBlobHeap(blobs or {}))


# ---------------------------------------------------------------------------
# LocalVarSig
# ---------------------------------------------------------------------------


def test_local_var_sig_simple_two_locals():
    # LOCAL_SIG, count=2, I4, STRING
    blob = bytes([0x07, 0x02, ElementType.I4, ElementType.STRING])
    parser = _parser({1: blob})
    locals_ = parser.parse_local_var_sig(1)
    assert len(locals_) == 2
    assert isinstance(locals_[0], LocalVar)
    assert isinstance(locals_[0].type_, CorLibTypeSig)
    assert locals_[0].type_.element_type == ElementType.I4
    assert locals_[1].type_.element_type == ElementType.STRING
    assert all(not lv.is_pinned and not lv.is_byref for lv in locals_)


def test_local_var_sig_pinned():
    # LOCAL_SIG, count=1, PINNED, BYREF, U1 (pinned byref byte)
    blob = bytes(
        [0x07, 0x01, ElementType.PINNED, ElementType.BYREF, ElementType.U1]
    )
    parser = _parser({1: blob})
    locals_ = parser.parse_local_var_sig(1)
    assert len(locals_) == 1
    assert locals_[0].is_pinned is True
    assert locals_[0].is_byref is True


def test_local_var_sig_typedbyref():
    # LOCAL_SIG, count=1, TYPEDBYREF (no inner type)
    blob = bytes([0x07, 0x01, ElementType.TYPEDBYREF])
    parser = _parser({1: blob})
    locals_ = parser.parse_local_var_sig(1)
    assert len(locals_) == 1
    assert locals_[0].type_.element_type == ElementType.TYPEDBYREF


# ---------------------------------------------------------------------------
# Method signatures: CMOD prefixes + vararg SENTINEL
# ---------------------------------------------------------------------------


def test_method_sig_skips_cmod_prefixes():
    # DEFAULT cc, 0 params, return type with leading CMOD_REQD <typeref> + I4.
    # CMOD_REQD takes a TypeDefOrRef coded index (compressed-uint).
    # Use a 1-byte coded index = 0x09 (TypeRef rid=2, tag=1).
    blob = bytes(
        [
            CallingConvention.DEFAULT,  # cc
            0x00,  # paramCount = 0
            ElementType.CMOD_REQD,
            0x09,  # TypeRef rid=2 with tag=1
            ElementType.I4,
        ]
    )
    sig = _parser()._parse_method_sig_from_data(blob)
    assert sig.return_type.element_type == ElementType.I4
    assert sig.params == []


def test_method_sig_vararg_sentinel_consumed():
    # VARARG cc, 2 params: one fixed I4, then SENTINEL, then U1 variadic.
    # The parser should produce 2 params and skip the SENTINEL.
    blob = bytes(
        [
            CallingConvention.VARARG,
            0x02,
            ElementType.VOID,
            ElementType.I4,
            ElementType.SENTINEL,
            ElementType.U1,
        ]
    )
    sig = _parser()._parse_method_sig_from_data(blob)
    assert sig.is_vararg is True
    assert [p.element_type for p in sig.params] == [
        ElementType.I4,
        ElementType.U1,
    ]


# ---------------------------------------------------------------------------
# Type signature reader: CMOD prefixes are uniformly skipped.
# ---------------------------------------------------------------------------


def test_read_type_sig_skips_cmod_before_pointer():
    # PTR -> CMOD_OPT typeref -> I4 should give Ptr(I4).
    data = bytes(
        [
            ElementType.PTR,
            ElementType.CMOD_OPT,
            0x09,  # typeref coded index
            ElementType.I4,
        ]
    )
    parser = _parser()
    reader = SignatureReader(data)
    sig = parser._read_type_sig(reader)
    assert isinstance(sig, PtrSig)
    assert sig.next_.element_type == ElementType.I4
