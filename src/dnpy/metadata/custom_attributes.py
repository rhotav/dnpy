"""
Custom attribute decoding (ECMA-335 II.23.3).

A CustomAttribute blob always begins with a 16-bit ``Prolog`` (0x0001),
followed by ``FixedArg*`` matching the constructor's signature, then a
16-bit ``NumNamed`` count, then that many ``NamedArg`` entries.

The decoder here handles the common cases: primitives, ``string``,
``Type`` (encoded as a serialized type name), enums (via their
underlying integer), ``object`` (boxed: tag byte + value), and
single-dimensional zero-based arrays of any of the above. Failures are
intentionally non-fatal — :class:`CustomAttribute.arguments` and
:class:`CustomAttribute.named_arguments` return empty lists when a blob
can't be fully decoded so callers can still inspect the raw bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from .signatures import (
    ByRefSig,
    ClassSig,
    CorLibTypeSig,
    ElementType,
    GenericInstSig,
    SZArraySig,
    SignatureParser,
    TypeSig,
    ValueTypeSig,
)
from .tokens import Token

__all__ = [
    "TypeName",
    "EnumValue",
    "NamedArgument",
    "CustomAttribute",
]


@dataclass(frozen=True, slots=True)
class TypeName:
    """A serialized type name argument (``typeof(X)`` in C#)."""

    name: str  # Assembly-qualified name as written in the blob.

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True, slots=True)
class EnumValue:
    """An enum-typed argument: underlying integer plus the enum type name."""

    type_name: str
    value: int

    def __str__(self) -> str:
        return f"{self.type_name}({self.value})"


@dataclass(frozen=True, slots=True)
class NamedArgument:
    """A named field or property argument on a custom attribute."""

    is_field: bool  # True = field, False = property
    name: str
    value: Any

    def __str__(self) -> str:
        kind = "field" if self.is_field else "property"
        return f"{kind} {self.name} = {self.value!r}"


@dataclass(slots=True)
class CustomAttribute:
    """A single custom attribute entry from the CustomAttribute table.

    ``constructor_token`` is the MethodDef / MemberRef pointing at the
    attribute's constructor. ``parent_token`` is the metadata element the
    attribute is attached to.

    The decoded ``arguments`` and ``named_arguments`` are computed lazily
    the first time they're accessed; if decoding fails we cache empty
    lists so callers don't repeatedly retry the same broken blob.
    """

    constructor_token: Token
    parent_token: Token
    value: bytes  # Raw blob bytes including the prolog.
    type_name: str  # Resolved name of the attribute's declaring type.

    _module: object = None
    _decoded: bool = False
    _arguments: list[Any] = field(default_factory=list)
    _named_arguments: list[NamedArgument] = field(default_factory=list)

    @property
    def arguments(self) -> list[Any]:
        if not self._decoded:
            self._decode()
        return self._arguments

    @property
    def named_arguments(self) -> list[NamedArgument]:
        if not self._decoded:
            self._decode()
        return self._named_arguments

    def _decode(self) -> None:
        self._decoded = True
        if self._module is None or not self.value:
            return
        try:
            ctor_sig = self._module._lookup_constructor_sig(
                self.constructor_token
            )
        except Exception:
            ctor_sig = None
        if ctor_sig is None:
            return
        try:
            decoder = _CustomAttributeDecoder(
                self.value, ctor_sig, self._module
            )
            self._arguments, self._named_arguments = decoder.decode()
        except Exception:
            # Leave the cached defaults (empty lists) in place.
            pass


class _CustomAttributeDecoder:
    """Walks a CustomAttribute blob using the constructor's parameter types
    as a schema for the FixedArgs."""

    def __init__(self, data: bytes, ctor_sig, module):
        self.data = data
        self.pos = 0
        self.ctor_sig = ctor_sig
        self.module = module

    # ------------------------------------------------------------------
    # Primitive readers
    # ------------------------------------------------------------------
    def _read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("Truncated custom attribute blob")
        b = self.data[self.pos : self.pos + n]
        self.pos += n
        return b

    def _read_u8(self) -> int:
        return self._read(1)[0]

    def _read_u16(self) -> int:
        return struct.unpack_from("<H", self._read(2))[0]

    def _read_u32(self) -> int:
        return struct.unpack_from("<I", self._read(4))[0]

    def _read_compressed_uint(self) -> int:
        b1 = self._read_u8()
        if (b1 & 0x80) == 0:
            return b1
        if (b1 & 0xC0) == 0x80:
            return ((b1 & 0x3F) << 8) | self._read_u8()
        if (b1 & 0xE0) == 0xC0:
            b2 = self._read_u8()
            b3 = self._read_u8()
            b4 = self._read_u8()
            return ((b1 & 0x1F) << 24) | (b2 << 16) | (b3 << 8) | b4
        raise ValueError("Invalid compressed integer in custom attribute")

    def _read_serstring(self) -> str | None:
        """SerString: 0xFF (null) or compressed-uint length + UTF-8 bytes."""
        if self.pos >= len(self.data):
            raise ValueError("Truncated SerString")
        if self.data[self.pos] == 0xFF:
            self.pos += 1
            return None
        length = self._read_compressed_uint()
        if length == 0:
            return ""
        return self._read(length).decode("utf-8", errors="replace")

    # ------------------------------------------------------------------
    # Top-level
    # ------------------------------------------------------------------
    def decode(self) -> tuple[list[Any], list[NamedArgument]]:
        prolog = self._read_u16()
        if prolog != 0x0001:
            raise ValueError(
                f"Bad CustomAttribute prolog 0x{prolog:04x}"
            )

        fixed: list[Any] = []
        for param_type in self.ctor_sig.params:
            fixed.append(self._read_fixed_arg(param_type))

        named: list[NamedArgument] = []
        # NumNamed may be absent if the blob is exactly the prolog + fixed
        # args; in practice it's always present, but guard anyway.
        if self.pos + 2 <= len(self.data):
            num_named = self._read_u16()
            for _ in range(num_named):
                named.append(self._read_named_arg())

        return fixed, named

    # ------------------------------------------------------------------
    # FixedArg readers
    # ------------------------------------------------------------------
    def _read_fixed_arg(self, type_sig: TypeSig) -> Any:
        if isinstance(type_sig, SZArraySig):
            return self._read_array(type_sig.next_)
        return self._read_elem(type_sig)

    def _read_array(self, elem_type: TypeSig) -> list[Any] | None:
        length = self._read_u32()
        if length == 0xFFFFFFFF:
            return None
        return [self._read_elem(elem_type) for _ in range(length)]

    def _read_elem(self, type_sig: TypeSig) -> Any:
        # ByRef shouldn't appear in attribute args; treat as inner type.
        if isinstance(type_sig, ByRefSig):
            type_sig = type_sig.next_

        if isinstance(type_sig, CorLibTypeSig):
            return self._read_corlib(type_sig.element_type)

        if isinstance(type_sig, ClassSig):
            # In attribute args, the only CLASS that appears is System.Type
            # (encoded as a SerString of the type name) or System.String
            # (which would be a CorLibTypeSig anyway).
            return TypeName(name=self._read_serstring() or "")

        if isinstance(type_sig, ValueTypeSig):
            # Likely an enum: read its underlying integer.
            return self._read_enum(type_sig)

        if isinstance(type_sig, GenericInstSig):
            # Rare in attribute signatures; recurse on the underlying.
            return self._read_elem(type_sig.generic_type)

        # Boxed (Object) — caller sees ElementType byte + value.
        if type_sig.element_type == ElementType.OBJECT:
            return self._read_boxed()

        raise ValueError(
            f"Unsupported attribute argument type: {type_sig!r}"
        )

    def _read_corlib(self, et: ElementType) -> Any:
        if et == ElementType.BOOLEAN:
            return bool(self._read_u8())
        if et == ElementType.CHAR:
            return chr(self._read_u16())
        if et == ElementType.I1:
            return struct.unpack_from("<b", self._read(1))[0]
        if et == ElementType.U1:
            return self._read_u8()
        if et == ElementType.I2:
            return struct.unpack_from("<h", self._read(2))[0]
        if et == ElementType.U2:
            return self._read_u16()
        if et == ElementType.I4:
            return struct.unpack_from("<i", self._read(4))[0]
        if et == ElementType.U4:
            return self._read_u32()
        if et == ElementType.I8:
            return struct.unpack_from("<q", self._read(8))[0]
        if et == ElementType.U8:
            return struct.unpack_from("<Q", self._read(8))[0]
        if et == ElementType.R4:
            return struct.unpack_from("<f", self._read(4))[0]
        if et == ElementType.R8:
            return struct.unpack_from("<d", self._read(8))[0]
        if et == ElementType.STRING:
            return self._read_serstring()
        if et == ElementType.OBJECT:
            return self._read_boxed()
        raise ValueError(f"Unsupported corlib element 0x{int(et):02x}")

    def _read_enum(self, type_sig: TypeSig) -> Any:
        """Decode an enum-typed FixedArg: read the underlying integer.

        We don't always know the underlying width; the convention is that
        attribute enum args are I4-sized, which holds for the vast
        majority of real-world enums. Future improvement: look up the
        enum TypeDef's instance field to get the actual underlying type.
        """
        type_name = (
            type_sig.type_def_or_ref.full_name
            if type_sig.type_def_or_ref is not None
            else "<enum>"
        )
        underlying = self._lookup_enum_underlying(type_sig.type_def_or_ref)
        if underlying is not None:
            return EnumValue(
                type_name=type_name,
                value=self._read_corlib(underlying),
            )
        return EnumValue(
            type_name=type_name,
            value=self._read_corlib(ElementType.I4),
        )

    def _lookup_enum_underlying(self, type_obj) -> ElementType | None:
        """Find the underlying primitive of an enum TypeDef (its first
        instance field's signature element type)."""
        if type_obj is None or not hasattr(type_obj, "fields"):
            return None
        try:
            from .signatures import SignatureParser, SignatureReader

            parser = SignatureParser(self.module.blob_heap, module=self.module)
            for f in type_obj.fields:
                if f.name == "value__" or not (f.flags & 0x10):  # not Static
                    sig = f.signature
                    if not sig:
                        continue
                    r = SignatureReader(sig)
                    r.read_byte()  # FIELD calling convention
                    underlying = parser._read_type_sig(r)
                    if isinstance(underlying, CorLibTypeSig):
                        return underlying.element_type
        except Exception:
            return None
        return None

    def _read_boxed(self) -> Any:
        """Read an ``object``-typed argument: tag byte selects type."""
        tag = self._read_u8()
        if tag == 0x50:  # SERIALIZATION_TYPE_TYPE
            return TypeName(name=self._read_serstring() or "")
        if tag == 0x51:  # SERIALIZATION_TYPE_TAGGED_OBJECT
            # Should be impossible at the top level; recurse.
            return self._read_boxed()
        if tag == 0x55:  # SERIALIZATION_TYPE_ENUM
            enum_name = self._read_serstring() or "<enum>"
            return EnumValue(
                type_name=enum_name,
                value=self._read_corlib(ElementType.I4),
            )
        if tag == 0x1D:  # SZARRAY
            inner_tag = self._read_u8()
            length = self._read_u32()
            if length == 0xFFFFFFFF:
                return None
            return [
                self._read_typed_value(inner_tag) for _ in range(length)
            ]
        return self._read_typed_value(tag)

    def _read_typed_value(self, tag: int) -> Any:
        try:
            return self._read_corlib(ElementType(tag))
        except ValueError:
            raise ValueError(
                f"Unsupported boxed element tag 0x{tag:02x}"
            )

    # ------------------------------------------------------------------
    # NamedArg
    # ------------------------------------------------------------------
    def _read_named_arg(self) -> NamedArgument:
        kind = self._read_u8()  # 0x53 field, 0x54 property
        is_field = kind == 0x53
        type_tag = self._read_u8()
        type_sig = self._named_arg_type(type_tag)
        name = self._read_serstring() or ""
        value = self._read_fixed_arg(type_sig)
        return NamedArgument(is_field=is_field, name=name, value=value)

    def _named_arg_type(self, tag: int) -> TypeSig:
        """Build a TypeSig for a NamedArg's FieldOrPropType byte."""
        if tag == 0x55:  # ENUM: SerString of enum's full name
            enum_name = self._read_serstring() or "<enum>"
            from .signatures import _NamedTypeRef

            return ValueTypeSig(_NamedTypeRef(full_name=enum_name))
        if tag == 0x50:  # TYPE
            return ClassSig(None)  # decoded as SerString in _read_elem
        if tag == 0x51:  # TAGGED_OBJECT (boxed)
            return CorLibTypeSig(ElementType.OBJECT, "object")
        if tag == 0x1D:  # SZARRAY
            inner = self._read_u8()
            return SZArraySig(self._named_arg_type(inner))
        try:
            et = ElementType(tag)
        except ValueError:
            raise ValueError(f"Unknown named-arg type tag 0x{tag:02x}")
        return _corlib_for(et)


def _corlib_for(et: ElementType) -> TypeSig:
    """Build a CorLibTypeSig stub for one of the primitive element types."""
    name_map = {
        ElementType.BOOLEAN: "bool",
        ElementType.CHAR: "char",
        ElementType.I1: "sbyte",
        ElementType.U1: "byte",
        ElementType.I2: "short",
        ElementType.U2: "ushort",
        ElementType.I4: "int",
        ElementType.U4: "uint",
        ElementType.I8: "long",
        ElementType.U8: "ulong",
        ElementType.R4: "float",
        ElementType.R8: "double",
        ElementType.STRING: "string",
        ElementType.OBJECT: "object",
    }
    return CorLibTypeSig(et, name_map.get(et, str(et)))
