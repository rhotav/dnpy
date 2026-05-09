"""
Type definitions and references.
"""

from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import IntFlag
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .members import EventDef, FieldDef, MethodDef, PropertyDef

from ..metadata.tokens import Token

__all__ = [
    "TypeAttributes",
    "GenericParamAttributes",
    "ClassLayout",
    "MethodImpl",
    "GenericParam",
    "TypeDef",
    "TypeRef",
]


class GenericParamAttributes(IntFlag):
    """Generic parameter attributes (ECMA-335 II.23.1.7)."""

    VarianceMask = 0x0003
    NonVariant = 0x0000
    Covariant = 0x0001
    Contravariant = 0x0002

    SpecialConstraintMask = 0x001C
    ReferenceTypeConstraint = 0x0004  # `class` constraint
    NotNullableValueTypeConstraint = 0x0008  # `struct` constraint
    DefaultConstructorConstraint = 0x0010  # `new()` constraint


@dataclass(frozen=True, slots=True)
class ClassLayout:
    """Explicit class layout (ECMA-335 II.22.8).

    Present only for types whose ``flags`` include ``ExplicitLayout`` or
    ``SequentialLayout`` and that have a row in the ClassLayout table.
    """

    packing_size: int  # bytes; 0 means "use default for the platform"
    class_size: int  # total size in bytes; 0 means "natural"


@dataclass(frozen=True, slots=True)
class MethodImpl:
    """Explicit method override (ECMA-335 II.22.27).

    ``body`` is the method on the implementing type (a ``MethodDef``
    token). ``declaration`` is the method being overridden — typically a
    ``MemberRef`` to an interface method or a virtual base-class method.
    """

    body: Token  # MethodDefOrRef -> MethodDef or MemberRef
    declaration: Token  # MethodDefOrRef -> MethodDef or MemberRef


@dataclass(slots=True)
class GenericParam:
    """A generic type / method parameter (ECMA-335 II.22.20).

    ``number`` is the zero-based index (so ``T0`` / ``!0``).
    ``constraints`` is a list of TypeDefOrRef tokens — one per
    GenericParamConstraint row whose Owner points back at this parameter.
    """

    token: Token  # GenericParam token
    number: int
    flags: GenericParamAttributes
    name: str
    constraints: list[Token] = field(default_factory=list)

    @property
    def is_covariant(self) -> bool:
        return (
            self.flags & GenericParamAttributes.VarianceMask
        ) == GenericParamAttributes.Covariant

    @property
    def is_contravariant(self) -> bool:
        return (
            self.flags & GenericParamAttributes.VarianceMask
        ) == GenericParamAttributes.Contravariant

    @property
    def has_reference_type_constraint(self) -> bool:
        return bool(
            self.flags & GenericParamAttributes.ReferenceTypeConstraint
        )

    @property
    def has_value_type_constraint(self) -> bool:
        return bool(
            self.flags
            & GenericParamAttributes.NotNullableValueTypeConstraint
        )

    @property
    def has_default_ctor_constraint(self) -> bool:
        return bool(
            self.flags & GenericParamAttributes.DefaultConstructorConstraint
        )

    def __str__(self) -> str:
        return self.name or f"T{self.number}"


class TypeAttributes(IntFlag):
    """Type attributes (ECMA-335 II.23.1.15)."""

    # Visibility attributes
    NotPublic = 0x00000000
    Public = 0x00000001
    NestedPublic = 0x00000002
    NestedPrivate = 0x00000003
    NestedFamily = 0x00000004
    NestedAssembly = 0x00000005
    NestedFamANDAssem = 0x00000006
    NestedFamORAssem = 0x00000007
    VisibilityMask = 0x00000007

    # Layout attributes
    AutoLayout = 0x00000000
    SequentialLayout = 0x00000008
    ExplicitLayout = 0x00000010
    LayoutMask = 0x00000018

    # Class semantics attributes
    Class = 0x00000000
    Interface = 0x00000020
    ClassSemanticsMask = 0x00000020

    # Special semantics
    Abstract = 0x00000080
    Sealed = 0x00000100
    SpecialName = 0x00000400

    # Implementation attributes
    Import = 0x00001000
    Serializable = 0x00002000
    WindowsRuntime = 0x00004000

    # String formatting attributes
    AnsiClass = 0x00000000
    UnicodeClass = 0x00010000
    AutoClass = 0x00020000
    CustomFormatClass = 0x00030000
    StringFormatMask = 0x00030000

    # Initialization attributes
    BeforeFieldInit = 0x00100000

    # Additional flags
    RTSpecialName = 0x00000800
    HasSecurity = 0x00040000
    IsTypeForwarder = 0x00200000


@dataclass(slots=True)
class TypeDef:
    """Type definition (ECMA-335 II.22.37)."""

    token: Token
    flags: TypeAttributes
    name: str
    namespace: str
    extends: Token | None = None
    field_list: Token | None = None
    _method_list: Token | None = None

    # for resolution
    fields: list["FieldDef"] = field(default_factory=list)
    methods: list["MethodDef"] = field(default_factory=list)
    properties: list["PropertyDef"] = field(default_factory=list)
    events: list["EventDef"] = field(default_factory=list)

    # Implemented interfaces (TypeDefOrRef tokens from the InterfaceImpl table).
    interfaces: list[Token] = field(default_factory=list)

    # Enclosing type for nested types (TypeDef token from the NestedClass table).
    declaring_type: Token | None = None

    # Explicit packing/size from the ClassLayout table, if present.
    class_layout: ClassLayout | None = None

    # Explicit method overrides (MethodImpl rows where Class == this TypeDef).
    method_impls: list[MethodImpl] = field(default_factory=list)

    # Generic type parameters in declaration order (T0, T1, ...).
    generic_parameters: list[GenericParam] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        """Get the full type name (namespace + name)."""
        if self.namespace:
            return f"{self.namespace}.{self.name}"
        return self.name

    @property
    def is_public(self) -> bool:
        """Check if type is public."""
        visibility = self.flags & TypeAttributes.VisibilityMask
        return visibility == TypeAttributes.Public

    @property
    def is_nested(self) -> bool:
        """Check if type is nested."""
        visibility = self.flags & TypeAttributes.VisibilityMask
        return visibility >= TypeAttributes.NestedPublic

    @property
    def is_interface(self) -> bool:
        """Check if type is an interface."""
        return bool(self.flags & TypeAttributes.Interface)

    @property
    def is_abstract(self) -> bool:
        """Check if type is abstract."""
        return bool(self.flags & TypeAttributes.Abstract)

    @property
    def is_sealed(self) -> bool:
        """Check if type is sealed."""
        return bool(self.flags & TypeAttributes.Sealed)

    def find_method(self, name: str) -> Optional["MethodDef"]:
        """Find a method by name."""
        for method in self.methods:
            if method.name == name:
                return method
        return None

    def __iter__(self) -> Iterator["MethodDef"]:
        """Iterate over methods in this type."""
        return iter(self.methods)

    def __str__(self) -> str:
        """Return the full type name for display."""
        return self.full_name


@dataclass(frozen=True, slots=True)
class TypeRef:
    """Type reference (ECMA-335 II.22.38)."""

    token: Token
    resolution_scope: Token | None
    name: str
    namespace: str

    @property
    def full_name(self) -> str:
        """Get the full type name (namespace + name)."""
        if self.namespace:
            return f"{self.namespace}.{self.name}"
        return self.name

    def __str__(self) -> str:
        """Return the full type name for display."""
        return self.full_name


@dataclass(frozen=True, slots=True)
class TypeSpec:
    """Type specification (ECMA-335 II.22.39)."""

    token: Token
    signature: bytes
