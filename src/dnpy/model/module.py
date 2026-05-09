"""
Module definition - the main entry point for loading .NET assemblies.
"""

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from ..metadata.custom_attributes import CustomAttribute
from ..metadata.il import CilBody, CilBodyParser
from ..metadata.metadata import BinaryReader, MetadataRoot, TableHeap
from ..metadata.streams import BlobHeap, GuidHeap, StringsHeap, UserStringHeap
from ..metadata.tokens import (
    CodedIndexType,
    Token,
    TokenType,
    decode_coded_index,
)
from ..pe import DotNetPE
from .assembly import (
    Assembly,
    AssemblyAttributes,
    AssemblyRef,
    ExportedType,
    FileAttributes,
    FileRef,
    ManifestResource,
    ManifestResourceAttributes,
)
from .resolver import AssemblyResolver, RuntimeAssemblyResolver
from .types import GenericParam, GenericParamAttributes, MethodImpl, TypeDef, TypeRef

if TYPE_CHECKING:
    from .members import MethodDef

__all__ = [
    "ModuleDef",
    "Module",
]


@dataclass(slots=True)
class ModuleDef:
    """Module definition (ECMA-335 II.22.30)"""

    token: Token
    generation: int
    name: str
    mvid: uuid.UUID | None  # GUID index
    enc_id: uuid.UUID | None  # GUID index
    enc_base_id: uuid.UUID | None  # GUID index


class Module:
    """
    Represents a .NET module/assembly.

    This is the main entry point for loading and working with .NET binaries.
    """

    def __init__(self):
        self.pe: DotNetPE | None = None
        self.metadata_root: MetadataRoot | None = None
        self.table_heap: TableHeap | None = None
        self.strings_heap: StringsHeap | None = None
        self.user_strings_heap: UserStringHeap | None = None
        self.blob_heap: BlobHeap | None = None
        self.guid_heap: GuidHeap | None = None

        # Store path for method body parsing
        self.path: str | Path | None = None

        # Cached objects
        self._module_def: ModuleDef | None = None
        self._assembly: Assembly | None = None
        self._types: list[TypeDef] | None = None
        self._type_refs: list[TypeRef] | None = None
        self._assembly_refs: "list[AssemblyRef] | None" = None
        self._resources: "list[ManifestResource] | None" = None
        self._custom_attributes: "list[CustomAttribute] | None" = None
        self._custom_attributes_by_parent: "dict | None" = None
        self._files: "list[FileRef] | None" = None
        self._exported_types: "list[ExportedType] | None" = None
        self._operand_resolver = None

        # Cross-assembly resolver. Defaults to a runtime-search resolver
        # that knows about the loaded assembly's directory; callers can
        # swap in their own (e.g. for a sandboxed lookup table).
        self.assembly_resolver: "AssemblyResolver | None" = None

    @classmethod
    def from_path(cls, path: str | Path):
        """Load a module from a file path."""
        module = cls()
        module._load_from_path(path)
        return module

    @classmethod
    def from_bytes(cls, data: bytes):
        """Load a module from bytes."""
        module = cls()
        module._load_from_bytes(data)
        return module

    def _load_from_path(self, path: str | Path):
        """Load module from file path."""
        self.path = path  # Store path for method body parsing
        self.pe = DotNetPE.from_path(path)
        self._parse_metadata()

    def _load_from_bytes(self, data: bytes):
        """Load module from bytes."""
        self.pe = DotNetPE.from_bytes(data)
        self._parse_metadata()

    def _parse_metadata(self):
        """Parse NET metadata."""
        if not self.pe:
            raise RuntimeError("PE not loaded")

        # Get metadata bytes
        metadata_bytes = self.pe.get_metadata_bytes()

        # Parse metadata root
        self.metadata_root = MetadataRoot.parse(metadata_bytes)

        # Find and parse streams
        for stream in self.metadata_root.streams:
            stream_data = metadata_bytes[
                stream.offset : stream.offset + stream.size
            ]

            if stream.name in ("#~", "#-"):
                self.table_heap = TableHeap(
                    stream_data, optimized=(stream.name == "#~")
                )
            elif stream.name == "#Strings":
                self.strings_heap = StringsHeap(stream_data)
            elif stream.name == "#US":
                self.user_strings_heap = UserStringHeap(stream_data)
            elif stream.name == "#Blob":
                self.blob_heap = BlobHeap(stream_data)
            elif stream.name == "#GUID":
                self.guid_heap = GuidHeap(stream_data)

    @property
    def module_def(self):
        """Get the module definition."""
        if self._module_def is None:
            self._module_def = self._parse_module_def()
        return self._module_def

    def _parse_module_def(self):
        """Parse the module definition from metadata."""
        if not self.table_heap:
            raise RuntimeError("Metadata not loaded")

        # Module table should have exactly one row
        row_data = self.table_heap.get_table_data(TokenType.Module, 1)
        if not row_data:
            raise ValueError("Module table is empty")

        reader = BinaryReader(row_data)
        generation = reader.read_uint16()
        name_index = (
            reader.read_uint32()
            if self.table_heap.string_index_size == 4
            else reader.read_uint16()
        )
        mvid_index = (
            reader.read_uint32()
            if self.table_heap.guid_index_size == 4
            else reader.read_uint16()
        )
        enc_id_index = (
            reader.read_uint32()
            if self.table_heap.guid_index_size == 4
            else reader.read_uint16()
        )
        enc_base_id_index = (
            reader.read_uint32()
            if self.table_heap.guid_index_size == 4
            else reader.read_uint16()
        )

        name = (
            self.strings_heap.get_string(name_index)
            if self.strings_heap
            else ""
        )
        mvid = (
            self.guid_heap.get_guid(mvid_index)
            if self.guid_heap and mvid_index > 0
            else None
        )
        enc_id = (
            self.guid_heap.get_guid(enc_id_index)
            if self.guid_heap and enc_id_index > 0
            else None
        )
        enc_base_id = (
            self.guid_heap.get_guid(enc_base_id_index)
            if self.guid_heap and enc_base_id_index > 0
            else None
        )

        return ModuleDef(
            token=Token(TokenType.Module, 1),
            generation=generation,
            name=name,
            mvid=mvid,
            enc_id=enc_id,
            enc_base_id=enc_base_id,
        )

    @property
    def assembly(self) -> Assembly | None:
        """Get the assembly definition (if this module is an assembly)."""
        if (
            self._assembly is None
            and self.table_heap
            and self.table_heap.get_table_row_count(TokenType.Assembly) > 0
        ):
            try:
                self._assembly = self._parse_assembly()
            except ValueError:
                # No assembly table or empty - this is just a module
                self._assembly = None
        return self._assembly

    def _parse_assembly(self) -> Assembly:
        """Parse the assembly definition from metadata."""
        if not self.table_heap:
            raise RuntimeError("Metadata not loaded")

        row_data = self.table_heap.get_table_data(TokenType.Assembly, 1)
        if not row_data:
            raise ValueError("Assembly table is empty")

        reader = BinaryReader(row_data)
        hash_alg_id = reader.read_uint32()
        major_version = reader.read_uint16()
        minor_version = reader.read_uint16()
        build_number = reader.read_uint16()
        revision_number = reader.read_uint16()
        flags = reader.read_uint32()
        public_key_index = (
            reader.read_uint32()
            if self.table_heap.blob_index_size == 4
            else reader.read_uint16()
        )
        name_index = (
            reader.read_uint32()
            if self.table_heap.string_index_size == 4
            else reader.read_uint16()
        )
        culture_index = (
            reader.read_uint32()
            if self.table_heap.string_index_size == 4
            else reader.read_uint16()
        )

        name = (
            self.strings_heap.get_string(name_index)
            if self.strings_heap
            else ""
        )
        culture = (
            self.strings_heap.get_string(culture_index)
            if self.strings_heap
            else ""
        )
        public_key = (
            self.blob_heap.get_blob(public_key_index)
            if self.blob_heap and public_key_index > 0
            else None
        )

        return Assembly(
            token=Token(TokenType.Assembly, 1),
            hash_alg_id=hash_alg_id,
            major_version=major_version,
            minor_version=minor_version,
            build_number=build_number,
            revision_number=revision_number,
            flags=flags,
            public_key=public_key,
            name=name,
            culture=culture,
        )

    @property
    def custom_attributes(self) -> "list[CustomAttribute]":
        """All CustomAttribute rows from this module's metadata."""
        if self._custom_attributes is None:
            self._parse_custom_attributes()
        return self._custom_attributes  # type: ignore[return-value]

    def get_custom_attributes(
        self, target_token: "int | Token"
    ) -> "list[CustomAttribute]":
        """All custom attributes whose Parent == ``target_token``."""
        if self._custom_attributes_by_parent is None:
            self._parse_custom_attributes()
        key = (
            target_token
            if isinstance(target_token, int)
            else target_token.to_uint32()
        )
        return list(
            self._custom_attributes_by_parent.get(key, [])  # type: ignore[union-attr]
        )

    def _parse_custom_attributes(self) -> None:
        """Parse the CustomAttribute table once and bucket by parent token.

        ECMA-335 II.22.10 row layout:
          Parent (HasCustomAttribute coded)
          Type   (CustomAttributeType coded; MethodDef or MemberRef of ctor)
          Value  (blob)
        """
        attrs: list[CustomAttribute] = []
        by_parent: dict[int, list[CustomAttribute]] = {}
        if not self.table_heap or not self.blob_heap:
            self._custom_attributes = attrs
            self._custom_attributes_by_parent = by_parent
            return

        row_count = self.table_heap.get_table_row_count(
            TokenType.CustomAttribute
        )
        if row_count == 0:
            self._custom_attributes = attrs
            self._custom_attributes_by_parent = by_parent
            return

        parent_size = self.table_heap.coded_index_size(
            CodedIndexType.HasCustomAttribute
        )
        type_size = self.table_heap.coded_index_size(
            CodedIndexType.CustomAttributeType
        )

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.CustomAttribute, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            parent_value = (
                reader.read_uint32()
                if parent_size == 4
                else reader.read_uint16()
            )
            type_value = (
                reader.read_uint32()
                if type_size == 4
                else reader.read_uint16()
            )
            blob_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )

            try:
                parent_token = decode_coded_index(
                    CodedIndexType.HasCustomAttribute, parent_value
                )
            except ValueError:
                continue
            try:
                ctor_token = decode_coded_index(
                    CodedIndexType.CustomAttributeType, type_value
                )
            except ValueError:
                continue

            value_blob = (
                self.blob_heap.get_blob(blob_index)
                if blob_index > 0
                else b""
            )
            type_name = self._resolve_attribute_type_name(ctor_token)

            ca = CustomAttribute(
                constructor_token=ctor_token,
                parent_token=parent_token,
                value=value_blob,
                type_name=type_name,
                _module=self,
            )
            attrs.append(ca)
            by_parent.setdefault(parent_token.to_uint32(), []).append(ca)

        self._custom_attributes = attrs
        self._custom_attributes_by_parent = by_parent

    def _resolve_attribute_type_name(self, ctor_token: Token) -> str:
        """Get the declaring type name of a custom-attribute constructor.

        ``ctor_token`` is either a MethodDef row in this module or a
        MemberRef whose ``class_`` points at the attribute type.
        """
        try:
            if ctor_token.table == TokenType.MethodDef:
                owner = self._find_method_owner(ctor_token.rid)
                return owner or ""
            if ctor_token.table == TokenType.MemberRef:
                ref = self.find_member_ref_by_token(ctor_token.to_uint32())
                if ref is not None and ref.class_ is not None:
                    name = self.resolve_token(ref.class_.to_uint32())
                    return name if not name.startswith("0x") else ""
        except Exception:
            pass
        return ""

    def _lookup_constructor_sig(self, ctor_token: Token):
        """Return the parsed MethodSig for the constructor referenced by a
        custom-attribute row, or ``None`` if it can't be resolved.
        """
        from ..metadata.signatures import SignatureParser

        if not self.blob_heap:
            return None
        parser = SignatureParser(self.blob_heap, module=self)

        if ctor_token.table == TokenType.MethodDef:
            row_data = self.table_heap.get_table_data(
                TokenType.MethodDef, ctor_token.rid
            )
            if not row_data:
                return None
            reader = BinaryReader(row_data)
            reader.skip(4 + 2 + 2)  # rva + impl_flags + flags
            reader.skip(self.table_heap.string_index_size)  # name
            sig_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )
            if sig_index == 0:
                return None
            try:
                return parser.parse_method_sig(sig_index)
            except Exception:
                return None

        if ctor_token.table == TokenType.MemberRef:
            ref = self.find_member_ref_by_token(ctor_token.to_uint32())
            if ref is None or not ref.signature:
                return None
            try:
                return parser._parse_method_sig_from_data(ref.signature)
            except Exception:
                return None

        return None

    @property
    def resources(self) -> list[ManifestResource]:
        """All ManifestResource rows from this module's metadata."""
        if self._resources is None:
            self._resources = self._parse_manifest_resources()
        return self._resources

    def _parse_manifest_resources(self) -> list[ManifestResource]:
        """Parse the ManifestResource table (ECMA-335 II.22.24)."""
        if not self.table_heap:
            return []
        row_count = self.table_heap.get_table_row_count(
            TokenType.ManifestResource
        )
        if row_count == 0:
            return []

        impl_size = self.table_heap.coded_index_size(
            CodedIndexType.Implementation
        )

        out: list[ManifestResource] = []
        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.ManifestResource, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            offset = reader.read_uint32()
            flags = reader.read_uint32()
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            impl_value = (
                reader.read_uint32()
                if impl_size == 4
                else reader.read_uint16()
            )

            name = (
                self.strings_heap.get_string(name_index)
                if self.strings_heap
                else ""
            )
            implementation: Token | None = None
            if impl_value != 0:
                try:
                    decoded = decode_coded_index(
                        CodedIndexType.Implementation, impl_value
                    )
                    if decoded.rid != 0:
                        implementation = decoded
                except ValueError:
                    pass

            out.append(
                ManifestResource(
                    token=Token(TokenType.ManifestResource, rid),
                    offset=offset,
                    flags=ManifestResourceAttributes(flags),
                    name=name,
                    implementation=implementation,
                    _module=self,
                )
            )
        return out

    def _read_embedded_resource(self, offset: int) -> bytes | None:
        """Extract an embedded resource at ``resources_rva + offset``.

        The .NET resource section stores each embedded resource as a 4-byte
        little-endian length followed by that many bytes (II.25.3.3).
        """
        if not self.pe:
            return None
        net = self.pe.net_header
        if net.resources_rva == 0 or net.resources_size == 0:
            return None
        if offset < 0 or offset + 4 > net.resources_size:
            return None

        try:
            header = self.pe._pe.get_data(net.resources_rva + offset, 4)
        except Exception:
            return None
        if len(header) < 4:
            return None
        length = int.from_bytes(header, "little")
        if length < 0 or offset + 4 + length > net.resources_size:
            return None
        try:
            return self.pe._pe.get_data(
                net.resources_rva + offset + 4, length
            )
        except Exception:
            return None

    def _default_assembly_resolver(self) -> AssemblyResolver:
        """Build (and cache) a default :class:`RuntimeAssemblyResolver`."""
        resolver = RuntimeAssemblyResolver()
        resolver.register_owner(self)
        self.assembly_resolver = resolver
        return resolver

    def resolve_assembly_ref(
        self, ref: "AssemblyRef | int"
    ) -> "Module | None":
        """Resolve an :class:`AssemblyRef` (or its token int) to a Module.

        Uses :attr:`assembly_resolver` if set, otherwise constructs a
        :class:`RuntimeAssemblyResolver` rooted at this module's
        directory.
        """
        if isinstance(ref, int):
            rid = ref & 0xFFFFFF
            for ar in self.assembly_refs:
                if ar.token.rid == rid:
                    ref = ar
                    break
            else:
                return None
        resolver = self.assembly_resolver or self._default_assembly_resolver()
        return resolver.resolve(ref)

    def follow_type_forwarder(
        self, namespace: str, name: str
    ) -> "tuple[Module, TypeDef] | None":
        """If ``namespace.name`` is exported as a type forwarder from this
        module, follow it and return ``(target_module, type_def)`` once
        the type is found in the target assembly.

        Returns ``None`` if the type isn't forwarded, the target
        assembly can't be resolved, or the type doesn't exist there.
        """
        for et in self.exported_types:
            if (
                et.is_type_forwarder
                and et.name == name
                and et.namespace == namespace
                and et.implementation is not None
                and et.implementation.table == TokenType.AssemblyRef
            ):
                target = self.resolve_assembly_ref(et.implementation.rid)
                if target is None:
                    return None
                # Look up the type in the target module, recursively
                # following its own forwarders if necessary.
                full = f"{namespace}.{name}" if namespace else name
                td = target.find_type(full)
                if td is not None:
                    return target, td
                return target.follow_type_forwarder(namespace, name)
        return None

    @property
    def files(self) -> list[FileRef]:
        """Sibling modules / external files of this assembly (File table)."""
        if self._files is None:
            self._files = self._parse_files()
        return self._files

    def _parse_files(self) -> list[FileRef]:
        """Parse the File table (ECMA-335 II.22.19)."""
        out: list[FileRef] = []
        if not self.table_heap or not self.strings_heap:
            return out
        row_count = self.table_heap.get_table_row_count(TokenType.File)
        if row_count == 0:
            return out
        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(TokenType.File, rid)
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            flags = reader.read_uint32()
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            hash_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )
            name = self.strings_heap.get_string(name_index) or ""
            hash_value = (
                self.blob_heap.get_blob(hash_index)
                if self.blob_heap and hash_index > 0
                else None
            )
            out.append(
                FileRef(
                    token=Token(TokenType.File, rid),
                    flags=FileAttributes(flags),
                    name=name,
                    hash_value=hash_value,
                )
            )
        return out

    @property
    def exported_types(self) -> list[ExportedType]:
        """ExportedType rows: type forwarders + multi-module exports."""
        if self._exported_types is None:
            self._exported_types = self._parse_exported_types()
        return self._exported_types

    def _parse_exported_types(self) -> list[ExportedType]:
        """Parse the ExportedType table (ECMA-335 II.22.14)."""
        out: list[ExportedType] = []
        if not self.table_heap or not self.strings_heap:
            return out
        row_count = self.table_heap.get_table_row_count(
            TokenType.ExportedType
        )
        if row_count == 0:
            return out

        impl_size = self.table_heap.coded_index_size(
            CodedIndexType.Implementation
        )

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.ExportedType, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            flags = reader.read_uint32()
            type_def_id = reader.read_uint32()
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            namespace_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            impl_value = (
                reader.read_uint32()
                if impl_size == 4
                else reader.read_uint16()
            )

            name = self.strings_heap.get_string(name_index) or ""
            namespace = (
                self.strings_heap.get_string(namespace_index)
                if namespace_index > 0
                else ""
            )

            implementation: Token | None = None
            if impl_value != 0:
                try:
                    decoded = decode_coded_index(
                        CodedIndexType.Implementation, impl_value
                    )
                    if decoded.rid != 0:
                        implementation = decoded
                except ValueError:
                    pass

            out.append(
                ExportedType(
                    token=Token(TokenType.ExportedType, rid),
                    flags=flags,
                    type_def_id=type_def_id,
                    name=name,
                    namespace=namespace,
                    implementation=implementation,
                )
            )
        return out

    @property
    def assembly_refs(self) -> list[AssemblyRef]:
        """All AssemblyRef rows from this module's metadata."""
        if self._assembly_refs is None:
            self._assembly_refs = self._parse_assembly_refs()
        return self._assembly_refs

    def _parse_assembly_refs(self) -> list[AssemblyRef]:
        """Parse the AssemblyRef table (ECMA-335 II.22.5)."""
        if not self.table_heap:
            return []

        row_count = self.table_heap.get_table_row_count(TokenType.AssemblyRef)
        if row_count == 0:
            return []

        refs: list[AssemblyRef] = []
        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.AssemblyRef, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            major = reader.read_uint16()
            minor = reader.read_uint16()
            build = reader.read_uint16()
            revision = reader.read_uint16()
            flags = reader.read_uint32()
            pkot_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            culture_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            hash_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )

            name = (
                self.strings_heap.get_string(name_index)
                if self.strings_heap
                else ""
            )
            culture = (
                self.strings_heap.get_string(culture_index)
                if self.strings_heap and culture_index > 0
                else ""
            )
            pkot = (
                self.blob_heap.get_blob(pkot_index)
                if self.blob_heap and pkot_index > 0
                else None
            )
            hash_value = (
                self.blob_heap.get_blob(hash_index)
                if self.blob_heap and hash_index > 0
                else None
            )

            refs.append(
                AssemblyRef(
                    token=Token(TokenType.AssemblyRef, rid),
                    major_version=major,
                    minor_version=minor,
                    build_number=build,
                    revision_number=revision,
                    flags=AssemblyAttributes(flags),
                    public_key_or_token=pkot,
                    name=name,
                    culture=culture,
                    hash_value=hash_value,
                )
            )
        return refs

    @property
    def types(self) -> list[TypeDef]:
        """Get all type definitions in this module."""
        if self._types is None:
            self._types = self._parse_types()
        return self._types

    def _parse_types(self) -> list[TypeDef]:
        """Parse type definitions from metadata."""
        if not self.table_heap:
            return []

        types: list[TypeDef] = []
        row_count = self.table_heap.get_table_row_count(TokenType.TypeDef)

        for row in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(TokenType.TypeDef, row)
            if not row_data:
                continue

            reader = BinaryReader(row_data)
            flags = reader.read_uint32()
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            namespace_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )

            # Read extends (TypeDefOrRef coded index)
            extends_value = (
                reader.read_uint32()
                if self._coded_index_size(CodedIndexType.TypeDefOrRef) == 4
                else reader.read_uint16()
            )
            extends_token = None
            if extends_value != 0:
                extends_token = decode_coded_index(
                    CodedIndexType.TypeDefOrRef, extends_value
                )

            # Read field and method list tokens
            field_list = Token(
                TokenType.Field,
                (
                    reader.read_uint32()
                    if self._uses_4_byte_table_index(TokenType.Field)
                    else reader.read_uint16()
                ),
            )
            method_list = Token(
                TokenType.MethodDef,
                (
                    reader.read_uint32()
                    if self._uses_4_byte_table_index(TokenType.MethodDef)
                    else reader.read_uint16()
                ),
            )

            name = (
                self.strings_heap.get_string(name_index)
                if self.strings_heap
                else ""
            )
            namespace = (
                self.strings_heap.get_string(namespace_index)
                if self.strings_heap
                else ""
            )

            type_def = TypeDef(
                token=Token(TokenType.TypeDef, row),
                flags=flags,
                name=name,
                namespace=namespace,
                extends=extends_token,
                field_list=field_list if field_list.rid > 0 else None,
                _method_list=method_list if method_list.rid > 0 else None,
            )

            # Parse methods for this type
            type_def.methods = self._parse_methods_for_type(type_def, row)

            # Parse fields for this type
            type_def.fields = self._parse_fields_for_type(type_def, row)

            types.append(type_def)

        types_by_rid = {td.token.rid: td for td in types}
        self._populate_interface_impls(types_by_rid)
        self._populate_nested_classes(types_by_rid)
        self._populate_properties_and_events(types_by_rid)
        self._populate_pinvoke_imports(types_by_rid)
        self._populate_layouts_and_marshal(types_by_rid)
        self._populate_method_impls(types_by_rid)
        self._populate_generic_parameters(types_by_rid)

        return types

    def _populate_interface_impls(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Scan the InterfaceImpl table and attach interfaces to each TypeDef.

        InterfaceImpl row (ECMA-335 II.22.23):
          Class:     TypeDef table index
          Interface: TypeDefOrRef coded index
        """
        if not self.table_heap:
            return

        row_count = self.table_heap.get_table_row_count(
            TokenType.InterfaceImpl
        )
        if row_count == 0:
            return

        class_index_size = self.table_heap.table_index_size(TokenType.TypeDef)
        iface_index_size = self.table_heap.coded_index_size(
            CodedIndexType.TypeDefOrRef
        )

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.InterfaceImpl, rid
            )
            if not row_data:
                continue

            reader = BinaryReader(row_data)
            class_rid = (
                reader.read_uint32()
                if class_index_size == 4
                else reader.read_uint16()
            )
            iface_value = (
                reader.read_uint32()
                if iface_index_size == 4
                else reader.read_uint16()
            )

            type_def = types_by_rid.get(class_rid)
            if type_def is None or iface_value == 0:
                continue

            try:
                iface_token = decode_coded_index(
                    CodedIndexType.TypeDefOrRef, iface_value
                )
            except ValueError:
                continue

            if iface_token.rid != 0:
                type_def.interfaces.append(iface_token)

    def _populate_nested_classes(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Scan the NestedClass table and set declaring_type on nested types.

        NestedClass row (ECMA-335 II.22.32):
          NestedClass:     TypeDef table index (the inner type)
          EnclosingClass:  TypeDef table index (the outer type)
        """
        if not self.table_heap:
            return

        row_count = self.table_heap.get_table_row_count(TokenType.NestedClass)
        if row_count == 0:
            return

        idx_size = self.table_heap.table_index_size(TokenType.TypeDef)

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.NestedClass, rid
            )
            if not row_data:
                continue

            reader = BinaryReader(row_data)
            nested_rid = (
                reader.read_uint32()
                if idx_size == 4
                else reader.read_uint16()
            )
            enclosing_rid = (
                reader.read_uint32()
                if idx_size == 4
                else reader.read_uint16()
            )

            type_def = types_by_rid.get(nested_rid)
            if type_def is None or enclosing_rid == 0:
                continue

            type_def.declaring_type = Token(TokenType.TypeDef, enclosing_rid)

    def _populate_properties_and_events(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Parse PropertyMap/EventMap/Property/Event/MethodSemantics tables.

        Layouts (ECMA-335):
          PropertyMap (II.22.35): Parent (TypeDef idx), PropertyList (Property idx)
          Property    (II.22.34): Flags(2), Name(string), Type(blob signature)
          EventMap    (II.22.12): Parent (TypeDef idx), EventList (Event idx)
          Event       (II.22.13): EventFlags(2), Name(string), EventType (TypeDefOrRef)
          MethodSemantics (II.22.28): Semantics(2), Method(MethodDef idx),
                                      Association (HasSemantics coded index)
        """
        if not self.table_heap or not self.strings_heap:
            return

        from .members import EventDef, MethodDef, PropertyDef

        # First, build property_rid -> PropertyDef and event_rid -> EventDef
        # while also linking each to its parent TypeDef via PropertyMap/EventMap.
        properties_by_rid: dict[int, PropertyDef] = {}
        events_by_rid: dict[int, EventDef] = {}

        # Use logical row counts so EnC/`#-` streams iterate the redirected
        # range, not the underlying physical rows.
        property_count = self.table_heap.get_logical_row_count(
            TokenType.Property
        )
        event_count = self.table_heap.get_logical_row_count(TokenType.Event)

        if property_count:
            self._populate_properties(
                types_by_rid, properties_by_rid, property_count
            )
        if event_count:
            self._populate_events(types_by_rid, events_by_rid, event_count)

        # Walk MethodSemantics once and link methods.
        if properties_by_rid or events_by_rid:
            self._link_method_semantics(
                types_by_rid, properties_by_rid, events_by_rid
            )

    def _populate_properties(
        self,
        types_by_rid: dict[int, TypeDef],
        properties_by_rid: dict[int, "PropertyDef"],
        property_count: int,
    ) -> None:
        from .members import PropertyDef

        td_idx_size = self.table_heap.table_index_size(TokenType.TypeDef)
        prop_idx_size = self.table_heap.table_index_size(TokenType.Property)

        # Read PropertyMap rows in order so we can compute the [start, next_start)
        # range for each parent.
        map_count = self.table_heap.get_table_row_count(TokenType.PropertyMap)
        map_rows: list[tuple[int, int]] = []  # (parent_td_rid, property_start)
        for rid in range(1, map_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.PropertyMap, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            parent_rid = (
                reader.read_uint32()
                if td_idx_size == 4
                else reader.read_uint16()
            )
            property_start = (
                reader.read_uint32()
                if prop_idx_size == 4
                else reader.read_uint16()
            )
            map_rows.append((parent_rid, property_start))

        # Pre-parse all Property rows.
        for prop_rid in range(1, property_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.Property, prop_rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            flags = reader.read_uint16()
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            sig_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )
            name = self.strings_heap.get_string(name_index) or ""
            signature = (
                self.blob_heap.get_blob(sig_index)
                if self.blob_heap and sig_index > 0
                else b""
            )
            properties_by_rid[prop_rid] = PropertyDef(
                token=Token(TokenType.Property, prop_rid),
                flags=flags,
                name=name,
                type_signature=signature,
            )

        # Attach properties to their parent types using the [start, next_start) ranges.
        for i, (parent_rid, start) in enumerate(map_rows):
            end = (
                map_rows[i + 1][1]
                if i + 1 < len(map_rows)
                else property_count + 1
            )
            type_def = types_by_rid.get(parent_rid)
            if type_def is None:
                continue
            for prop_rid in range(start, end):
                prop = properties_by_rid.get(prop_rid)
                if prop is not None:
                    type_def.properties.append(prop)

    def _populate_events(
        self,
        types_by_rid: dict[int, TypeDef],
        events_by_rid: dict[int, "EventDef"],
        event_count: int,
    ) -> None:
        from .members import EventDef

        td_idx_size = self.table_heap.table_index_size(TokenType.TypeDef)
        ev_idx_size = self.table_heap.table_index_size(TokenType.Event)
        type_or_ref_size = self.table_heap.coded_index_size(
            CodedIndexType.TypeDefOrRef
        )

        map_count = self.table_heap.get_table_row_count(TokenType.EventMap)
        map_rows: list[tuple[int, int]] = []
        for rid in range(1, map_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.EventMap, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            parent_rid = (
                reader.read_uint32()
                if td_idx_size == 4
                else reader.read_uint16()
            )
            event_start = (
                reader.read_uint32()
                if ev_idx_size == 4
                else reader.read_uint16()
            )
            map_rows.append((parent_rid, event_start))

        for ev_rid in range(1, event_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.Event, ev_rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            flags = reader.read_uint16()
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            type_value = (
                reader.read_uint32()
                if type_or_ref_size == 4
                else reader.read_uint16()
            )
            name = self.strings_heap.get_string(name_index) or ""
            event_type: Token | None = None
            if type_value != 0:
                try:
                    decoded = decode_coded_index(
                        CodedIndexType.TypeDefOrRef, type_value
                    )
                    if decoded.rid != 0:
                        event_type = decoded
                except ValueError:
                    pass

            events_by_rid[ev_rid] = EventDef(
                token=Token(TokenType.Event, ev_rid),
                flags=flags,
                name=name,
                event_type=event_type,
            )

        for i, (parent_rid, start) in enumerate(map_rows):
            end = (
                map_rows[i + 1][1]
                if i + 1 < len(map_rows)
                else event_count + 1
            )
            type_def = types_by_rid.get(parent_rid)
            if type_def is None:
                continue
            for ev_rid in range(start, end):
                ev = events_by_rid.get(ev_rid)
                if ev is not None:
                    type_def.events.append(ev)

    def _link_method_semantics(
        self,
        types_by_rid: dict[int, TypeDef],
        properties_by_rid: dict[int, "PropertyDef"],
        events_by_rid: dict[int, "EventDef"],
    ) -> None:
        """Link MethodSemantics rows back to their parent property / event."""
        sem_count = self.table_heap.get_table_row_count(
            TokenType.MethodSemantics
        )
        if sem_count == 0:
            return

        method_idx_size = self.table_heap.table_index_size(TokenType.MethodDef)
        assoc_size = self.table_heap.coded_index_size(
            CodedIndexType.HasSemantics
        )

        # Build method RID -> MethodDef lookup once.
        methods_by_rid: dict[int, "MethodDef"] = {}
        for type_def in types_by_rid.values():
            for m in type_def.methods:
                methods_by_rid[m.token.rid] = m

        # Semantics flags (II.23.1.12)
        SETTER = 0x0001
        GETTER = 0x0002
        OTHER = 0x0004
        ADDON = 0x0008
        REMOVEON = 0x0010
        FIRE = 0x0020

        for rid in range(1, sem_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.MethodSemantics, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            semantics = reader.read_uint16()
            method_rid = (
                reader.read_uint32()
                if method_idx_size == 4
                else reader.read_uint16()
            )
            assoc_value = (
                reader.read_uint32()
                if assoc_size == 4
                else reader.read_uint16()
            )

            method = methods_by_rid.get(method_rid)
            if method is None or assoc_value == 0:
                continue

            try:
                assoc_token = decode_coded_index(
                    CodedIndexType.HasSemantics, assoc_value
                )
            except ValueError:
                continue

            if assoc_token.table == TokenType.Property:
                prop = properties_by_rid.get(assoc_token.rid)
                if prop is None:
                    continue
                if semantics & GETTER:
                    prop.getter = method
                elif semantics & SETTER:
                    prop.setter = method
                else:
                    prop.other_methods.append(method)
            elif assoc_token.table == TokenType.Event:
                ev = events_by_rid.get(assoc_token.rid)
                if ev is None:
                    continue
                if semantics & ADDON:
                    ev.add_method = method
                elif semantics & REMOVEON:
                    ev.remove_method = method
                elif semantics & FIRE:
                    ev.fire_method = method
                else:
                    ev.other_methods.append(method)

    def _populate_generic_parameters(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Populate ``generic_parameters`` on TypeDef and MethodDef.

        GenericParam (II.22.20):
          Number(2), Flags(2), Owner (TypeOrMethodDef coded), Name (string)
        GenericParamConstraint (II.22.21):
          Owner (GenericParam idx), Constraint (TypeDefOrRef coded)
        """
        if not self.table_heap or not self.strings_heap:
            return

        gp_count = self.table_heap.get_table_row_count(
            TokenType.GenericParam
        )
        if gp_count == 0:
            return

        owner_size = self.table_heap.coded_index_size(
            CodedIndexType.TypeOrMethodDef
        )

        # Build lookup for MethodDefs by RID.
        methods_by_rid: dict[int, "MethodDef"] = {}
        for td in types_by_rid.values():
            for m in td.methods:
                methods_by_rid[m.token.rid] = m

        params_by_rid: dict[int, GenericParam] = {}

        for rid in range(1, gp_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.GenericParam, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            number = reader.read_uint16()
            flags = reader.read_uint16()
            owner_value = (
                reader.read_uint32()
                if owner_size == 4
                else reader.read_uint16()
            )
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            name = self.strings_heap.get_string(name_index) or ""

            param = GenericParam(
                token=Token(TokenType.GenericParam, rid),
                number=number,
                flags=GenericParamAttributes(flags),
                name=name,
            )
            params_by_rid[rid] = param

            if owner_value == 0:
                continue
            try:
                owner_token = decode_coded_index(
                    CodedIndexType.TypeOrMethodDef, owner_value
                )
            except ValueError:
                continue

            if owner_token.table == TokenType.TypeDef:
                td = types_by_rid.get(owner_token.rid)
                if td is not None:
                    td.generic_parameters.append(param)
            elif owner_token.table == TokenType.MethodDef:
                m = methods_by_rid.get(owner_token.rid)
                if m is not None:
                    m.generic_parameters.append(param)

        # Keep parameters sorted by their declared Number.
        for td in types_by_rid.values():
            td.generic_parameters.sort(key=lambda p: p.number)
        for m in methods_by_rid.values():
            m.generic_parameters.sort(key=lambda p: p.number)

        # Now wire constraints in.
        gpc_count = self.table_heap.get_table_row_count(
            TokenType.GenericParamConstraint
        )
        if gpc_count == 0 or not params_by_rid:
            return

        gp_idx_size = self.table_heap.table_index_size(
            TokenType.GenericParam
        )
        constraint_size = self.table_heap.coded_index_size(
            CodedIndexType.TypeDefOrRef
        )

        for rid in range(1, gpc_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.GenericParamConstraint, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            owner_rid = (
                reader.read_uint32()
                if gp_idx_size == 4
                else reader.read_uint16()
            )
            constraint_value = (
                reader.read_uint32()
                if constraint_size == 4
                else reader.read_uint16()
            )
            param = params_by_rid.get(owner_rid)
            if param is None or constraint_value == 0:
                continue
            try:
                constraint_token = decode_coded_index(
                    CodedIndexType.TypeDefOrRef, constraint_value
                )
            except ValueError:
                continue
            if constraint_token.rid != 0:
                param.constraints.append(constraint_token)

    def _populate_method_impls(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Walk the MethodImpl table and attach overrides to each TypeDef.

        MethodImpl row (ECMA-335 II.22.27):
          Class:             TypeDef table index
          MethodBody:        MethodDefOrRef coded index
          MethodDeclaration: MethodDefOrRef coded index
        """
        if not self.table_heap:
            return

        row_count = self.table_heap.get_table_row_count(TokenType.MethodImpl)
        if row_count == 0:
            return

        td_idx_size = self.table_heap.table_index_size(TokenType.TypeDef)
        method_size = self.table_heap.coded_index_size(
            CodedIndexType.MethodDefOrRef
        )

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.MethodImpl, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            class_rid = (
                reader.read_uint32()
                if td_idx_size == 4
                else reader.read_uint16()
            )
            body_value = (
                reader.read_uint32()
                if method_size == 4
                else reader.read_uint16()
            )
            decl_value = (
                reader.read_uint32()
                if method_size == 4
                else reader.read_uint16()
            )

            type_def = types_by_rid.get(class_rid)
            if type_def is None or body_value == 0 or decl_value == 0:
                continue

            try:
                body_token = decode_coded_index(
                    CodedIndexType.MethodDefOrRef, body_value
                )
                decl_token = decode_coded_index(
                    CodedIndexType.MethodDefOrRef, decl_value
                )
            except ValueError:
                continue

            type_def.method_impls.append(
                MethodImpl(body=body_token, declaration=decl_token)
            )

    def _populate_pinvoke_imports(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Walk the ImplMap table and attach ImportInfo to each P/Invoke MethodDef.

        ImplMap (ECMA-335 II.22.22):
          MappingFlags(2), MemberForwarded (MemberForwarded coded index),
          ImportName (string), ImportScope (ModuleRef index)
        """
        if not self.table_heap or not self.strings_heap:
            return

        row_count = self.table_heap.get_table_row_count(TokenType.ImplMap)
        if row_count == 0:
            return

        from .members import ImportInfo, PInvokeAttributes

        forwarded_size = self.table_heap.coded_index_size(
            CodedIndexType.MemberForwarded
        )
        moduleref_idx_size = self.table_heap.table_index_size(
            TokenType.ModuleRef
        )

        # Build method RID -> MethodDef lookup once.
        methods_by_rid: dict[int, "MethodDef"] = {}
        for type_def in types_by_rid.values():
            for m in type_def.methods:
                methods_by_rid[m.token.rid] = m

        # ModuleRef name cache.
        module_ref_count = self.table_heap.get_table_row_count(
            TokenType.ModuleRef
        )

        def get_module_ref_name(rid: int) -> str:
            if rid == 0 or rid > module_ref_count:
                return ""
            return self._resolve_module_ref_token(rid)

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.ImplMap, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            mapping_flags = reader.read_uint16()
            forwarded_value = (
                reader.read_uint32()
                if forwarded_size == 4
                else reader.read_uint16()
            )
            name_index = (
                reader.read_uint32()
                if self.table_heap.string_index_size == 4
                else reader.read_uint16()
            )
            scope_rid = (
                reader.read_uint32()
                if moduleref_idx_size == 4
                else reader.read_uint16()
            )

            if forwarded_value == 0:
                continue
            try:
                forwarded_token = decode_coded_index(
                    CodedIndexType.MemberForwarded, forwarded_value
                )
            except ValueError:
                continue

            # Field-level P/Invoke is rare and not modelled here; skip silently.
            if forwarded_token.table != TokenType.MethodDef:
                continue

            method = methods_by_rid.get(forwarded_token.rid)
            if method is None:
                continue

            entry_point = self.strings_heap.get_string(name_index) or ""
            module_name = get_module_ref_name(scope_rid)

            method.import_info = ImportInfo(
                flags=PInvokeAttributes(mapping_flags),
                entry_point=entry_point,
                module_name=module_name,
            )

    def _populate_layouts_and_marshal(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        """Populate ClassLayout / FieldLayout / FieldRva / FieldMarshal data.

        ECMA-335 layouts:
          ClassLayout  (II.22.8):  PackingSize(2), ClassSize(4), Parent(TypeDef)
          FieldLayout  (II.22.16): Offset(4),                    Field(Field)
          FieldRva     (II.22.18): RVA(4),                       Field(Field)
          FieldMarshal (II.22.17): Parent(HasFieldMarshal coded), NativeType(blob)
        """
        if not self.table_heap:
            return

        # Build field RID -> FieldDef lookup once for the field-keyed tables.
        fields_by_rid: dict[int, "FieldDef"] = {}
        for type_def in types_by_rid.values():
            for f in type_def.fields:
                fields_by_rid[f.token.rid] = f

        self._populate_class_layout(types_by_rid)
        if fields_by_rid:
            self._populate_field_layout(fields_by_rid)
            self._populate_field_rva(fields_by_rid)
            self._populate_field_marshal(fields_by_rid)

    def _populate_class_layout(
        self, types_by_rid: dict[int, TypeDef]
    ) -> None:
        from .types import ClassLayout

        row_count = self.table_heap.get_table_row_count(TokenType.ClassLayout)
        if row_count == 0:
            return

        td_idx_size = self.table_heap.table_index_size(TokenType.TypeDef)

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.ClassLayout, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            packing_size = reader.read_uint16()
            class_size = reader.read_uint32()
            parent_rid = (
                reader.read_uint32()
                if td_idx_size == 4
                else reader.read_uint16()
            )
            type_def = types_by_rid.get(parent_rid)
            if type_def is None:
                continue
            type_def.class_layout = ClassLayout(
                packing_size=packing_size, class_size=class_size
            )

    def _populate_field_layout(
        self, fields_by_rid: dict[int, "FieldDef"]
    ) -> None:
        row_count = self.table_heap.get_table_row_count(TokenType.FieldLayout)
        if row_count == 0:
            return

        field_idx_size = self.table_heap.table_index_size(TokenType.Field)

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.FieldLayout, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            offset = reader.read_uint32()
            field_rid = (
                reader.read_uint32()
                if field_idx_size == 4
                else reader.read_uint16()
            )
            field_def = fields_by_rid.get(field_rid)
            if field_def is not None:
                field_def.layout_offset = offset

    def _populate_field_rva(
        self, fields_by_rid: dict[int, "FieldDef"]
    ) -> None:
        row_count = self.table_heap.get_table_row_count(TokenType.FieldRva)
        if row_count == 0:
            return

        field_idx_size = self.table_heap.table_index_size(TokenType.Field)

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.FieldRva, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            rva = reader.read_uint32()
            field_rid = (
                reader.read_uint32()
                if field_idx_size == 4
                else reader.read_uint16()
            )
            field_def = fields_by_rid.get(field_rid)
            if field_def is not None:
                field_def.field_rva = rva

    def _populate_field_marshal(
        self, fields_by_rid: dict[int, "FieldDef"]
    ) -> None:
        row_count = self.table_heap.get_table_row_count(
            TokenType.FieldMarshal
        )
        if row_count == 0 or not self.blob_heap:
            return

        parent_size = self.table_heap.coded_index_size(
            CodedIndexType.HasFieldMarshal
        )

        for rid in range(1, row_count + 1):
            row_data = self.table_heap.get_table_data(
                TokenType.FieldMarshal, rid
            )
            if not row_data:
                continue
            reader = BinaryReader(row_data)
            parent_value = (
                reader.read_uint32()
                if parent_size == 4
                else reader.read_uint16()
            )
            blob_index = (
                reader.read_uint32()
                if self.table_heap.blob_index_size == 4
                else reader.read_uint16()
            )
            if parent_value == 0:
                continue
            try:
                parent_token = decode_coded_index(
                    CodedIndexType.HasFieldMarshal, parent_value
                )
            except ValueError:
                continue

            # Param-level marshal info exists too but isn't modelled on params yet.
            if parent_token.table != TokenType.Field:
                continue

            field_def = fields_by_rid.get(parent_token.rid)
            if field_def is None or blob_index == 0:
                continue
            field_def.marshal_info = self.blob_heap.get_blob(blob_index)

    def _coded_index_size(self, coded_index) -> int:
        """Return the on-disk byte width (2 or 4) for the given coded index."""
        if not self.table_heap:
            return 2
        return self.table_heap.coded_index_size(coded_index)

    def _uses_4_byte_table_index(self, table: TokenType) -> bool:
        """Check if a single-table index uses 4 bytes (row count > 0xFFFF)."""
        if not self.table_heap:
            return False
        return self.table_heap.get_table_row_count(table) > 0xFFFF

    def _parse_methods_for_type(
        self, type_def: TypeDef, type_row: int
    ) -> list["MethodDef"]:
        """Parse methods that belong to a specific type."""
        if not self.table_heap or not type_def._method_list:
            return []

        methods = []
        method_start = type_def._method_list.rid

        # Determine method end - it's either the start of the next type's methods
        # or the end of the method table (logical, so MethodPtr redirection
        # in `#-` streams stays consistent).
        method_end = (
            self.table_heap.get_logical_row_count(TokenType.MethodDef) + 1
        )

        # Check if there's a next type
        next_type_data = self.table_heap.get_table_data(
            TokenType.TypeDef, type_row + 1
        )
        if next_type_data:
            reader = BinaryReader(next_type_data)
            reader.skip(4)  # Skip flags
            reader.skip(self.table_heap.string_index_size)  # Skip name
            reader.skip(self.table_heap.string_index_size)  # Skip namespace
            reader.skip(
                self._coded_index_size(CodedIndexType.TypeDefOrRef)
            )  # Skip extends
            reader.skip(
                2 if not self._uses_4_byte_table_index(TokenType.Field) else 4
            )  # Skip field_list
            next_method_list = (
                reader.read_uint32()
                if self._uses_4_byte_table_index(TokenType.MethodDef)
                else reader.read_uint16()
            )
            if next_method_list > 0:
                method_end = next_method_list

        # Parse methods in range
        for method_row in range(method_start, method_end):
            method = self._parse_method(method_row)
            if method:
                methods.append(method)

        return methods

    def _parse_method(self, row: int) -> "MethodDef | None":
        """Parse a method definition."""
        if not self.table_heap:
            return None

        row_data = self.table_heap.get_table_data(TokenType.MethodDef, row)
        if not row_data:
            return None

        reader = BinaryReader(row_data)
        rva = reader.read_uint32()
        impl_flags = reader.read_uint16()
        flags = reader.read_uint16()
        name_index = (
            reader.read_uint32()
            if self.table_heap.string_index_size == 4
            else reader.read_uint16()
        )
        signature_index = (
            reader.read_uint32()
            if self.table_heap.blob_index_size == 4
            else reader.read_uint16()
        )
        param_list = (
            reader.read_uint32()
            if self._uses_4_byte_table_index(TokenType.Param)
            else reader.read_uint16()
        )

        name = (
            self.strings_heap.get_string(name_index)
            if self.strings_heap
            else ""
        )
        signature = (
            self.blob_heap.get_blob(signature_index) if self.blob_heap else b""
        )

        # Import MethodDef here to avoid circular import
        from .members import MethodDef

        method = MethodDef(
            token=Token(TokenType.MethodDef, row),
            rva=rva,
            impl_flags=impl_flags,
            flags=flags,
            name=name,
            signature=signature,
            param_list=(
                Token(TokenType.Param, param_list) if param_list > 0 else None
            ),
        )
        # Set the module reference for auto-parsing
        method._set_module(self)
        return method

    def _parse_fields_for_type(
        self, type_def: TypeDef, type_row: int
    ) -> list["FieldDef"]:
        """Parse fields that belong to a specific type."""
        if not self.table_heap or not type_def.field_list:
            return []

        fields = []
        field_start = type_def.field_list.rid

        # Determine field end - logical count so FieldPtr redirection in
        # `#-` streams stays consistent.
        field_end = self.table_heap.get_logical_row_count(TokenType.Field) + 1

        # Check if there's a next type
        next_type_data = self.table_heap.get_table_data(
            TokenType.TypeDef, type_row + 1
        )
        if next_type_data:
            reader = BinaryReader(next_type_data)
            reader.skip(4)  # Skip flags
            reader.skip(self.table_heap.string_index_size)  # Skip name
            reader.skip(self.table_heap.string_index_size)  # Skip namespace
            reader.skip(
                self._coded_index_size(CodedIndexType.TypeDefOrRef)
            )  # Skip extends
            next_field_list = (
                reader.read_uint32()
                if self._uses_4_byte_table_index(TokenType.Field)
                else reader.read_uint16()
            )
            reader.skip(
                2
                if not self._uses_4_byte_table_index(TokenType.MethodDef)
                else 4
            )  # Skip method_list
            if next_field_list > 0:
                field_end = next_field_list

        # Parse fields in range
        for field_row in range(field_start, field_end):
            field = self._parse_field(field_row)
            if field:
                fields.append(field)

        return fields

    def _parse_field(self, row: int) -> "FieldDef | None":
        """Parse a field definition."""
        if not self.table_heap:
            return None

        row_data = self.table_heap.get_table_data(TokenType.Field, row)
        if not row_data:
            return None

        reader = BinaryReader(row_data)
        flags = reader.read_uint16()
        name_index = (
            reader.read_uint32()
            if self.table_heap.string_index_size == 4
            else reader.read_uint16()
        )
        signature_index = (
            reader.read_uint32()
            if self.table_heap.blob_index_size == 4
            else reader.read_uint16()
        )

        name = (
            self.strings_heap.get_string(name_index)
            if self.strings_heap
            else ""
        )
        signature = (
            self.blob_heap.get_blob(signature_index) if self.blob_heap else b""
        )

        # Import FieldDef here to avoid circular import
        from .members import FieldDef

        field = FieldDef(
            token=Token(TokenType.Field, row),
            flags=flags,
            name=name,
            signature=signature,
        )
        return field

    def find_type(self, full_name: str) -> TypeDef | None:
        """Find a type by its full name (namespace.name)."""
        for type_def in self.types:
            if type_def.full_name == full_name:
                return type_def
        return None

    def find_method_by_token(self, token: int) -> "MethodDef | None":
        """Find a MethodDef by its metadata token."""
        from ..metadata.tokens import TokenType

        # Extract table ID and RID from token
        table_id = (token >> 24) & 0xFF
        rid = token & 0x00FFFFFF

        # Only handle MethodDef tokens (table ID 0x06)
        if table_id != 0x06 or rid == 0:
            return None

        # Search through all types to find the method with matching RID
        for type_def in self.types:
            for method in type_def.methods:
                if method.token.rid == rid:
                    return method
        return None

    def find_member_ref_by_token(self, token: int) -> "MemberRef | None":
        """Find a MemberRef by its metadata token."""
        from ..metadata.tokens import TokenType
        from .members import MemberRef

        # Extract table ID and RID from token
        table_id = (token >> 24) & 0xFF
        rid = token & 0x00FFFFFF

        # Only handle MemberRef tokens (table ID 0x0A)
        if table_id != 0x0A or rid == 0 or not self.table_heap:
            return None

        # Check if RID is valid
        max_rid = self.table_heap.get_table_row_count(TokenType.MemberRef)
        if rid > max_rid:
            return None

        # Get the MemberRef table row data
        row_data = self.table_heap.get_table_data(TokenType.MemberRef, rid)
        if not row_data:
            return None

        from ..metadata.metadata import BinaryReader

        reader = BinaryReader(row_data)

        # Read MemberRef structure (ECMA-335 II.22.25):
        # Class: MemberRefParent coded index
        # Name: String heap index
        # Signature: Blob heap index

        # Read class (MemberRefParent coded index)
        class_value = (
            reader.read_uint32()
            if self._coded_index_size(CodedIndexType.MemberRefParent) == 4
            else reader.read_uint16()
        )

        # Read name index
        name_index = (
            reader.read_uint32()
            if self.table_heap.string_index_size == 4
            else reader.read_uint16()
        )

        # Read signature index
        signature_index = (
            reader.read_uint32()
            if self.table_heap.blob_index_size == 4
            else reader.read_uint16()
        )

        # Get name from string heap
        name = (
            self.strings_heap.get_string(name_index)
            if self.strings_heap and name_index > 0
            else ""
        )

        # Get signature from blob heap
        signature = (
            self.blob_heap.get_blob(signature_index)
            if self.blob_heap and signature_index > 0
            else b""
        )

        member_token = Token(TokenType.MemberRef, rid)

        class_token: Token | None = None
        if class_value != 0:
            try:
                class_token = decode_coded_index(
                    CodedIndexType.MemberRefParent, class_value
                )
                if class_token.rid == 0:
                    class_token = None
            except ValueError:
                class_token = None

        return MemberRef(
            token=member_token,
            class_=class_token,
            name=name,
            signature=signature,
        )

    def parse_method_body(self, method: "MethodDef") -> CilBody | None:
        """
        Parse the CIL body for a method using the comprehensive CilBodyParser.

        This implementation provides complete CIL instruction parsing with proper
        operand handling and exception handler support (Milestone 2).
        """
        if not method.has_body or not self.pe:
            return None

        # Use the comprehensive CilBodyParser with raw file data for correct parsing
        # Access the raw file data directly from the PE wrapper to avoid reread
        raw_data = self.pe.raw_data

        from ..metadata.il import ILParseError

        parser = CilBodyParser(raw_data, self.pe._pe, module=self)

        try:
            body = parser.parse_method_body(method.rva)
            if body is not None:
                # Cache the parsed body
                method._set_cil_body(body)
            return body
        except ILParseError:
            # IL parsing failed, return None but don't raise
            # This allows the application to continue with partial metadata
            return None

    def resolve_local_variables(self, token: int) -> "list":
        """Resolve a ``StandAloneSig`` token to a list of :class:`LocalVar`.

        Used to interpret ``CilBody.local_var_sig_tok``. Returns an empty
        list if the token is null or doesn't reference a usable signature.
        """
        from ..metadata.signatures import SignatureParser

        if token == 0 or not self.table_heap or not self.blob_heap:
            return []
        table_id = (token >> 24) & 0xFF
        rid = token & 0x00FFFFFF
        if table_id != TokenType.StandAloneSig.value or rid == 0:
            return []

        row_data = self.table_heap.get_table_data(
            TokenType.StandAloneSig, rid
        )
        if not row_data:
            return []

        reader = BinaryReader(row_data)
        sig_index = (
            reader.read_uint32()
            if self.table_heap.blob_index_size == 4
            else reader.read_uint16()
        )
        if sig_index == 0:
            return []

        try:
            return SignatureParser(
                self.blob_heap, module=self
            ).parse_local_var_sig(sig_index)
        except (ValueError, IndexError):
            return []

    def resolve_token(self, token: int) -> str:
        """Resolve a metadata token to a human-readable string."""
        if token == 0:
            return "null"

        from ..metadata.tokens import TokenType

        table_id = (token >> 24) & 0xFF
        rid = token & 0x00FFFFFF

        try:
            # UserString tokens
            if table_id == 0x70 and self.user_strings_heap:
                user_string = self.user_strings_heap.get_string(rid)
                if user_string is not None:
                    return f'"{user_string}"'

            elif table_id == TokenType.Field:
                # Field tokens
                if self.table_heap and self.strings_heap and rid > 0:
                    row_count = self.table_heap.get_table_row_count(
                        TokenType.Field
                    )
                    if rid <= row_count:
                        row_data = self.table_heap.get_table_data(
                            TokenType.Field, rid
                        )
                        if row_data:
                            from ..metadata.metadata import BinaryReader

                            reader = BinaryReader(row_data)

                            flags = reader.read_uint16()

                            name_index = (
                                reader.read_uint32()
                                if self.table_heap.string_index_size == 4
                                else reader.read_uint16()
                            )

                            sig_index = (
                                reader.read_uint32()
                                if self.table_heap.blob_index_size == 4
                                else reader.read_uint16()
                            )

                            signature_data = None
                            if sig_index > 0 and self.blob_heap:
                                signature_data = self.blob_heap.get_blob(
                                    sig_index
                                )

                            field_name = self.strings_heap.get_string(
                                name_index
                            )

                            owner_type_name = self._find_field_owner(rid)
                            if owner_type_name:
                                return f"{owner_type_name}::{field_name}"
                            else:
                                return field_name

            elif table_id == TokenType.MemberRef:
                # MemberRef tokens
                if self.table_heap and self.strings_heap and rid > 0:
                    row_count = self.table_heap.get_table_row_count(
                        TokenType.MemberRef
                    )
                    if rid <= row_count:
                        row_data = self.table_heap.get_table_data(
                            TokenType.MemberRef, rid
                        )
                        if row_data:
                            from ..metadata.metadata import BinaryReader

                            reader = BinaryReader(row_data)

                            class_token = (
                                reader.read_uint32()
                                if self._coded_index_size(
                                    CodedIndexType.MemberRefParent
                                )
                                == 4
                                else reader.read_uint16()
                            )

                            name_index = (
                                reader.read_uint32()
                                if self.table_heap.string_index_size == 4
                                else reader.read_uint16()
                            )

                            sig_index = (
                                reader.read_uint32()
                                if self.table_heap.blob_index_size == 4
                                else reader.read_uint16()
                            )

                            name = self.strings_heap.get_string(name_index)
                            signature_str = name
                            if self.blob_heap and sig_index > 0:
                                try:
                                    signature_str = (
                                        self._parse_member_signature(
                                            sig_index, name
                                        )
                                    )
                                except Exception:
                                    # If signature parsing fails, just use the name
                                    signature_str = name

                            class_name = self._resolve_member_ref_parent(
                                class_token
                            )

                            return f"{class_name}::{signature_str}"

            elif table_id == TokenType.MethodDef:
                # Resolve MethodDef
                if self.table_heap and self.strings_heap and rid > 0:
                    row_count = self.table_heap.get_table_row_count(
                        TokenType.MethodDef
                    )
                    if rid <= row_count:
                        row_data = self.table_heap.get_table_data(
                            TokenType.MethodDef, rid
                        )
                        if row_data:
                            from ..metadata.metadata import BinaryReader

                            reader = BinaryReader(row_data)

                            # MethodDef structure (ECMA-335 II.22.26):
                            # RVA, ImplFlags, Flags, Name, Signature, ParamList
                            rva = reader.read_uint32()
                            impl_flags = reader.read_uint16()
                            flags = reader.read_uint16()

                            name_index = (
                                reader.read_uint32()
                                if self.table_heap.string_index_size == 4
                                else reader.read_uint16()
                            )

                            sig_index = (
                                reader.read_uint32()
                                if self.table_heap.blob_index_size == 4
                                else reader.read_uint16()
                            )

                            name = self.strings_heap.get_string(name_index)

                            signature_str = name
                            if self.blob_heap and sig_index > 0:
                                try:
                                    signature_str = (
                                        self._parse_member_signature(
                                            sig_index, name
                                        )
                                    )
                                except Exception:
                                    signature_str = name

                            owner_type_name = self._find_method_owner(rid)
                            if owner_type_name:
                                return f"{owner_type_name}::{signature_str}"
                            else:
                                return f"{signature_str}"

            elif table_id == TokenType.AssemblyRef:
                # Surface AssemblyRef tokens by their assembly name so
                # ExportedType forwarders / scope references render
                # readably (e.g. ``[mscorlib]``).
                return self._resolve_assembly_ref_token(token)
            elif table_id == TokenType.TypeRef:
                return self._resolve_type_token(token)
            elif table_id == TokenType.TypeDef:
                return self._resolve_type_token(token)
            elif table_id == TokenType.MethodSpec:
                # Resolve MethodSpec (generic method)
                if self.table_heap and self.strings_heap and rid > 0:
                    row_count = self.table_heap.get_table_row_count(
                        TokenType.MethodSpec
                    )
                    if rid <= row_count:
                        row_data = self.table_heap.get_table_data(
                            TokenType.MethodSpec, rid
                        )
                        if row_data:
                            from ..metadata.metadata import BinaryReader

                            reader = BinaryReader(row_data)

                            # MethodSpec structure (ECMA-335 II.22.29):
                            # Method (MethodDefOrRef coded index)
                            # Instantiation (blob index - signature)

                            # Read Method (MethodDefOrRef coded index)
                            method_coded_index = (
                                reader.read_uint32()
                                if self._coded_index_size(
                                    CodedIndexType.MethodDefOrRef
                                )
                                == 4
                                else reader.read_uint16()
                            )

                            instantiation_index = (
                                reader.read_uint32()
                                if self.table_heap.blob_index_size == 4
                                else reader.read_uint16()
                            )

                            method_token = self._decode_method_def_or_ref(
                                method_coded_index
                            )

                            base_method = (
                                self.resolve_token(method_token)
                                if method_token
                                else "UnknownMethod"
                            )

                            generic_args = ""
                            if self.blob_heap and instantiation_index > 0:
                                try:
                                    generic_args = (
                                        self._parse_generic_instantiation(
                                            instantiation_index
                                        )
                                    )
                                except Exception:
                                    generic_args = "<T>"

                            return f"{base_method}{generic_args}"

        except Exception:
            # Fall back to hex representation if resolution fails
            ...

        return f"0x{token:08x}"

    def _resolve_type_token(self, token: int) -> str:
        """Helper to resolve type tokens (TypeRef/TypeDef)."""
        if token == 0:
            return "null"

        from ..metadata.tokens import TokenType

        table_id = (token >> 24) & 0xFF
        rid = token & 0x00FFFFFF

        try:
            if (
                table_id == TokenType.TypeRef
                and self.table_heap
                and self.strings_heap
            ):
                row_count = self.table_heap.get_table_row_count(
                    TokenType.TypeRef
                )
                if rid > 0 and rid <= row_count:
                    row_data = self.table_heap.get_table_data(
                        TokenType.TypeRef, rid
                    )
                    if row_data:
                        from ..metadata.metadata import BinaryReader

                        reader = BinaryReader(row_data)

                        # TypeRef structure (ECMA-335 II.22.38):
                        # ResolutionScope (coded index) - 2 bytes
                        # TypeName (string index)
                        # TypeNamespace (string index)

                        resolution_scope = reader.read_uint16()

                        name_index = (
                            reader.read_uint32()
                            if self.table_heap.string_index_size == 4
                            else reader.read_uint16()
                        )
                        namespace_index = (
                            reader.read_uint32()
                            if self.table_heap.string_index_size == 4
                            else reader.read_uint16()
                        )

                        name = self.strings_heap.get_string(name_index)
                        namespace = self.strings_heap.get_string(
                            namespace_index
                        )
                        scope_name = self._resolve_scope_token(
                            resolution_scope
                        )

                        full_name = (
                            f"{namespace}.{name}" if namespace else name
                        )
                        return (
                            f"[{scope_name}]{full_name}"
                            if scope_name
                            else full_name
                        )

            elif (
                table_id == TokenType.TypeDef
                and self.table_heap
                and self.strings_heap
            ):
                row_count = self.table_heap.get_table_row_count(
                    TokenType.TypeDef
                )
                if rid > 0 and rid <= row_count:
                    row_data = self.table_heap.get_table_data(
                        TokenType.TypeDef, rid
                    )
                    if row_data:
                        from ..metadata.metadata import BinaryReader

                        reader = BinaryReader(row_data)

                        # TypeDef structure (ECMA-335 II.22.37):
                        # Flags, Name, Namespace, Extends, FieldList, MethodList
                        flags = reader.read_uint32()

                        name_index = (
                            reader.read_uint32()
                            if self.table_heap.string_index_size == 4
                            else reader.read_uint16()
                        )
                        namespace_index = (
                            reader.read_uint32()
                            if self.table_heap.string_index_size == 4
                            else reader.read_uint16()
                        )

                        name = self.strings_heap.get_string(name_index)
                        namespace = self.strings_heap.get_string(
                            namespace_index
                        )
                        full_name = (
                            f"{namespace}.{name}" if namespace else name
                        )
                        return full_name

        except Exception:
            pass

        return f"0x{token:08x}"

    def _find_field_owner(self, field_rid: int) -> str | None:
        """Find the type that owns a specific field RID."""
        try:
            from ..metadata.tokens import TokenType

            # We need to iterate through TypeDef table to find which type owns this field
            if not self.table_heap or not self.strings_heap:
                return None

            type_def_count = self.table_heap.get_table_row_count(
                TokenType.TypeDef
            )
            if type_def_count == 0:
                return None

            for type_rid in range(1, type_def_count + 1):
                row_data = self.table_heap.get_table_data(
                    TokenType.TypeDef, type_rid
                )
                if not row_data:
                    continue

                from ..metadata.metadata import BinaryReader

                reader = BinaryReader(row_data)

                # TypeDef structure (ECMA-335 II.22.37):
                # Flags (4 bytes)
                # Name (string index)
                # Namespace (string index)
                # Extends (coded index)
                # FieldList (index to Field table)
                # MethodList (index to Method table)

                flags = reader.read_uint32()

                name_index = (
                    reader.read_uint32()
                    if self.table_heap.string_index_size == 4
                    else reader.read_uint16()
                )
                namespace_index = (
                    reader.read_uint32()
                    if self.table_heap.string_index_size == 4
                    else reader.read_uint16()
                )
                extends_index = (
                    reader.read_uint32()
                    if self._coded_index_size(CodedIndexType.TypeDefOrRef) == 4
                    else reader.read_uint16()
                )

                field_index_size = (
                    4
                    if self._uses_4_byte_table_index(TokenType.Field)
                    else 2
                )
                field_list_index = (
                    reader.read_uint32()
                    if field_index_size == 4
                    else reader.read_uint16()
                )

                if type_rid < type_def_count:
                    next_row_data = self.table_heap.get_table_data(
                        TokenType.TypeDef, type_rid + 1
                    )
                    if next_row_data:
                        next_reader = BinaryReader(next_row_data)
                        next_reader.skip(4)  # flags
                        next_reader.skip(
                            self.table_heap.string_index_size
                        )  # name
                        next_reader.skip(
                            self.table_heap.string_index_size
                        )  # namespace
                        next_reader.skip(
                            self._coded_index_size(CodedIndexType.TypeDefOrRef)
                        )  # extends

                        next_field_list_index = (
                            next_reader.read_uint32()
                            if field_index_size == 4
                            else next_reader.read_uint16()
                        )
                        field_end_index = next_field_list_index
                    else:
                        field_end_index = (
                            self.table_heap.get_table_row_count(
                                TokenType.Field
                            )
                            + 1
                        )
                else:
                    field_end_index = (
                        self.table_heap.get_table_row_count(TokenType.Field)
                        + 1
                    )

                if field_list_index <= field_rid < field_end_index:
                    type_name = self.strings_heap.get_string(name_index)
                    namespace = (
                        self.strings_heap.get_string(namespace_index)
                        if namespace_index > 0
                        else ""
                    )

                    if namespace:
                        return f"{namespace}.{type_name}"
                    else:
                        return type_name

        except Exception:
            pass

        return None

    def _find_method_owner(self, method_rid: int) -> str | None:
        """Find the type that owns a specific method RID."""
        try:
            from ..metadata.tokens import TokenType

            if not self.table_heap or not self.strings_heap:
                return None

            type_def_count = self.table_heap.get_table_row_count(
                TokenType.TypeDef
            )
            if type_def_count == 0:
                return None

            for type_rid in range(1, type_def_count + 1):
                row_data = self.table_heap.get_table_data(
                    TokenType.TypeDef, type_rid
                )
                if not row_data:
                    continue

                from ..metadata.metadata import BinaryReader

                reader = BinaryReader(row_data)

                # TypeDef structure (ECMA-335 II.22.37):
                # Flags (4 bytes), Name, Namespace, Extends, FieldList, MethodList
                flags = reader.read_uint32()

                name_index = (
                    reader.read_uint32()
                    if self.table_heap.string_index_size == 4
                    else reader.read_uint16()
                )
                namespace_index = (
                    reader.read_uint32()
                    if self.table_heap.string_index_size == 4
                    else reader.read_uint16()
                )
                extends_index = (
                    reader.read_uint32()
                    if self._coded_index_size(CodedIndexType.TypeDefOrRef) == 4
                    else reader.read_uint16()
                )

                field_index_size = (
                    4
                    if self._uses_4_byte_table_index(TokenType.Field)
                    else 2
                )
                method_index_size = (
                    4
                    if self._uses_4_byte_table_index(TokenType.MethodDef)
                    else 2
                )

                # Skip field list
                field_list_index = (
                    reader.read_uint32()
                    if field_index_size == 4
                    else reader.read_uint16()
                )

                # Read method list
                method_list_index = (
                    reader.read_uint32()
                    if method_index_size == 4
                    else reader.read_uint16()
                )

                # Determine the range of methods for this type
                if type_rid < type_def_count:
                    # Get the next type's MethodList to determine the end of current type's methods
                    next_row_data = self.table_heap.get_table_data(
                        TokenType.TypeDef, type_rid + 1
                    )
                    if next_row_data:
                        next_reader = BinaryReader(next_row_data)
                        next_reader.skip(4)  # flags
                        next_reader.skip(
                            self.table_heap.string_index_size
                        )  # name
                        next_reader.skip(
                            self.table_heap.string_index_size
                        )  # namespace
                        next_reader.skip(
                            self._coded_index_size(CodedIndexType.TypeDefOrRef)
                        )  # extends
                        next_reader.skip(field_index_size)  # field list

                        next_method_list_index = (
                            next_reader.read_uint32()
                            if method_index_size == 4
                            else next_reader.read_uint16()
                        )
                        method_end_index = next_method_list_index
                    else:
                        # Last type, use total method count + 1
                        method_end_index = (
                            self.table_heap.get_table_row_count(
                                TokenType.MethodDef
                            )
                            + 1
                        )
                else:
                    # Last type, use total method count + 1
                    method_end_index = (
                        self.table_heap.get_table_row_count(
                            TokenType.MethodDef
                        )
                        + 1
                    )

                # Check if our method RID is in this type's range
                if method_list_index <= method_rid < method_end_index:
                    # This type owns the method
                    type_name = self.strings_heap.get_string(name_index)
                    namespace = (
                        self.strings_heap.get_string(namespace_index)
                        if namespace_index > 0
                        else ""
                    )

                    if namespace:
                        return f"{namespace}.{type_name}"
                    else:
                        return type_name

        except Exception:
            pass

        return None

    def _decode_method_def_or_ref(self, coded_index: int) -> int | None:
        """Decode MethodDefOrRef coded index to actual token."""
        # MethodDefOrRef coded index (ECMA-335 II.24.2.6):
        # Uses 1 bit to encode table: 0=MethodDef, 1=MemberRef
        tag = coded_index & 0x01
        row_index = coded_index >> 1

        from ..metadata.tokens import TokenType

        if tag == 0:  # MethodDef
            return (TokenType.MethodDef.value << 24) | row_index
        elif tag == 1:  # MemberRef
            return (TokenType.MemberRef.value << 24) | row_index

        return None

    def _parse_generic_instantiation(self, blob_index: int) -> str:
        """Parse a MethodSpec instantiation blob (ECMA-335 II.23.2.15) and
        format it as ``<arg1, arg2, ...>``.

        Method-spec blobs start with the calling-convention byte
        ``GENERICINST`` (0x0A) followed by GenArgCount and that many type
        signatures.
        """
        if not self.blob_heap:
            return "<T>"
        try:
            from ..metadata.signatures import (
                CallingConvention,
                ElementType,
                SignatureParser,
                SignatureReader,
            )

            data = self.blob_heap.get_blob(blob_index)
            if not data or len(data) < 2:
                return "<T>"

            reader = SignatureReader(data)
            first = reader.read_byte()
            if first != CallingConvention.GENERICINST:
                # Some emitters write a bare GENERICINST element type when
                # the blob is reused as a TypeSpec; fall back to that path.
                if first != ElementType.GENERICINST:
                    return "<T>"

            arg_count = reader.read_compressed_uint()
            if arg_count == 0:
                return "<>"

            parser = SignatureParser(self.blob_heap, module=self)
            args: list[str] = []
            for _ in range(arg_count):
                try:
                    args.append(str(parser._read_type_sig(reader)))
                except Exception:
                    args.append("?")
            return f"<{', '.join(args)}>"
        except Exception:
            return "<T>"

    def _read_compressed_uint(self, reader) -> int:
        """Read a compressed unsigned integer from binary reader."""
        first_byte = reader.read_uint8()

        if (first_byte & 0x80) == 0:
            # Single byte: 0xxxxxxx
            return first_byte
        elif (first_byte & 0xC0) == 0x80:
            # Two bytes: 10xxxxxx xxxxxxxx
            second_byte = reader.read_uint8()
            return ((first_byte & 0x3F) << 8) | second_byte
        elif (first_byte & 0xE0) == 0xC0:
            # Four bytes: 110xxxxx xxxxxxxx xxxxxxxx xxxxxxxx
            b2 = reader.read_uint8()
            b3 = reader.read_uint8()
            b4 = reader.read_uint8()
            return ((first_byte & 0x1F) << 24) | (b2 << 16) | (b3 << 8) | b4
        else:
            raise ValueError(f"Invalid compressed integer: 0x{first_byte:02x}")

    def _parse_member_signature(self, sig_index: int, member_name: str) -> str:
        """Parse a member signature from blob heap and format it for display."""
        try:
            from ..metadata.signatures import (
                FieldSig,
                MethodSig,
                SignatureParser,
            )

            if not self.blob_heap:
                return member_name

            parser = SignatureParser(self.blob_heap)

            # Read the first byte to determine signature type
            blob_data = self.blob_heap.get_blob(sig_index)
            if not blob_data:
                return member_name

            # The first byte indicates signature type (ECMA-335 II.23.2.1)
            sig_type = blob_data[0] & 0x0F  # Lower 4 bits
            calling_convention = blob_data[0] & 0xF0  # Upper 4 bits

            try:
                if calling_convention & 0x20:  # FIELD signature
                    field_sig = parser.parse_field_sig(sig_index)
                    return f"{member_name} : {field_sig.type}"
                else:  # METHOD signature
                    method_sig = parser.parse_method_sig(sig_index)
                    # Format method signature: name(param1, param2) : return_type
                    params = ", ".join(
                        str(param) for param in method_sig.params
                    )
                    return (
                        f"{member_name}({params}) : {method_sig.return_type}"
                    )
            except Exception:
                # If specific parsing fails, just return the name
                return member_name

        except Exception:
            # If anything fails, return the original name
            return member_name

    def _resolve_scope_token(self, token: int) -> str:
        """Helper to resolve scope tokens (ResolutionScope coded index or direct token)."""
        if token == 0:
            return ""

        # First, try to decode as ResolutionScope coded index
        try:
            from ..metadata.tokens import (
                CodedIndexType,
                decode_coded_index,
                TokenType,
            )

            # Try to decode as ResolutionScope coded index
            resolved_token = decode_coded_index(
                CodedIndexType.ResolutionScope, token
            )

            # Now resolve the decoded token
            if resolved_token.table == TokenType.AssemblyRef:
                result = self._resolve_assembly_ref_token(
                    resolved_token.to_uint32()
                )
                # If resolution failed, don't return the generic fallback
                if not result.startswith("AssemblyRef_"):
                    return result
            elif resolved_token.table == TokenType.ModuleRef:
                result = self._resolve_module_ref_token(
                    resolved_token.to_uint32()
                )
                if not result.startswith("ModuleRef_"):
                    return result
            elif resolved_token.table == TokenType.Module:
                result = self._resolve_module_token(resolved_token.to_uint32())
                if not result.startswith("Module_"):
                    return result
            elif resolved_token.table == TokenType.TypeRef:
                result = self._resolve_type_ref_token(
                    resolved_token.to_uint32()
                )
                if not result.startswith("TypeRef_"):
                    return result

            # If we got here the specific resolver couldn't find a name; fall through
            # to the generic hex placeholder rather than guessing well-known RIDs.
            decoded_token_value = resolved_token.to_uint32()

            if resolved_token.table == TokenType.AssemblyRef:
                return f"AssemblyRef_{decoded_token_value:08x}"
            elif resolved_token.table == TokenType.ModuleRef:
                return f"ModuleRef_{decoded_token_value:08x}"
            elif resolved_token.table == TokenType.Module:
                return f"Module_{decoded_token_value:08x}"
            elif resolved_token.table == TokenType.TypeRef:
                return f"TypeRef_{decoded_token_value:08x}"

        except (ValueError, Exception):
            # If coded index decoding fails, try as direct token
            pass

        # Try to resolve as direct AssemblyRef token
        try:
            table_id = (token >> 24) & 0xFF
            if table_id == TokenType.AssemblyRef:
                return self._resolve_assembly_ref_token(token)
        except Exception:
            pass

        # Final fallback - this should rarely be reached now
        return f"Scope_{token:08x}"

    def _resolve_assembly_ref_token(self, token: int) -> str:
        """Resolve AssemblyRef token to assembly name."""
        try:
            from ..metadata.tokens import TokenType

            # Extract RID from token
            rid = token & 0xFFFFFF

            if self.table_heap and self.strings_heap:
                row_data = self.table_heap.get_table_data(
                    TokenType.AssemblyRef, rid
                )
                if row_data:
                    from ..metadata.metadata import BinaryReader

                    reader = BinaryReader(row_data)

                    # AssemblyRef structure (ECMA-335 II.22.5):
                    # MajorVersion(2) + MinorVersion(2) + BuildNumber(2) + RevisionNumber(2) = 8 bytes
                    # Flags(4) = 4 bytes
                    # PublicKeyOrToken(Blob index) = 2/4 bytes
                    # Name(String index) = 2/4 bytes
                    # Culture(String index) = 2/4 bytes
                    # HashValue(Blob index) = 2/4 bytes

                    # Skip versions (8) + flags (4) + PublicKeyOrToken blob index
                    reader.skip(12 + self.table_heap.blob_index_size)

                    name_index = (
                        reader.read_uint32()
                        if self.table_heap.string_index_size == 4
                        else reader.read_uint16()
                    )

                    name = self.strings_heap.get_string(name_index)
                    if name:
                        return name
        except Exception:
            pass

        return f"AssemblyRef_{token:08x}"

    def _resolve_module_ref_token(self, token: int) -> str:
        """Resolve ModuleRef token to module name."""
        try:
            from ..metadata.tokens import TokenType

            rid = token & 0xFFFFFF
            if self.table_heap and self.strings_heap:
                row_data = self.table_heap.get_table_data(
                    TokenType.ModuleRef, rid
                )
                if row_data:
                    from ..metadata.metadata import BinaryReader

                    reader = BinaryReader(row_data)

                    # ModuleRef has just Name (string index)
                    name_index = (
                        reader.read_uint32()
                        if self.table_heap.string_index_size == 4
                        else reader.read_uint16()
                    )

                    name = self.strings_heap.get_string(name_index)
                    if name:
                        return name
        except Exception:
            pass

        return f"ModuleRef_{token:08x}"

    def _resolve_module_token(self, token: int) -> str:
        """Resolve Module token to module name."""
        try:
            from ..metadata.tokens import TokenType

            rid = token & 0xFFFFFF
            if self.table_heap and self.strings_heap:
                row_data = self.table_heap.get_table_data(
                    TokenType.Module, rid
                )
                if row_data:
                    from ..metadata.metadata import BinaryReader

                    reader = BinaryReader(row_data)

                    # Module: Generation (2) + Name (string) + Mvid (guid) + EncId (guid) + EncBaseId (guid)
                    reader.skip(2)  # Skip Generation

                    name_index = (
                        reader.read_uint32()
                        if self.table_heap.string_index_size == 4
                        else reader.read_uint16()
                    )

                    name = self.strings_heap.get_string(name_index)
                    if name:
                        return name
        except Exception:
            pass

        return f"Module_{token:08x}"

    def _resolve_type_ref_token(self, token: int) -> str:
        """Resolve TypeRef token when used as ResolutionScope."""
        try:
            # This would be a nested type reference
            resolved_name = self.resolve_token(token)
            if not resolved_name.startswith("0x"):
                return f"NestedIn_{resolved_name}"
        except Exception:
            pass

        return f"TypeRef_{token:08x}"

    def _resolve_member_ref_parent(self, coded_index: int) -> str:
        """Resolve MemberRefParent coded index."""
        # MemberRefParent coded index (ECMA-335 II.24.2.6):
        # Uses 3 bits to encode table: 0=TypeDef, 1=TypeRef, 2=ModuleRef, 3=MethodDef, 4=TypeSpec
        tag = coded_index & 0x07
        row_index = coded_index >> 3

        from ..metadata.tokens import TokenType

        if tag == 1:  # TypeRef
            # Try to resolve TypeRef
            type_token = (TokenType.TypeRef.value << 24) | row_index
            return self._resolve_type_token(type_token)
        elif tag == 0:  # TypeDef
            # Try to resolve TypeDef
            type_token = (TokenType.TypeDef.value << 24) | row_index
            return self._resolve_type_token(type_token)

        # For other types, return a placeholder for now
        return f"Parent_{coded_index:04x}"

    @property
    def entry_point(self) -> "MethodDef | None":
        """Get the entry point method of the assembly, if any."""
        if not self.pe:
            return None

        try:
            net_header = self.pe.net_header
            entry_point_token_or_rva = net_header.entry_point_token_or_rva

            if entry_point_token_or_rva == 0:
                return None

            # Check if it's a token (high bit determines token vs RVA)
            if entry_point_token_or_rva & 0xFF000000:
                # It's a method token
                token = Token.from_uint32(entry_point_token_or_rva)
                if token.table == TokenType.MethodDef:
                    return self._parse_method(token.rid)

            # If it's an RVA or other format, we can't handle it yet
            return None

        except (ValueError, RuntimeError):
            return None

    def __iter__(self) -> Iterator[TypeDef]:
        """Iterate over all types in the module."""
        return iter(self.types)

    @property
    def operand_resolver(self):
        """Get cached operand resolver for this module."""
        if self._operand_resolver is None:
            from ..metadata.operands import OperandResolver

            self._operand_resolver = OperandResolver(self)
        return self._operand_resolver
