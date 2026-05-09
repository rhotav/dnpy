# API reference

This is a tour of the public surface, not generated docstring output. For
the exact signature of any field listed here, the source is short enough
to read.

## `dnpy.Module`

The entry point. One `Module` per .NET image.

### Constructors

```python
Module.from_path(path: str | Path) -> Module
Module.from_bytes(data: bytes) -> Module
```

Both raise `ValueError("Not a .NET assembly - no NET header found")` if
the input is a native PE.

### Top-level records

```python
module.module_def       # ModuleDef: name, MVID, generation
module.assembly         # Assembly | None — None for netmodules
module.entry_point      # MethodDef | None
```

### Types and members

```python
module.types                       # list[TypeDef]
module.find_type("Ns.Foo")         # TypeDef | None
module.find_method_by_token(0x06000001)     # MethodDef | None
module.find_member_ref_by_token(0x0A000003) # MemberRef | None
```

`Module` is iterable and yields its `TypeDef` rows in order.

### Token resolution

```python
module.resolve_token(token: int) -> str
```

Returns a human-readable description of any metadata token: a string
literal for `UserString` tokens, a `Type::Member` form for `MethodDef` /
`MemberRef` / `Field`, an `[Assembly]Type` form for `TypeRef`, the
parsed signature for `TypeSpec`, and so on. Falls back to the hex
`0xXXXXXXXX` form on failure.

The instruction-level resolver is `module.operand_resolver`; see
[Walking IL](walking-il.md) for typical usage.

### Method bodies

```python
module.parse_method_body(method: MethodDef) -> CilBody | None
```

You normally don't call this directly — `MethodDef.body` does it on
demand and caches the result.

### Low-level access

```python
module.pe                  # DotNetPE wrapper around pefile.PE
module.metadata_root       # MetadataRoot (BSJB header + stream list)
module.table_heap          # TableHeap (#~ stream)
module.strings_heap        # StringsHeap (#Strings)
module.user_strings_heap   # UserStringHeap (#US)
module.blob_heap           # BlobHeap (#Blob)
module.guid_heap           # GuidHeap (#GUID)
```

Any of these can be `None` on a malformed binary; well-formed assemblies
have all five (the GUID heap is optional but in practice always present).

## `dnpy.model.assembly.Assembly`

```python
assembly.name              # str
assembly.culture           # str ("" for invariant)
assembly.major_version     # int
assembly.minor_version     # int
assembly.build_number      # int
assembly.revision_number   # int
assembly.version           # "1.2.3.4"
assembly.flags             # AssemblyAttributes flag set
assembly.public_key        # bytes | None
assembly.has_public_key    # bool
assembly.token             # Token (always TokenType.Assembly, rid 1)
```

## `dnpy.model.types.TypeDef`

```python
type_def.token             # Token
type_def.name              # str  (e.g. "List`1")
type_def.namespace         # str  ("" for the global namespace)
type_def.full_name         # "Ns.Type" — handles empty namespace

type_def.flags             # TypeAttributes
type_def.extends           # Token | None — the base type
type_def.field_list        # Token | None — Field-table starting RID
type_def.fields            # list[FieldDef]
type_def.methods           # list[MethodDef]
type_def.properties        # list[PropertyDef]   (not yet populated)
type_def.events            # list[EventDef]      (not yet populated)

type_def.is_public
type_def.is_nested
type_def.is_interface
type_def.is_abstract
type_def.is_sealed

type_def.find_method(name)     # MethodDef | None
```

`TypeDef` is iterable and yields its methods.

## `dnpy.model.types.TypeRef`

```python
type_ref.token
type_ref.name
type_ref.namespace
type_ref.full_name
type_ref.resolution_scope   # Token | None — the AssemblyRef/ModuleRef
```

## `dnpy.model.members.MethodDef`

```python
method.token
method.name
method.rva                  # int — RVA of the method body, 0 if abstract
method.flags                # MethodAttributes
method.impl_flags           # MethodImplAttributes
method.signature            # bytes — raw blob (length already stripped)
method.parsed_signature     # str — "Foo(int32, string) : void"

method.is_public
method.is_static
method.is_virtual
method.is_abstract
method.has_body             # rva > 0 and not abstract

method.body                 # CilBody | None — parsed lazily
method.instructions         # list[Instruction] — body.instructions or []
```

## `dnpy.model.members.FieldDef`

```python
field.token
field.name
field.flags                 # FieldAttributes
field.signature             # bytes

field.is_public
field.is_static
field.is_literal
```

## `dnpy.model.members.MemberRef`

```python
member_ref.token
member_ref.class_           # Token | None — MemberRefParent
member_ref.name
member_ref.signature        # bytes
```

`class_` is the parent of the reference: a `TypeRef`, `TypeDef`,
`ModuleRef`, `MethodDef` (for vararg call sites), or `TypeSpec`.

## `dnpy.metadata.il.CilBody`

```python
body.max_stack             # int
body.init_locals           # bool
body.local_var_sig_tok     # int — StandAloneSig token, or 0
body.code_size             # int — sum of instruction sizes
body.instructions          # list[Instruction]
body.exception_handlers    # list[ExceptionHandler]

body.get_instruction_at_offset(offset: int) -> Instruction | None
body.get_branch_targets() -> set[int]
```

## `dnpy.metadata.il.Instruction`

```python
ins.opcode                 # OpCode
ins.raw_operand            # int / float / list / None — wire form
ins.operand                # resolved value (lazy, read-only)
ins.offset                 # IL offset within the method body
ins.size                   # opcode size + operand size
```

`raw_operand` is what you want for analysis. `operand` is what you want
for printing.

## `dnpy.metadata.il.ExceptionHandler`

```python
handler.flags              # int — ExceptionHandlerType bits
handler.try_offset         # IL offset
handler.try_length         # bytes
handler.handler_offset
handler.handler_length
handler.class_token        # int | None — for catch
handler.filter_offset      # int | None — for filter

handler.is_catch
handler.is_filter
handler.is_finally
handler.is_fault
```

## `dnpy.metadata.opcodes`

```python
OpCodes.get_opcode(value)        # OpCode | None
OpCode.name                      # "ldstr"
OpCode.value                     # 0x72
OpCode.size                      # 1 or 2
OpCode.operand_type              # OperandType
OpCode.flow_control              # FlowControl
OpCode.stack_pop / stack_push    # StackBehaviour
```

## `dnpy.metadata.tokens`

```python
Token(table=TokenType.MethodDef, rid=1)
Token.from_uint32(0x06000001)
token.to_uint32()
token.is_null

decode_coded_index(CodedIndexType.TypeDefOrRef, value)  # -> Token
encode_coded_index(CodedIndexType.TypeDefOrRef, token)  # -> int

coded_index_tag_bits(CodedIndexType.TypeDefOrRef)       # -> 2
coded_index_byte_size(CodedIndexType.TypeDefOrRef, table_heap)  # -> 2 or 4
```

## `dnpy.metadata.signatures`

```python
parser = SignatureParser(blob_heap)
parser.parse_method_sig(blob_index)        # MethodSig
parser.parse_field_sig(blob_index)         # FieldSig
parser.parse_type_spec_sig(blob_index)     # TypeSig variants
```

`MethodSig.return_type` and `MethodSig.params` are the bits you'll usually
print or pattern-match against.

## `dnpy.metadata.metadata`

```python
MetadataRoot.parse(bytes) -> MetadataRoot
TableHeap(bytes)

table_heap.tables                          # dict[TokenType, TableInfo]
table_heap.get_table_row_count(token_type) # int
table_heap.get_table_data(token_type, rid) # bytes | None — raw row
table_heap.string_index_size               # 2 or 4
table_heap.guid_index_size                 # 2 or 4
table_heap.blob_index_size                 # 2 or 4
table_heap.coded_index_size(coded_index)   # 2 or 4
table_heap.table_index_size(token_type)    # 2 or 4

BinaryReader(bytes)                        # tiny LE struct reader used everywhere
```

The heap classes (`StringsHeap`, `UserStringHeap`, `BlobHeap`, `GuidHeap`)
each expose a single `get_*` method. Their wire formats are described in
[Architecture](architecture.md).
