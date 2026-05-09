# Architecture

dnpy is layered. Each layer corresponds to a specific section of ECMA-335
Partition II, and each one is exposed so you can drop down a level when the
high-level model isn't enough.

```
Module                ← high-level object model
  └─ TableHeap        ← parsed metadata tables (#~)
       └─ tokens      ← (table_id, rid) pairs and coded indexes
  └─ heaps            ← #Strings, #US, #Blob, #GUID
  └─ DotNetPE         ← thin wrapper around pefile.PE
       └─ pefile.PE   ← raw PE parsing
```

The flow when you call `Module.from_path` is:

1. `pefile` parses the PE.
2. `DotNetPE` looks up the COM+ data directory entry (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`,
   index 14) and reads the `Cor20Header` (II.25.3.3).
3. The metadata blob lives at `Cor20Header.MetaData` and starts with the
   `BSJB` signature, the runtime version string, and a list of stream
   headers (II.24.2.1).
4. Each known stream is wrapped: the `#~` stream becomes a `TableHeap`,
   the heaps become `StringsHeap` / `UserStringHeap` / `BlobHeap` /
   `GuidHeap`.
5. Higher-level access (`module.types`, etc.) is computed lazily.

## Tokens

Every reference into the metadata is a 32-bit token. The high byte is the
table id (`0x02` for `TypeDef`, `0x06` for `MethodDef`, etc.), the low 24
bits are the 1-based row id within that table. Token id `0x70` is the
special `UserString` heap.

```python
from dnpy.metadata.tokens import Token, TokenType

token = Token(TokenType.MethodDef, 1)
token.to_uint32()        # 0x06000001
Token.from_uint32(0x06000001) == token  # True
```

A row id of 0 is null. A `Token` with `rid == 0` reports `is_null`.

## Coded indexes

Some metadata fields can point at one of several tables. ECMA-335 stores
these as **coded indexes**: a small number of low bits picks the table,
the remaining bits are the row id. The full list is in II.24.2.6.

```python
from dnpy.metadata.tokens import (
    CodedIndexType, decode_coded_index, encode_coded_index,
)

# Decode a TypeDefOrRef value read from a row
token = decode_coded_index(CodedIndexType.TypeDefOrRef, 0x0E)
# token == Token(TypeSpec, 3)  (tag 2 = TypeSpec, rid = 3)
```

The on-disk **width** of a coded index is also a function of how many
tables it can reference and how many rows each table has. Smaller binaries
fit a coded index in two bytes, large ones spill to four. dnpy computes
this per coded index in `coded_index_byte_size`; the `TableHeap` exposes
`coded_index_size(coded_index)` and `table_index_size(token_type)` if you
ever need to walk a table row by hand.

This calculation is the single most common source of bugs in DIY .NET
parsers. Each coded index has its own tag-bit count, and the threshold for
spilling to four bytes is therefore different for each one. The
`HasCustomAttribute` index, in particular, uses five tag bits, which means
two-byte rows cap out at only 2,047 rows in any of its referenced tables.

## The table heap

The `#~` stream stores every metadata table as a packed array of rows
preceded by a header. The header has the per-table row counts (only for
tables that are present) and three flag bits that drive the heap-index
widths.

```python
from dnpy.metadata.tokens import TokenType

th = module.table_heap
th.get_table_row_count(TokenType.TypeDef)       # number of rows
th.get_table_data(TokenType.TypeDef, rid=1)     # raw bytes for one row
th.string_index_size                            # 2 or 4
th.coded_index_size(CodedIndexType.TypeDefOrRef)  # 2 or 4
```

Row layouts are in II.22. dnpy parses the tables it cares about in
`model/module.py` and `model/types.py`; if you need a table that isn't
modelled, you can read the raw bytes via `get_table_data` and decode them
yourself with the `BinaryReader` from `dnpy.metadata.metadata`.

## The heaps

Four heaps live alongside the table heap. Each is just a blob with a
specific encoding:

| Heap | Stream name | Contents |
|---|---|---|
| Strings | `#Strings` | UTF-8 metadata strings (type names, member names, namespaces). Indexed by byte offset, null-terminated. |
| User strings | `#US` | UTF-16 strings used by `ldstr`. Indexed by byte offset; each entry is a compressed length, then UTF-16 bytes, then a one-byte trailer. |
| Blob | `#Blob` | Arbitrary byte sequences, mainly signatures and custom-attribute values. Indexed by byte offset; entries are length-prefixed. |
| GUID | `#GUID` | 16-byte GUIDs. Indexed 1-based, not by byte offset. |

```python
module.strings_heap.get_string(0x4F)        # type/member name
module.user_strings_heap.get_string(0x29)   # ldstr target
module.blob_heap.get_blob(blob_index)       # raw bytes (e.g. a signature)
module.guid_heap.get_guid(1)                # uuid.UUID
```

The compressed integer encoding used by the `#US` and `#Blob` heaps is
described in II.23.2.

## Signatures

Metadata blob entries that carry signatures (`MethodDef.Signature`,
`Field.Signature`, `TypeSpec.Signature`, etc.) follow the rules in II.23.2.
dnpy parses the common ones in `metadata/signatures.py`:

```python
from dnpy.metadata.signatures import SignatureParser

parser = SignatureParser(module.blob_heap)
method_sig = parser.parse_method_sig(method.signature_index)
print(method_sig.return_type, method_sig.params)
```

When you only need a one-line representation, `MethodDef.parsed_signature`
already wires this up.

## Method bodies

Method bodies live outside the metadata blob, somewhere else in the PE.
The `RVA` column of the `MethodDef` row points at the body's first byte.
A body is a header (tiny or fat, II.25.4.4), the IL stream, and an
optional exception-handler section (II.25.4.6).

dnpy parses bodies on demand. `MethodDef.body` triggers
`Module.parse_method_body`, which uses `CilBodyParser` to decode the
header, walk the IL stream into `Instruction` objects, and parse any
exception handlers.

The instruction stream is what most analyses care about. See
[Walking IL](walking-il.md).
