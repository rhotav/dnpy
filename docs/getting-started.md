# Getting started

## Install

```
pip install dnpy
```

Python 3.10 or later, `pefile` is the only runtime dependency.

For a development checkout:

```
git clone https://github.com/rhotav/dnpy
cd dnpy
pip install -e .
```

## Loading an assembly

There are two entry points:

```python
from dnpy import Module

# From disk
module = Module.from_path("MyAssembly.exe")

# From memory (already-downloaded bytes, an in-memory build, etc.)
with open("MyAssembly.exe", "rb") as f:
    module = Module.from_bytes(f.read())
```

Loading is lazy. The PE headers and the metadata root are parsed eagerly;
tables, heaps, and method bodies are touched only when you ask for them.
Loading a 50 MB assembly is fast because nothing walks the table heap until
something asks for `module.types`.

If the file isn't a .NET image, `Module.from_path` raises a `ValueError`
with the message `Not a .NET assembly - no NET header found`. That's the
fastest way to filter mixed directories of native and managed binaries.

## The basics

```python
print(module.module_def.name)
# -> "MyAssembly.exe"

if module.assembly:
    a = module.assembly
    print(f"{a.name} {a.major_version}.{a.minor_version}.{a.build_number}.{a.revision_number}")
```

A module that ships as a netmodule (no `Assembly` table row) returns `None`
from `module.assembly`. Always guard the access.

## Recipe: every type, every method

```python
for type_def in module.types:
    print(type_def.full_name, "extends", type_def.extends)
    for method in type_def.methods:
        print(" ", method.name, method.parsed_signature)
```

`full_name` joins the namespace and name with a dot, and falls back to the
bare name for top-level types like `<Module>`.

## Recipe: find the entry point and disassemble it

```python
entry = module.entry_point
if entry is None:
    print("No managed entry point")
else:
    print(f"Entry: {entry.name}")
    for instruction in entry.instructions:
        print(f"  {instruction}")
```

`Module.entry_point` follows the COM+ header's entry-point token and
returns the corresponding `MethodDef`, or `None` if the assembly is a DLL
or has no managed entry.

## Recipe: dump every string used by `ldstr`

```python
seen = set()
for type_def in module.types:
    for method in type_def.methods:
        for ins in method.instructions:
            if ins.opcode.name == "ldstr":
                if ins.operand not in seen:
                    seen.add(ins.operand)
                    print(repr(ins.operand))
```

`ins.operand` runs the raw operand through the resolver and returns the
already-decoded value: the string itself for `ldstr`, a `MethodDef` for an
intra-module `call`, a resolved `MemberRef` for a cross-assembly call, and
so on. Use `ins.raw_operand` when you specifically want the wire form —
the 32-bit token (`0x70` table id + heap index, for `ldstr`).

## Recipe: find every call to a specific method

```python
target_full_name = "System.Console::WriteLine"

for type_def in module.types:
    for method in type_def.methods:
        if not method.has_body or method.body is None:
            continue
        for ins in method.body.instructions:
            if ins.opcode.name not in ("call", "callvirt", "calli"):
                continue
            resolved = module.resolve_token(ins.raw_operand)
            if target_full_name in resolved:
                print(f"{type_def.full_name}::{method.name} -> {resolved} at IL_{ins.offset:04x}")
```

`Module.resolve_token` is the catch-all token-to-string resolver. It
handles `MethodDef`, `MemberRef`, `MethodSpec`, `Field`, `TypeRef`,
`TypeDef`, `TypeSpec`, and user-string tokens, and falls back to a hex
representation if it can't resolve.

## Where to next

- [Walking IL](walking-il.md) — when you start caring about branch
  targets, exception handlers, or switch tables.
- [Architecture](architecture.md) — when an internal structure surprises
  you and you want to know which ECMA-335 section produced it.
