# dnpy documentation

Short, technical guides to using the library. Read the top-level
[`README`](../README.md) first if you haven't.

| Page | When to read it |
|---|---|
| [Getting started](getting-started.md) | You want install steps, a working script, and recipes for the questions most people ask first. |
| [Architecture](architecture.md) | You want to understand how `Module` is built on top of the PE file, metadata streams, tables, and heaps, and how tokens fit in. |
| [Walking IL](walking-il.md) | You're reading method bodies. Covers branch targets, exception handlers, operand resolution, and the awkward bits of CIL. |
| [API reference](api-reference.md) | You want a tour of the public types: `Module`, `TypeDef`, `MethodDef`, `Instruction`, etc. |

The relevant ECMA-335 sections are cross-referenced throughout. If you are
new to the format, Partition II of the spec is the right place to start;
chapter II.22 lists every metadata table, II.24 covers the on-disk layout,
and III.1 is the CIL instruction set.
