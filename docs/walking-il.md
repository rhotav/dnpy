# Walking IL

This page covers what you actually do once you have a `MethodDef` and you
want to look at its body.

## Getting at the body

```python
method = module.find_type("MyApp.Program").methods[0]

if method.has_body:
    body = method.body            # CilBody, parsed on first access
    print(body.code_size, "bytes of IL")
    for ins in body.instructions: # list[Instruction]
        print(ins)
```

`method.has_body` is `False` for abstract, P/Invoke, and runtime methods.
`method.body` returns `None` for those, and also if the body fails to
parse (malformed binaries; dnpy swallows the error rather than refusing to
load the whole assembly).

`method.instructions` is a shortcut that returns `body.instructions` or
the empty list, so you don't have to keep checking for `None`.

## The instruction model

Each `Instruction` is small:

```
opcode        OpCode object: name, value, size (1 or 2), operand_type, flow_control
raw_operand   The raw decoded operand (int, float, list, or None)
operand       The same value run through the resolver (lazy)
offset        IL offset of this instruction within the method body
size          opcode size + operand size
```

`raw_operand` is what was on the wire. `operand` is what you usually want
when printing things — for example, `ldstr` returns the resolved string,
and `call` returns a `MethodDef` object or a fully-qualified name.

```python
for ins in method.body.instructions:
    print(f"IL_{ins.offset:04x}: {ins.opcode.name} {ins.operand}")
```

If you're driving downstream analysis you almost always want
`raw_operand` instead, since it is stable and unambiguous.

## Branch targets

Branches store their operand as a **relative** offset on disk. The parser
already converts these to **absolute** IL offsets, so
`raw_operand` for `br`, `brfalse.s`, etc. is the offset of the target
instruction inside the same body.

```python
body = method.body
target_set = body.get_branch_targets()  # set of int offsets

for ins in body.instructions:
    if ins.offset in target_set:
        print(f"IL_{ins.offset:04x}: ; <-- branch target")
    print(f"IL_{ins.offset:04x}: {ins.opcode.name} {ins.operand}")
```

Use `body.get_instruction_at_offset(offset)` to map back from an offset to
the instruction object.

## Switch instructions

`switch` carries an array of branch targets, not a single one.
`raw_operand` is `list[int]`, with each entry being an absolute IL offset.

```python
for ins in body.instructions:
    if ins.opcode.name == "switch":
        print(f"  {len(ins.raw_operand)} branch targets:")
        for i, target in enumerate(ins.raw_operand):
            print(f"    {i}: IL_{target:04x}")
```

## Token-bearing operands

Many IL instructions carry a 32-bit metadata token: `call`, `callvirt`,
`newobj`, `ldfld`, `stfld`, `ldtoken`, `castclass`, `isinst`, `box`,
`unbox`, `ldsfld`, `ldstr`, and more. For all of these:

- `raw_operand` is the token integer (e.g. `0x0A000027`).
- `operand` is the resolved value via the operand resolver. For methods
  that's a `MethodDef` (intra-module call) or a `MemberRef` /
  `MethodSpec` string. For `ldstr` it's the actual Python string.

If you need full control, use `module.resolve_token(raw_operand)` directly:

```python
for ins in body.instructions:
    if ins.opcode.name in ("call", "callvirt", "newobj"):
        target_name = module.resolve_token(ins.raw_operand)
        print(f"IL_{ins.offset:04x}: {ins.opcode.name} {target_name}")
```

## Exception handlers

Method bodies that contain `try / catch / finally / fault / filter` blocks
carry a section of `ExceptionHandler` records (II.25.4.6).

```python
for h in method.body.exception_handlers:
    if h.is_catch:
        kind = f"catch (token=0x{h.class_token:08x})"
    elif h.is_filter:
        kind = f"filter (offset=IL_{h.filter_offset:04x})"
    elif h.is_finally:
        kind = "finally"
    elif h.is_fault:
        kind = "fault"
    else:
        kind = f"flags=0x{h.flags:04x}"

    print(
        f"  try IL_{h.try_offset:04x}..IL_{h.try_offset + h.try_length:04x} "
        f"{kind} IL_{h.handler_offset:04x}..IL_{h.handler_offset + h.handler_length:04x}"
    )
```

Both the small (`EH_TABLE`) and fat (`EH_FAT_FORMAT`) section formats are
parsed, with offsets normalized to the method-body view.

## Local variables

The `local_var_sig_tok` field of `CilBody` is a `StandAloneSig` token
pointing at a blob containing the local-variable signature. dnpy doesn't
yet parse this into a typed list automatically; you can fetch the blob
yourself and run it through `SignatureParser` if you need types for
`ldloc.0`, `stloc.1`, and friends.

## The opcode table

`OpCodes.get_opcode(value)` returns the `OpCode` for a given numeric value
(handles single- and two-byte opcodes). The full table (~225 entries) is
in `dnpy.metadata.opcodes`. Fields you'll commonly use:

```
opcode.name            "ldstr", "callvirt", "br.s", ...
opcode.size            1 or 2
opcode.operand_type    OperandType enum (InlineMethod, ShortInlineBrTarget, ...)
opcode.flow_control    FlowControl enum (Next, Branch, Cond_Branch, Return, Throw, ...)
```

`flow_control` is the easy way to spot terminators when you're doing
basic-block analysis.
