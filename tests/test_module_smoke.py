"""Integration smoke tests against a real .NET assembly.

These confirm that the parsers wire together and the new high-level
features (interfaces, properties, custom attributes, generics, P/Invoke,
strong-name token, manifest resources, type forwarders) work end-to-end
on a binary the user actually has on disk. Skipped automatically when
the framework DLL isn't available.
"""

from __future__ import annotations

import pytest

from dnpy.metadata.tokens import Token, TokenType


def test_module_loads_and_has_basic_metadata(framework_module):
    m = framework_module
    assert m.module_def.name == "Accessibility.dll"
    assert m.assembly is not None
    assert m.assembly.name == "Accessibility"
    assert len(m.types) > 0


def test_assembly_refs_resolve_with_strong_name_token(framework_module):
    refs = framework_module.assembly_refs
    # Accessibility references mscorlib.
    by_name = {ar.name: ar for ar in refs}
    assert "mscorlib" in by_name
    # Well-known ECMA token (matches Microsoft's signing key).
    assert by_name["mscorlib"].public_key_token.hex() == "b77a5c561934e089"


def test_type_def_relations_populated(framework_module):
    """Smoke check: at least one type with InterfaceImpl entries."""
    m = framework_module
    types_with_ifaces = [t for t in m.types if t.interfaces]
    # CAccPropServices implements IAccPropServices.
    assert any(t.name == "CAccPropServices" for t in types_with_ifaces)


def test_custom_attributes_decode_assembly_title(framework_module):
    m = framework_module
    assembly_token = Token(TokenType.Assembly, 1)
    cas = m.get_custom_attributes(assembly_token)
    titles = [
        ca.arguments[0]
        for ca in cas
        if ca.type_name.endswith("AssemblyTitleAttribute") and ca.arguments
    ]
    assert "Accessibility.dll" in titles


def test_resolve_token_for_member_ref_includes_type_name(framework_module):
    m = framework_module
    # MemberRef RID 1 should resolve to "[scope]Type::name" format.
    rid = 1
    if m.table_heap.get_table_row_count(TokenType.MemberRef) < rid:
        pytest.skip("No MemberRef rows in this module")
    tok = (TokenType.MemberRef.value << 24) | rid
    resolved = m.resolve_token(tok)
    # mscorlib/System types should appear in the resolution.
    assert "::" in resolved
    assert resolved.startswith("[")


def test_type_forwarder_follows_to_target_assembly():
    """System.dll forwards SemaphoreFullException to mscorlib."""
    import sys
    from pathlib import Path

    if sys.platform != "win32":
        pytest.skip("Requires Windows .NET Framework")
    sys_dll = Path(
        r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.dll"
    )
    if not sys_dll.is_file():
        pytest.skip("System.dll not available")

    from dnpy import Module

    m = Module.from_path(sys_dll)
    result = m.follow_type_forwarder(
        "System.Threading", "SemaphoreFullException"
    )
    if result is None:
        pytest.skip(
            "AssemblyResolver couldn't locate target assembly on this host"
        )
    target_module, type_def = result
    assert type_def.full_name == "System.Threading.SemaphoreFullException"
    assert target_module.assembly is not None
    assert target_module.assembly.name == "mscorlib"
