"""
.NET Assembly analysis with dnpy

This file demonstrates basic features of the dnpy library.
"""

import sys
from pathlib import Path
from typing import Optional

from dnpy import Module
from dnpy.metadata.opcodes import OpCodes


class AssemblyAnalyzer:
    """Simple assembly analyzer"""

    def __init__(self, assembly_path: Path):
        self.assembly_path = assembly_path
        self.module: Optional[Module] = None

    def load_assembly(self) -> bool:
        """Load the assembly"""
        try:
            if not self.assembly_path.exists():
                print(f"Assembly not found: {self.assembly_path}")
                return False

            print(f"Loading assembly: {self.assembly_path}")
            self.module = Module.from_path(self.assembly_path)
            print("Assembly loaded successfully!")
            return True

        except Exception as e:
            print(f"Failed to load assembly: {e}")
            return False

    def show_basic_info(self):
        """Show basic information"""
        if not self.module:
            return

        print("\n--- ASSEMBLY INFO ---")

        # Module info
        module_def = self.module.module_def
        print(f"Module: {module_def.name}")

        # Assembly info
        if self.module.assembly:
            assembly = self.module.assembly
            print(f"Assembly: {assembly.name}")
            print(
                f"Version: {assembly.major_version}.{assembly.minor_version}.{assembly.build_number}.{assembly.revision_number}"
            )
        else:
            print("This is a module, not an assembly")

    def list_types(self):
        """List all types"""
        if not self.module:
            return

        print(f"\n--- TYPES ({len(self.module.types)}) ---")

        for type_def in self.module.types[:10]:  # First 10 types
            visibility = "public" if type_def.is_public else "private"
            kind = "interface" if type_def.is_interface else "class"
            print(f"  {type_def.name} ({visibility} {kind})")

        if len(self.module.types) > 10:
            print(f"  ... and {len(self.module.types) - 10} more types")

    def find_main_method(self):
        print("\n--- Entry Point Method ---")

        method = self.module.entry_point
        if method:
            print(f"Main method found: {method}")
            print(f"  Signature: {method.parsed_signature}")
            print(f"  RVA: 0x{method.rva:x}")
            return

        print("Main method not found")

    def show_strings(self):
        """Show strings in the assembly"""
        if not self.module:
            return

        print("\n--- STRINGS ---")

        strings = []
        for type_def in self.module.types:
            for method in type_def.methods:
                if not method.instructions:
                    continue

                for instruction in method.instructions:
                    if instruction.opcode == OpCodes.Ldstr:
                        string_value = instruction.operand
                        if (
                            isinstance(string_value, str)
                            and len(string_value) > 3
                        ):
                            strings.append(string_value)

        # Remove duplicates and show
        unique_strings = list(set(strings))
        print(f"Found {len(unique_strings)} unique strings:")

        for string in unique_strings[:20]:  # First 20 strings
            print(f"  '{string}'")

        if len(unique_strings) > 20:
            print(f"  ... and {len(unique_strings) - 20} more strings")

    def count_methods(self):
        """Show method counts"""
        if not self.module:
            return

        print("\n--- METHOD STATISTICS ---")

        total_methods = sum(
            len(type_def.methods) for type_def in self.module.types
        )
        static_count = 0
        public_count = 0

        for type_def in self.module.types:
            for method in type_def.methods:
                if method.is_static:
                    static_count += 1
                if method.is_public:
                    public_count += 1

        print(f"Total methods: {total_methods}")
        print(f"Static methods: {static_count}")
        print(f"Public methods: {public_count}")

    def run_analysis(self):
        """Run the analysis"""
        if not self.load_assembly():
            return

        self.show_basic_info()
        self.list_types()
        self.find_main_method()
        self.show_strings()
        self.count_methods()

        print("\n--- ANALYSIS COMPLETE ---")


def main():
    if len(sys.argv) != 2:
        print("Usage: python comprehensive_example.py <assembly_file>")
        print("Example: python comprehensive_example.py test.exe")
        return

    assembly_path = Path(sys.argv[1])
    analyzer = AssemblyAnalyzer(assembly_path)
    analyzer.run_analysis()


if __name__ == "__main__":
    main()
