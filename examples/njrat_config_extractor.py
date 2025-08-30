"""
https://github.com/CAPESandbox/CAPE-parsers/blob/main/cape_parsers/CAPE/community/Njrat.py

This is a simplified version of the njrat file found among the CAPE Parsers.
It was written solely as a quick guide for dnpy.

Sample tested: 8453450211f1fd3c59260717cef1872a85a303345d8175696c699fa0bdd197c7
"""

from dnpy import Module
from dnpy.model import MethodDef, FieldDef
from dnpy.metadata.il import Instruction
from dnpy.metadata.opcodes import OpCodes

from pathlib import Path


# https://github.com/CAPESandbox/CAPE-parsers/blob/2d00b1b7e21b4fbe72db5377abe9ede8f7960d85/cape_parsers/CAPE/community/Njrat.py#L25
CONFIG_MAPPING = {
    "DR": "directory",
    "EXE": "executable",
    "H": "domain",
    "P": "port",
    "VN": "campaign_id",
    "VR": "version",
    "RG": "registry_value",
    "x": "port",
    "ss": "domain",
}


def extract_config(method: MethodDef) -> dict:
    result = {}
    instructions = method.instructions
    for i in range(len(instructions)):
        if instructions[i].opcode == OpCodes.Stsfld:
            field: FieldDef = instructions[i].operand
            if field.name in CONFIG_MAPPING:
                config_type = CONFIG_MAPPING.get(field.name)
                print(f"Config type found: {config_type}")
                result[config_type] = instructions[i - 1].operand
    return result


def find_pattern(instructions: list[Instruction]) -> bool:
    """
    Example:
        ldstr dreem.linkpc.net
        stsfld H
        ldstr 6400
        stsfld P
        ldstr !'!@!'!
        stsfld Y
    """
    for i in range(len(instructions)):
        if (
            instructions[i].opcode == OpCodes.Ldstr
            and instructions[i + 1].opcode == OpCodes.Stsfld
        ):
            return True
    return False


def find_config_function(module: Module) -> MethodDef | None:
    for module_type in module.types:
        for method in module_type.methods:
            if method.name == ".cctor" and find_pattern(method.instructions):
                return method
    return None


def main():
    import sys
    if len(sys.argv) != 2:
        print("Usage: python njrat_config_extractor.py <assembly_file>")
        print("Example: python njrat_config_extractor.py test.exe")
        return
    file_path = Path(sys.argv[1])
    module = Module.from_path(file_path)
    if config_method := find_config_function(module):
        print(
            f"Found Config Set Method, Name: {config_method.name}, Token: {config_method.token}"
        )
        config = extract_config(config_method)
        print(config)


if __name__ == "__main__":
    main()
