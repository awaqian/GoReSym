# Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.
import atexit
import json
import os
from datetime import datetime
CLI_AVAILABLE = True
try:
    import idapro
except ImportError:
    CLI_AVAILABLE = False
import idaapi
import ida_bytes
import ida_funcs
import ida_name
import ida_typeinf
import ida_kernwin


class ImportCancelled(Exception):
    pass


class IDAStatusHandler:
    """Match the staged, cancellable wait window used by the IL2CPP script."""

    def __init__(self, headless=False):
        self.headless = headless
        self.step = "Initializing"
        self.max_items = self.current_items = 0
        self.start_time = self.step_start_time = datetime.now()
        self.last_updated_time = datetime.min

    def initialize(self):
        if not self.headless:
            ida_kernwin.show_wait_box("Processing GoReSym metadata")

    def update(self):
        if not self.headless and ida_kernwin.user_cancelled():
            raise ImportCancelled()
        now = datetime.now()
        if (now - self.last_updated_time).total_seconds() < 0.5:
            return
        self.last_updated_time = now
        percent = 100 * self.current_items / self.max_items if self.max_items else 0
        message = (
            "Running GoReSym script.\n"
            f"Current Step: {self.step}\n"
            f"Progress: {self.current_items}/{self.max_items} ({percent:.1f}%)\n"
            f"Elapsed: {now - self.step_start_time} ({now - self.start_time})"
        )
        if not self.headless:
            ida_kernwin.replace_wait_box(message)

    def update_step(self, step, max_items=0):
        print(step)
        self.step, self.max_items, self.current_items = step, max_items, 0
        self.step_start_time = datetime.now()
        self.last_updated_time = datetime.min
        self.update()

    def update_progress(self):
        self.current_items += 1
        if self.current_items == self.max_items:
            self.last_updated_time = datetime.min
        self.update()

    def items(self, step, items):
        self.update_step(step, len(items))
        for item in items:
            self.update()
            yield item
            self.update_progress()

    def shutdown(self):
        if not self.headless:
            ida_kernwin.hide_wait_box()


def iterable(obj):
    if obj is None:
        return False

    try:
        iter(obj)
    except Exception:
        return False
    else:
        return True


# https://gist.github.com/NyaMisty/693db2ce2e75c230f36b628fd7610852
# 'Synchonize to idb' right click equivalent
def resync_local_types():
    def is_autosync(name, tif):
        return idaapi.get_ordinal_from_idb_type(name, tif.get_decltype().to_bytes(1, "little")) != -1

    for ord in range(1, idaapi.get_ordinal_qty(None)):
        t = idaapi.tinfo_t()
        t.get_numbered_type(None, ord)
        typename = t.get_type_name()
        if typename.startswith("#"):
            continue

        autosync = is_autosync(typename, t)
        # print('Processing struct %d: %s%s' % (ord, typename, ' (autosync) ' if autosync else ''))
        idaapi.import_type(None, -1, typename, idaapi.IMPTYPE_OVERRIDE)
        if autosync:
            continue
        struc = idaapi.get_struc(idaapi.get_struc_id(typename))
        if not struc:
            continue
        struc.ordinal = -1
        idaapi.save_struc(struc, False)


def get_type_by_name(name):
    t = idaapi.tinfo_t()
    t.get_named_type(None, name)
    return t


def set_function_signature(ea, typedef):
    idaapi.apply_type(ea, ida_typeinf.parse_decl(typedef, ida_typeinf.PT_SIL), idaapi.TINFO_DEFINITE)



def import_primitives():
    type_map = {
        "BUILTIN_STRING": "string",
        "uint8_t": "uint8",
        "uint16_t": "uint16",
        "uint32_t": "uint32",
        "uint64_t": "uint64",
        "int8_t": "int8",
        "int16_t": "int16",
        "int32_t": "int32",
        "double": "float64",
        "float": "float32",
        "complex64_t": "complex64",
        "complex128_t": "complex128",
        "void*": "uintptr",  # should be uint64 or uint32 depending on ptr size, but this works too
        "uint8": "byte",
        "int32": "rune",
        "int": "void*",  # int in GO depends on architecture size
    }

    ida_typeinf.idc_parse_types("struct BUILTIN_INTERFACE{void *tab;void *data;};", ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)
    ida_typeinf.idc_parse_types("struct BUILTIN_STRING{char *ptr;size_t len;};", ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)

    ida_typeinf.idc_parse_types("struct complex64_t{float real;float imag;};", ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)
    ida_typeinf.idc_parse_types("struct complex128_t{double real;double imag;};", ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)

    for ida_type, gotype in type_map.items():
        ida_typeinf.idc_parse_types(f"typedef {ida_type} {gotype};", ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)


def forward_declare_structs(types):
    for typ in types:
        if typ["Kind"] == "Struct":
            ida_typeinf.idc_parse_types(f"struct {typ['CStr']};", ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)


def apply_hints(hints, status):
    for key, label in (("UserFunctions", "Processing user functions"),
                       ("StdFunctions", "Processing standard functions")):
        for func in status.items(label, hints.get(key) or []):
            ida_bytes.del_items(func["Start"])
            ida_funcs.add_func(func["Start"])
            idaapi.add_func(func["Start"], func["End"])
            idaapi.set_name(func["Start"], func["FullName"],
                            idaapi.SN_NOWARN | idaapi.SN_NOCHECK | ida_name.SN_FORCE)

    types = hints.get("Types") or []
    if types:
        status.update_step("Importing primitive types")
        import_primitives()
        # Forward declarations prevent IDA from creating invalid struct typedefs.
        for typ in status.items("Forward declaring structures", types):
            if typ["Kind"] == "Struct":
                ida_typeinf.idc_parse_types(f"struct {typ['CStr']};",
                                           ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)
        for typ in status.items("Importing reconstructed types", types[::-1]):
            if typ.get("CReconstructed"):
                errors = ida_typeinf.idc_parse_types(typ["CReconstructed"] + ";",
                                                    ida_typeinf.HTI_PAKDEF | ida_typeinf.HTI_DCL)
                if errors > 0:
                    print(typ["CReconstructed"], "failed to import")

    abi_typ = get_type_by_name("abi_Type") if types or hints.get("Interfaces") else None
    for key, label in (("Types", "Applying type symbols"),
                       ("Interfaces", "Applying interface symbols")):
        for typ in status.items(label, hints.get(key) or []):
            idaapi.set_name(typ["VA"], typ["Str"],
                            idaapi.SN_NOWARN | idaapi.SN_NOCHECK | ida_name.SN_FORCE)
            ida_bytes.del_items(typ["VA"], 0, 4)
            idaapi.apply_tinfo(typ["VA"], abi_typ, idaapi.TINFO_DEFINITE)

    for key, name in status.items("Applying runtime metadata", [
            ("TabMeta", "runtime_pclntab"),
            ("ModuleMeta", "runtime_firstmoduledata")]):
        va = (hints.get(key) or {}).get("VA")
        if va:
            idaapi.set_name(va, name,
                            idaapi.SN_NOWARN | idaapi.SN_NOCHECK | ida_name.SN_FORCE)


def main(json_file, headless=False):
    status = IDAStatusHandler(headless=headless)
    status.initialize()
    try:
        status.update_step("Loading JSON metadata")
        with open(json_file, "r", encoding="utf-8") as rp:
            hints = json.load(rp)
        apply_hints(hints, status)
        status.update_step("Script execution complete.")
        print(f"Took: {datetime.now() - status.start_time}")
    except ImportCancelled:
        print("GoReSym import cancelled; completed changes remain in the database.")
    finally:
        status.shutdown()


def getargs() -> str:
    import argparse

    parser = argparse.ArgumentParser(description="Apply GoReSym renaming and type hints to an IDA database.")
    parser.add_argument("binary", help="Path to the Go binary file.")
    parser.add_argument("json_file", help="Path to the GoReSym output JSON file.")
    args = parser.parse_args()
    assert os.path.isfile(args.json_file)
    assert os.path.isfile(args.binary)
    idapro.open_database(args.binary, run_auto_analysis=True)
    atexit.register(idapro.close_database, True)
    return args.json_file


if __name__ == "__main__":
    json_path = None
    if CLI_AVAILABLE and ida_kernwin.is_ida_library(None, 0, None):
        json_path = getargs()
    else:
        json_path = ida_kernwin.ask_file(0, "*.json", "GoReSym output file")
    assert json_path is not None and os.path.isfile(json_path)

    main(json_path, headless=CLI_AVAILABLE and ida_kernwin.is_ida_library(None, 0, None))
