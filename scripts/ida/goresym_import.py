# Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.
"""Apply current GoReSym JSON function symbols using the IDA 9.5 Python API.

Run with File -> Script file, or import this module and call main(json_path).
No external Python packages or type definitions are required.
"""

import json
from pathlib import Path


def load_symbols(path):
    """Validate the entire document before changing the database."""
    with open(path, encoding="utf-8-sig") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise ValueError("Expected a GoReSym JSON object")
    base = data.get("ImageBase")
    if type(base) is not int or not 0 <= base < 2**64:
        raise ValueError("ImageBase must be an unsigned address; export JSON with current GoReSym")
    if not isinstance(data.get("Version"), str):
        raise ValueError("Version must be a string")
    symbols = []
    seen = set()
    for key in ("UserFunctions", "StdFunctions"):
        functions = data.get(key)
        if not isinstance(functions, list):
            raise ValueError(f"{key} must be an array; export JSON with current GoReSym")
        for function in functions:
            if not isinstance(function, dict):
                raise ValueError("Invalid function entry")
            start, end, name = (function.get(k) for k in ("Start", "End", "FullName"))
            if (type(start) is not int or type(end) is not int
                    or not 0 < start <= end < 2**64
                    or not isinstance(name, str) or not name.strip() or "\0" in name):
                raise ValueError(f"Invalid function address or name: {function!r}")
            if start not in seen:
                symbols.append((start, end, name))
                seen.add(start)
    return data, symbols


def main(json_path=None):
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_idaapi
    import ida_kernwin
    import ida_name
    import ida_nalt

    if json_path is None:
        input_path = ida_nalt.get_input_file_path()
        default = str(Path(input_path).with_suffix(".json")) if input_path else "*.json"
        json_path = ida_kernwin.ask_file(
            False, default, "FILTER GoReSym JSON|*.json\nSelect GoReSym symbols"
        )
    if not json_path:
        return
    data, symbols = load_symbols(json_path)
    delta = ida_nalt.get_imagebase() - data["ImageBase"]
    if not ida_auto.auto_wait():
        print("GoReSym: analysis cancelled; symbols were not imported")
        return
    renamed = skipped = failed = 0
    ida_kernwin.show_wait_box("Importing GoReSym function symbols...")
    try:
        for start, end, name in symbols:
            if ida_kernwin.user_cancelled():
                break
            start, end = start + delta, end + delta
            # A zero-length entry such as runtime.etext is a label, not a function.
            last = end - 1 if end > start else start
            if not 0 <= start <= last < ida_idaapi.BADADDR:
                skipped += 1
                continue
            if not ida_bytes.is_mapped(start) or not ida_bytes.is_mapped(last):
                skipped += 1
                continue
            if end > start:
                existing = ida_funcs.get_func(start)
                if existing is None:
                    if not ida_funcs.add_func(start, end):
                        failed += 1
                        continue
                elif existing.start_ea != start:
                    skipped += 1
                    continue
            flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
            if ida_name.set_name(start, name, flags):
                renamed += 1
            else:
                failed += 1
    finally:
        ida_kernwin.hide_wait_box()
    remaining = len(symbols) - renamed - skipped - failed
    print(f"GoReSym: Go {data['Version'] or 'unknown'}, renamed {renamed}, "
          f"skipped {skipped}, failed {failed}, remaining {remaining}")
    return renamed, skipped, failed


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"GoReSym: {error}")
