"""Contract tests for IDA 9.5 APIs and the current GoReSym JSON schema."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

import goresym_import


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "symbols.json"

    def write(self, data):
        self.path.write_text(json.dumps(data), encoding="utf-8")

    def document(self, **fields):
        return {"Version": "1.27.4", "ImageBase": 0x400000,
                "UserFunctions": [], "StdFunctions": [], **fields}

    def test_current_document(self):
        self.write(self.document())
        self.assertEqual(goresym_import.load_symbols(self.path)[1], [])

    def test_reject_legacy_and_invalid_documents(self):
        missing_base = self.document()
        del missing_base["ImageBase"]
        missing_functions = self.document()
        del missing_functions["StdFunctions"]
        for bad in [[], {}, missing_base, missing_functions,
                    self.document(ImageBase=None), self.document(ImageBase=True),
                    self.document(Version=None), self.document(UserFunctions=None),
                    self.document(UserFunctions={}), self.document(UserFunctions=False),
                    self.document(UserFunctions=[{"Start": True, "End": 2, "FullName": "x"}]),
                    self.document(UserFunctions=[{"Start": 2, "End": 1, "FullName": "x"}])]:
            self.write(bad)
            with self.assertRaises(ValueError):
                goresym_import.load_symbols(self.path)

    def ida_modules(self):
        funcs = types.SimpleNamespace(get_func=Mock(return_value=None), add_func=Mock(return_value=True))
        names = types.SimpleNamespace(SN_NOWARN=1, SN_NOCHECK=2, SN_FORCE=4, set_name=Mock(return_value=True))
        ui = types.SimpleNamespace(show_wait_box=Mock(), hide_wait_box=Mock(),
                                   user_cancelled=Mock(return_value=False), ask_file=Mock(return_value=None))
        return {
            "ida_auto": types.SimpleNamespace(auto_wait=Mock(return_value=True)),
            "ida_bytes": types.SimpleNamespace(is_mapped=lambda ea: 0x501000 <= ea < 0x502000),
            "ida_funcs": funcs, "ida_name": names, "ida_kernwin": ui,
            "ida_idaapi": types.SimpleNamespace(BADADDR=2**64 - 1),
            "ida_nalt": types.SimpleNamespace(get_imagebase=lambda: 0x500000,
                                               get_input_file_path=lambda: str(self.path.with_suffix(".exe"))),
        }

    def test_rebase_create_and_skip_unmapped(self):
        self.write(self.document(UserFunctions=[
            {"Start": 0x401000, "End": 0x401010, "FullName": "main.main"},
            {"Start": 0x401020, "End": 0x401020, "FullName": "runtime.etext"},
            {"Start": 0x900000, "End": 0x900010, "FullName": "unmapped"},
        ]))
        modules = self.ida_modules()
        with patch.dict(sys.modules, modules), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(goresym_import.main(self.path), (2, 1, 0))
        modules["ida_funcs"].add_func.assert_called_once_with(0x501000, 0x501010)
        self.assertEqual(modules["ida_name"].set_name.call_args_list[0].args[:2], (0x501000, "main.main"))
        modules["ida_kernwin"].hide_wait_box.assert_called_once()

    def test_cancel_file_selection(self):
        modules = self.ida_modules()
        with patch.dict(sys.modules, modules):
            self.assertIsNone(goresym_import.main())
        modules["ida_kernwin"].ask_file.assert_called_once_with(
            False, str(self.path), "FILTER GoReSym JSON|*.json\nSelect GoReSym symbols")
        modules["ida_auto"].auto_wait.assert_not_called()

    def test_cancel_analysis(self):
        self.write(self.document())
        modules = self.ida_modules()
        modules["ida_auto"].auto_wait.return_value = False
        with patch.dict(sys.modules, modules), contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(goresym_import.main(self.path))
        modules["ida_name"].set_name.assert_not_called()
        modules["ida_kernwin"].show_wait_box.assert_not_called()

    def test_invalid_document_does_not_change_database(self):
        self.write(self.document(UserFunctions=None))
        modules = self.ida_modules()
        with patch.dict(sys.modules, modules), self.assertRaises(ValueError):
            goresym_import.main(self.path)
        modules["ida_auto"].auto_wait.assert_not_called()
        modules["ida_funcs"].add_func.assert_not_called()
        modules["ida_name"].set_name.assert_not_called()


if __name__ == "__main__":
    unittest.main()
