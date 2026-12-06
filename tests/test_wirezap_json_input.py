from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_wirezap_cli import assessment
from test_wirezap_har import archive, entry, record_for
from tools.wirezap import json_input
from tools.wirezap.__main__ import main


class JsonInputBudgetTest(unittest.TestCase):
    def test_structural_limits_apply_before_materialization(self):
        cases = (
            ("MAX_JSON_DEPTH", 2, b'[{"a":0}]', b'[{"a":[]}]'),
            ("MAX_JSON_CONTAINERS", 3, b'[{},[]]', b'[{},[],{}]'),
            ("MAX_JSON_ITEMS", 3, b'[0,1,2]', b'[0,1,2,3]'),
            ("MAX_JSON_ITEMS", 2, b'{"a":1,"b":2}', b'{"a":1,"b":2,"c":3}'),
            ("MAX_JSON_SLOTS", 6, b'[[0,1],[2,3]]', b'[[0,1],[2,3,4]]'),
        )
        for setting, limit, accepted, rejected in cases:
            with self.subTest(setting=setting, accepted=accepted), patch.object(
                json_input, setting, limit, create=True
            ):
                self.assertEqual(json_input.decode_json(accepted), json.loads(accepted))
                with patch.object(json_input.json, "loads", side_effect=AssertionError("parsed too late")):
                    with self.assertRaisesRegex(ValueError, "structure limit"):
                        json_input.decode_json(rejected)

    def test_quoted_punctuation_escapes_and_unicode_do_not_consume_slots(self):
        samples = ('', '"', '\\', '\\"', '\\\\', '[{,}]:', 'café', '\U0001f600', '\n')
        for first in samples:
            for last in samples:
                value = {first: [last + '[[[[,]]]']}
                raw = json.dumps(value, ensure_ascii=False).encode()
                with self.subTest(value=value), patch.multiple(
                    json_input, MAX_JSON_DEPTH=2, MAX_JSON_CONTAINERS=2,
                    MAX_JSON_ITEMS=1, MAX_JSON_SLOTS=2, create=True,
                ):
                    self.assertEqual(json_input.decode_json(raw), value)
                    self.assertEqual(json_input.decode_json(b'\xef\xbb\xbf' + raw, allow_bom=True), value)

    def test_limits_keep_cli_diagnostics_private_and_publish_no_output(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source = directory / "private-filename"
            capture = directory / "private.har"
            labels = ["ordinary label"] * 33
            raw = archive({**entry(), "_labels": labels})
            capture.write_bytes(raw)
            cases = (
                ({**assessment(), "labels": labels}, []),
                (record_for(raw), ["--har", str(capture)]),
            )
            for record, args in cases:
                with self.subTest(args=args):
                    source.write_text(json.dumps(record), encoding="utf-8")
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(main([str(source), *args]), 0)
                    err, out = io.StringIO(), io.StringIO()
                    with patch.object(json_input, "MAX_JSON_ITEMS", 32), redirect_stderr(err), redirect_stdout(out):
                        code = main([str(source), *args, "--share-to", str(directory)])
                    self.assertEqual((code, out.getvalue(), err.getvalue()),
                                     (1, "", "Invalid WireZap assessment record.\n"))
                    self.assertEqual(set(directory.iterdir()), {source, capture})


if __name__ == "__main__":
    unittest.main()
