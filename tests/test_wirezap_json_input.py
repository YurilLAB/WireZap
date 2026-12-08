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

    def test_ambiguous_or_unrepresentable_values_are_rejected(self):
        rejected = (
            b'{"a":1,"\\u0061":2}',          # a duplicate name after unescaping
            b'{"a":{"b":1,"b":1}}',          # a nested duplicate with equal values
            b'[NaN]', b'[Infinity]', b'[-Infinity]', b'[1e999]', b'[-1e999]', b'[1E400]',
            b'[' + b'9' * 4301 + b']',       # Python's integer string conversion limit
            b'\xef\xbb\xbf{}',               # a byte order mark without allow_bom
            b'"\xc0\xaf"', b'"\xed\xa0\x80"', b'"\xff"',  # overlong, encoded surrogate, invalid byte
            '{}'.encode("utf-16"), b'{"a":1,}', b"{'a':1}", b'[1] [2]', b'"\x01"',
        )
        for raw in rejected:
            with self.subTest(raw=raw[:24]):
                with self.assertRaises(ValueError):
                    json_input.decode_json(raw)

    def test_accepted_numbers_and_strings_keep_python_values(self):
        composed, decomposed = "\N{LATIN SMALL LETTER E WITH ACUTE}", "e\N{COMBINING ACUTE ACCENT}"
        cases = (
            (b'[-0]', [0]), (b'[0.1e-400]', [0.0]), (b'[1.0]', [1.0]),
            (b'[' + b'9' * 4300 + b']', [int("9" * 4300)]),
            # An escaped surrogate pair is one character; JSON names it with two escapes.
            (b'"\\ud83d\\ude00"', "\U0001f600"), (b'"\\uD83D\\uDE00"', "\U0001f600"),
            # An escaped backslash before "ud800" is ordinary text, not a surrogate escape.
            (b'"\\\\ud800"', "\\ud800"), (b'{"\\\\uDFFF":"\\\\\\\\udc00"}', {"\\uDFFF": "\\\\udc00"}),
            (b'"\\u00e9"', composed), (f'"{composed}"'.encode(), composed),
            (f'"{decomposed}"'.encode(), decomposed),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw[:24]):
                value = json_input.decode_json(raw)
                self.assertEqual(value, expected)
                self.assertEqual(repr(value), repr(expected))
        # Canonically equivalent names stay distinct; schemas compare names exactly.
        self.assertEqual(json_input.decode_json(f'{{"{composed}":1,"{decomposed}":2}}'.encode()),
                         {composed: 1, decomposed: 2})
        self.assertEqual(json_input.decode_json(b'\xef\xbb\xbf{"a":[]}', allow_bom=True), {"a": []})
        with self.assertRaises(ValueError):
            json_input.decode_json(b'\xef\xbb\xbf\xef\xbb\xbf{}', allow_bom=True)

    def test_lone_surrogate_escapes_are_rejected_unless_the_reader_allows_them(self):
        """I-JSON (RFC 7493, section 2.1) forbids them: other parsers replace, keep or reject them."""
        lone = (
            b'"\\ud800"', b'"\\uDBFF"', b'"\\udc00"', b'"\\uDFFF"',  # either half alone, either case
            b'"\\ude00\\ud83d"',                                  # a pair in the wrong order
            b'"\\ud83d\\ud83d\\ude00"', b'"\\ud83d\\ude00\\ude00"',  # one half too many
            b'"\\ud83d x\\ude00"', b'"\\ud83d\\\\ude00"',       # halves apart; an escaped backslash
            b'{"\\ud800":1}', b'{"a":["ok",{"b":"\\udc00"}]}', b'[[[["\\ud800"]]]]',
        )
        for raw in lone:
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(ValueError, "Lone surrogate"):
                    json_input.decode_json(raw)
                with self.assertRaisesRegex(ValueError, "Lone surrogate"):
                    json_input.decode_json(b'\xef\xbb\xbf' + raw, allow_bom=True)
                value = json_input.decode_json(raw, allow_lone_surrogates=True)
                self.assertEqual(value, json.loads(raw))
                # The reader keeps the code unit, and ASCII output escapes it again.
                self.assertEqual(json.loads(json.dumps(value)), value)
        # Structure limits and duplicate names still come first, and encoded surrogates stay invalid UTF-8.
        with patch.object(json_input, "MAX_JSON_DEPTH", 1):
            with self.assertRaisesRegex(ValueError, "structure limit"):
                json_input.decode_json(b'[["\\ud800"]]')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            json_input.decode_json(b'{"\\ud800":1,"\\ud800":2}')
        with self.assertRaises(UnicodeDecodeError):
            json_input.decode_json(b'"\xed\xa0\x80"', allow_lone_surrogates=True)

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
