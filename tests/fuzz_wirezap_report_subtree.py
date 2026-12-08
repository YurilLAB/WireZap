"""Fuzz the packaged report's target subtree check against the ways servers read a path."""

from pathlib import Path
import posixpath
import sys
from urllib.parse import unquote_to_bytes

import atheris

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker"))

with atheris.instrument_imports():
    from zap_report_scope import in_report_subtree

ORIGIN = "https://app.example"
BASES = ("/museum", "/museum/", "/a/b", "/v1;x")
# Plain segments, dot segments, servlet ;parameters, percent escapes nested up to three
# times, separators that only some servers honour, and malformed escapes.
ATOMS = ("a", "b7", "x-y", ".", "..", "..;", "..;x", ".;", ";", ";x", "x;y", "%2e", "%2E%2e",
         "%2e%2e;", "%252e%252e", "%25252e%25252e", "%3b", "..%3b", "..%3Bx", "%2f", "%5C",
         "%252f", "\\", "%25", "%zz", "%", "", "%c0%ae", "?q=..", "#/..")
PLAIN = ("a", "b7", "x-y", "file.txt", "...", "..a", "a..")


def readings(path, base):
    """Pairs of (path, base) a server might resolve: as recorded and after each round of
    percent-decoding, each with and without ;parameters and with backslashes as separators."""
    value, root = path.encode(), base.encode()
    for _ in range(5):
        for strip in (False, True):
            for backslash in (False, True):
                pair = []
                for item in (value, root):
                    reading = item.replace(b"\\", b"/") if backslash else item
                    if strip:
                        reading = b"/".join(s.split(b";", 1)[0] for s in reading.split(b"/"))
                    pair.append(reading)
                yield tuple(pair)
        decoded, decoded_root = unquote_to_bytes(value), unquote_to_bytes(root)
        if (decoded, decoded_root) == (value, root):
            return
        value, root = decoded, decoded_root


def inside(path, base):
    resolved = posixpath.normpath(path or b"/")
    root = posixpath.normpath(base)
    return resolved == root or resolved.startswith(root.rstrip(b"/") + b"/")


def test_one_input(data):
    if len(data) < 2:
        return
    base = BASES[data[0] % len(BASES)]
    baseurl = ORIGIN + base
    plain = data[1] & 1
    atoms = PLAIN if plain else ATOMS
    segments = [atoms[n % len(atoms)] for n in data[2:34]]
    path = base.rstrip("/") + "/" + "/".join(segments)
    url = ORIGIN + path
    result = in_report_subtree(url, baseurl)
    if result not in (True, False, None):
        raise AssertionError(f"Unexpected result {result!r} for {url}")
    if result is True:
        recorded = path.partition("#")[0].partition("?")[0]
        for reading, root in readings(recorded, base):
            if not inside(reading, root):
                raise AssertionError(f"{url} was counted although {reading!r} leaves {root!r}")
    if plain and result is not True:
        raise AssertionError(f"Plain path {url} under {baseurl} was not counted")
    # A URL that only shares a string prefix with the target is outside it.
    sibling = ORIGIN + base.rstrip("/") + "-other/" + "/".join(segments)
    if in_report_subtree(sibling, baseurl) is not False:
        raise AssertionError(f"Sibling {sibling} was not excluded")
    lookalike = "https://app.example.evil" + path
    if in_report_subtree(lookalike, baseurl) is not False:
        raise AssertionError(f"Lookalike host {lookalike} was not excluded")


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
