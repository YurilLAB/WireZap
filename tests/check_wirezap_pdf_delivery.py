"""Check a synthetic searchable report exported through Save PDF and Email PDF.

Use Python 3 with pypdf installed. From the repo root, for example:

    python3 tests/check_wirezap_pdf_delivery.py reviewed.txt \\
        outgoing/wirezap-reviewed-report.pdf drafts/wirezap-report-draft.eml

Use the reviewed UTF-8 text from the same snapshot. Choose short lines without
tabs or line wrapping. For a draft saved in another language, pass its subject
and body text with --subject and --body. This check compares nonblank rows and ignores outer
whitespace. It checks a locally generated fixture, not arbitrary third-party
PDFs, image-based exports or the appearance of the rendered pages.
"""

import argparse
from email import policy
from email.parser import BytesParser
from io import BytesIO
from pathlib import Path
import sys

PDF_NAME = "wirezap-reviewed-report.pdf"
DRAFT_SUBJECT = "Reviewed report"
DRAFT_BODY = "The reviewed report is attached."
MESSAGE_HEADERS = {"x-unsent", "subject", "mime-version", "content-type"}
RESTRICTED_KEYS = {
    "/A", "/AA", "/AF", "/AcroForm", "/Annots", "/EF", "/EmbeddedFiles", "/Info", "/JavaScript", "/JS",
    "/Launch", "/Metadata", "/Names", "/OpenAction", "/PieceInfo", "/Prev", "/RichMedia",
    "/URI",
}
RESTRICTED_TYPES = {"/Action", "/Annot", "/EmbeddedFile", "/Filespec", "/Metadata"}
ACTION_NAMES = {"/GoToR", "/ImportData", "/JavaScript", "/Launch", "/SubmitForm", "/URI"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_fixture(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "Fixture exceeds the checker's size limit.")
    return data


def check_message(raw, pdf, subject=DRAFT_SUBJECT, body_text=DRAFT_BODY):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    headers = [name.lower() for name in message.keys()]
    require(len(headers) == len(MESSAGE_HEADERS) and set(headers) == MESSAGE_HEADERS,
            "The draft contains missing, duplicate or unexpected message headers.")
    require(message["X-Unsent"] == "1" and message["MIME-Version"] == "1.0"
            and message["Subject"] == subject
            and message.get_params() == [("multipart/mixed", ""), ("boundary", "wirezap-reviewed-attachment")]
            and not message.preamble and not message.epilogue,
            "Expected an unsent draft with a multipart body.")
    parts = list(message.walk())
    require(len(parts) == 3 and not any(part.defects for part in parts),
            "The draft contains malformed or unexpected MIME parts.")
    _, body, attachment = parts
    # ASCII wording is sent as is. Other text is UTF-8 in Base64.
    plain = ([key.lower() for key in body.keys()] == ["content-type"]
             and body.get_params() == [("text/plain", ""), ("charset", "us-ascii")])
    encoded = ([key.lower() for key in body.keys()] == ["content-type", "content-transfer-encoding"]
               and body.get_params() == [("text/plain", ""), ("charset", "utf-8")]
               and body["Content-Transfer-Encoding"].lower() == "base64")
    require((plain or encoded) and body.get_content().strip() == body_text,
            "Unexpected draft body.")
    attachment_headers = [name.lower() for name in attachment.keys()]
    require(len(attachment_headers) == 3
            and set(attachment_headers) == {"content-type", "content-disposition", "content-transfer-encoding"}
            and attachment.get_params() == [("application/pdf", "")]
            and attachment.get_params(header="content-disposition") == [("attachment", ""), ("filename", PDF_NAME)]
            and attachment["Content-Transfer-Encoding"].lower() == "base64"
            and attachment.get_content() == pdf and not attachment.defects,
            "The draft must attach the exact saved recipient PDF.")


def check_objects(reader):
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

    # Check the complete cross-reference table, including compressed and unreferenced
    # objects, as well as the catalog reachable from the current trailer.
    queue = [reader.trailer]
    for generation, offsets in reader.xref.items():
        queue.extend(IndirectObject(number, generation, reader)
                     for number, offset in offsets.items() if number and offset)
    queue.extend(IndirectObject(number, 0, reader) for number in reader.xref_objStm)
    seen = set()
    while queue:
        value = queue.pop()
        if isinstance(value, IndirectObject):
            key = (value.idnum, value.generation)
            if key not in seen:
                seen.add(key)
                queue.append(value.get_object())
        elif isinstance(value, DictionaryObject):
            kind = value.get("/Type")
            require(not RESTRICTED_KEYS.intersection(value)
                    and kind not in RESTRICTED_TYPES
                    and value.get("/S") not in ACTION_NAMES
                    and (kind, value.get("/Subtype")) != ("/XObject", "/Form"),
                    "The PDF has unexpected document metadata, actions or embedded objects.")
            queue.extend(value.values())
        elif isinstance(value, ArrayObject):
            queue.extend(value)


def nonblank_rows(text):
    return [line.strip() for line in text.splitlines() if line.strip()]


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("reviewed", type=Path, help="UTF-8 reviewed text from the same snapshot")
    parser.add_argument("pdf", type=Path, help="PDF from the desktop Save PDF action")
    parser.add_argument("draft", type=Path, help="local message from the desktop Email PDF action")
    parser.add_argument("--subject", default=DRAFT_SUBJECT, help="expected draft subject")
    parser.add_argument("--body", default=DRAFT_BODY, help="expected draft body text")
    args = parser.parse_args()
    try:
        from pypdf import PdfReader
        from pypdf.errors import PyPdfError
    except ModuleNotFoundError:
        parser.exit(2, "Install pypdf to run this optional PDF check.\n")
    try:
        pdf = read_fixture(args.pdf, 16 * 1024 * 1024)
        expected = read_fixture(args.reviewed, 1024 * 1024).decode("utf-8")
        check_message(read_fixture(args.draft, 24 * 1024 * 1024), pdf, args.subject, args.body)
        require(pdf.rstrip(b"\r\n").endswith(b"%%EOF"), "Unexpected data after the PDF document.")
        reader = PdfReader(BytesIO(pdf), strict=True)
        require(not reader.is_encrypted and reader.metadata is None and reader.xmp_metadata is None,
                "Expected a readable recipient PDF without document information or XMP.")
        check_objects(reader)
        expected_rows = nonblank_rows(expected)
        require(expected_rows, "Choose a searchable fixture with at least one nonblank row.")
        require(nonblank_rows("\n".join(page.extract_text() for page in reader.pages)) == expected_rows,
                "Extracted PDF rows differ from the reviewed fixture.")
    except (OSError, PyPdfError, ValueError, KeyError, TypeError) as error:
        print(f"Recipient check failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified {len(reader.pages)} PDF pages, {len(expected_rows)} nonblank rows, "
          "document metadata checks and one byte-identical email attachment.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
