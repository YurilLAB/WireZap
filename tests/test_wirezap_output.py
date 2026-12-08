import errno
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from tools.wirezap import output
from tools.wirezap.output import new_output, sync_directory


REAL_FSYNC = os.fsync
REAL_LINK = os.link
REAL_OPEN = os.open


class PublicationOrderTest(unittest.TestCase):
    """Check the crash-consistency steps of a new private output file."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.destination = self.folder / "entry.json"
        self.events = []

    def record_fsync(self, descriptor):
        status = os.fstat(descriptor)
        kind = "directory" if stat.S_ISDIR(status.st_mode) else "file"
        self.events.append((kind, status))
        return REAL_FSYNC(descriptor)

    def record_link(self, source, target, **kwargs):
        REAL_LINK(source, target, **kwargs)
        self.events.append(("link", Path(target)))

    def publish(self, data=b"accepted\n"):
        with patch("os.fsync", side_effect=self.record_fsync), \
                patch("os.link", side_effect=self.record_link):
            with new_output(self.destination) as stream:
                stream.write(data)

    def test_content_is_flushed_before_the_name_and_the_name_before_success(self):
        self.publish()
        kinds = [event[0] for event in self.events]
        self.assertEqual(kinds[:2], ["file", "link"])
        self.assertTrue(os.path.samestat(self.events[0][1], self.destination.stat()))
        self.assertEqual(self.events[1][1], self.destination)
        if os.name == "posix":
            self.assertEqual(kinds, ["file", "link", "directory"])
            self.assertTrue(os.path.samestat(self.events[2][1], self.folder.stat()))
        else:
            self.assertEqual(kinds, ["file", "link"])
        self.assertEqual(self.destination.read_bytes(), b"accepted\n")
        self.assertEqual(list(self.folder.iterdir()), [self.destination])

    @unittest.skipUnless(os.name == "posix", "directories can only be flushed on POSIX")
    def test_unsupported_directory_flush_is_tolerated(self):
        for error in (errno.EINVAL, errno.EBADF):
            with self.subTest(errno=error):
                def refuse(descriptor):
                    if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                        raise OSError(error, os.strerror(error))
                    return REAL_FSYNC(descriptor)
                destination = self.folder / f"entry-{error}.json"
                with patch("os.fsync", side_effect=refuse):
                    with new_output(destination) as stream:
                        stream.write(b"{}\n")
                self.assertEqual(destination.read_bytes(), b"{}\n")

    @unittest.skipUnless(os.name == "posix", "directories can only be flushed on POSIX")
    def test_directory_that_cannot_be_opened_for_reading_still_publishes(self):
        def refuse(path, flags, *args, **kwargs):
            if Path(path) == self.folder:
                raise PermissionError(errno.EACCES, "write-only directory")
            return REAL_OPEN(path, flags, *args, **kwargs)
        with patch("os.open", side_effect=refuse):
            sync_directory(self.folder)
            with new_output(self.destination) as stream:
                stream.write(b"{}\n")
        self.assertEqual(self.destination.read_bytes(), b"{}\n")

    @unittest.skipUnless(os.name == "posix", "directories can only be flushed on POSIX")
    def test_failed_directory_flush_withdraws_the_new_name_and_reports_failure(self):
        def fail(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.EIO, "I/O error")
            return REAL_FSYNC(descriptor)
        with patch("os.fsync", side_effect=fail), self.assertRaises(OSError) as raised:
            with new_output(self.destination) as stream:
                stream.write(b"{}\n")
        self.assertEqual(raised.exception.errno, errno.EIO)
        self.assertEqual(list(self.folder.iterdir()), [])
        # A competitor's entry at the same name is never withdrawn.
        self.destination.write_bytes(b"competitor\n")
        with patch("os.fsync", side_effect=fail), self.assertRaises(FileExistsError):
            with new_output(self.destination) as stream:
                stream.write(b"{}\n")
        self.assertEqual(self.destination.read_bytes(), b"competitor\n")
        self.assertEqual(list(self.folder.iterdir()), [self.destination])

    def test_windows_has_no_directory_flush(self):
        with patch.object(output.os, "name", "nt"), patch("os.open") as opened:
            sync_directory(self.folder)
        opened.assert_not_called()


if __name__ == "__main__":
    unittest.main()
