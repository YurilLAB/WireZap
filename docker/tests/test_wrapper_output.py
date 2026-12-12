import io
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

import zap_common
import zap_errors


class TestWrapperOutput(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        previous = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)

    def test_reports_create_and_overwrite_regular_relative_and_absolute_names(self):
        sub = self.root / 'reports'
        sub.mkdir()
        if os.name == 'posix':
            previous = os.umask(0o022)
            self.addCleanup(os.umask, previous)
        zap_common.write_report('reports/result', 'caf\u00e9')
        self.assertEqual('caf\u00e9'.encode(), (sub / 'result').read_bytes())
        zap_common.write_report(sub / 'result', b'\xff')
        self.assertEqual(b'\xff', (sub / 'result').read_bytes())
        if os.name == 'posix':
            # A report holds findings: readable by its owner only, whatever the umask.
            self.assertEqual(0o600, stat.S_IMODE((sub / 'result').stat().st_mode))

    @unittest.skipUnless(os.name == 'posix', 'file modes')
    def test_reports_are_private_unless_zap_report_mode_shares_them(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        with patch.dict(os.environ, {'ZAP_REPORT_MODE': ''}):
            zap_common.write_report(self.root / 'private.html', 'r')
        self.assertEqual(0o600, stat.S_IMODE((self.root / 'private.html').stat().st_mode))
        for value, expected in (('0640', 0o640), ('644', 0o644)):
            with patch.dict(os.environ, {'ZAP_REPORT_MODE': value}):
                zap_common.write_report(self.root / f'shared-{value}.html', 'r')
            self.assertEqual(expected, stat.S_IMODE((self.root / f'shared-{value}.html').stat().st_mode))
        # A plan stays private whatever the setting.
        with patch.dict(os.environ, {'ZAP_REPORT_MODE': '0644'}):
            with zap_common.publish_wrapper_output(self.root / 'plan.yaml', 'w') as plan:
                plan.write('env: {}')
        self.assertEqual(0o600, stat.S_IMODE((self.root / 'plan.yaml').stat().st_mode))
        # Nothing is left staged.
        self.assertEqual(['plan.yaml', 'private.html', 'shared-0640.html', 'shared-644.html'],
                         sorted(p.name for p in self.root.iterdir()))

    def test_zap_report_mode_takes_only_read_access_for_others(self):
        for bad in ('0666', '0755', '0400', 'rw-r--r--', '0x1a4', '06440', '00644'):
            with patch.dict(os.environ, {'ZAP_REPORT_MODE': bad}):
                with self.assertRaises(zap_common.PackagedJobInterrupted) as refused:
                    zap_common.report_mode()
                self.assertEqual(zap_errors.USAGE, refused.exception.category)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('ZAP_REPORT_MODE', None)
            self.assertEqual(0o600, zap_common.report_mode())

    def test_late_render_or_copy_error_leaves_old_output_and_cleans_staging(self):
        path = self.root / 'result'
        path.write_bytes(b'old')
        with self.assertRaisesRegex(ValueError, 'interrupted'):
            with zap_common.publish_wrapper_output(path, 'w') as out:
                out.write('incomplete')
                raise ValueError('interrupted')
        self.assertEqual(b'old', path.read_bytes())
        self.assertEqual([path], list(self.root.iterdir()))
        with self.assertRaises(UnicodeEncodeError):
            zap_common.write_report(path, '\ud800')
        self.assertEqual(b'old', path.read_bytes())

    def test_readonly_output_preserves_original(self):
        path = self.root / 'readonly'
        path.write_bytes(b'preserve')
        path.chmod(stat.S_IREAD)
        self.addCleanup(path.chmod, stat.S_IREAD | stat.S_IWRITE)
        if os.access(path, os.W_OK):
            self.skipTest('this account can write read-only files')
        with self.assertRaises(OSError):
            zap_common.write_report(path, b'ignored')
        self.assertEqual(b'preserve', path.read_bytes())

    def test_report_and_log_refuse_hardlinks(self):
        original = self.root / 'original'
        original.write_bytes(b'preserve')
        for name in ('report', 'zap.out'):
            os.link(original, name)
        with self.assertRaises(OSError):
            zap_common.write_report('report', 'replacement')
        with patch('subprocess.Popen') as start, self.assertRaises(OSError):
            zap_common._launch_zap(8090, [], False)
        start.assert_not_called()
        self.assertEqual(b'preserve', original.read_bytes())

    def test_report_and_log_refuse_links_and_linked_directories(self):
        target = self.root / 'real'
        target.mkdir()
        existing = target / 'existing'
        existing.write_bytes(b'preserve')
        for selected in (existing, target / 'missing'):
            link = self.root / 'zap.out'
            try:
                link.symlink_to(selected)
            except OSError as exc:
                if os.name == 'nt' and getattr(exc, 'winerror', None) == 1314:
                    self.skipTest('Windows symlink creation privilege unavailable')
                raise
            with self.assertRaises(OSError):
                zap_common.write_report(link, b'ignored')
            with patch('subprocess.Popen') as start, self.assertRaises(OSError):
                zap_common._launch_zap(8090, [], False)
            start.assert_not_called()
            self.assertTrue(link.is_symlink())
            link.unlink()
        alias = self.root / 'alias'
        alias.symlink_to(target, target_is_directory=True)
        with self.assertRaises(OSError):
            zap_common.write_report(alias / 'existing', b'ignored')
        self.assertEqual(b'preserve', existing.read_bytes())
        self.assertFalse((target / 'missing').exists())

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFOs')
    def test_report_refuses_fifo_and_directory(self):
        os.mkfifo('fifo')
        for path in ('fifo', self.root):
            with self.subTest(path=path), self.assertRaises(OSError):
                zap_common.write_report(path, b'ignored')

    def test_publication_refuses_changed_destination(self):
        old = self.root / 'result'
        old.write_bytes(b'original')
        with self.assertRaises(OSError):
            with zap_common.publish_wrapper_output(old) as out:
                out.write(b'complete')
                old.rename(self.root / 'moved')
                old.write_bytes(b'new occupant')
        self.assertEqual(b'original', (self.root / 'moved').read_bytes())
        self.assertEqual(b'new occupant', old.read_bytes())
        self.assertEqual(2, len(list(self.root.iterdir())))

    def test_changed_descriptor_is_refused_before_truncation(self):
        first = self.root / 'zap.out'
        second = self.root / 'second'
        first.write_bytes(b'first')
        second.write_bytes(b'second')
        actual_open = os.open

        def changed_file(path, flags, *args, **kwargs):
            if Path(path).name == first.name:
                path = second
            return actual_open(path, flags, *args, **kwargs)

        with patch.object(os, 'open', changed_file), self.assertRaises(OSError):
            with zap_common.open_wrapper_output(first):
                self.fail('unexpected descriptor accepted')
        self.assertEqual(b'first', first.read_bytes())
        self.assertEqual(b'second', second.read_bytes())

    @unittest.skipUnless(os.name == 'posix', 'packaged daemon is launched inside a Linux image')
    def test_child_inherits_stream_and_diagnostics_read_only_its_log(self):
        invocation = [sys.executable, '-c', "print('daemon output')"]
        (self.root / 'zap.out').write_text('stale diagnostics')
        (self.root / 'zap.out').chmod(0o644)
        with patch.object(zap_common, '_owned_job_prefix', return_value=[]), \
                patch.object(zap_common, 'create_start_options', return_value=invocation), \
                patch.object(zap_common, 'running_in_docker', return_value=True), \
                patch.object(zap_common.traceback, 'print_exc'), \
                patch.object(sys, 'stderr', new_callable=io.StringIO) as errors:
            with zap_common.packaged_api_session():
                process = zap_common._launch_zap(8090, [], False)
                self.assertEqual(0, process.wait(timeout=10))
                self.assertEqual(0o600, stat.S_IMODE((self.root / 'zap.out').stat().st_mode))
                zap_common.dump_log_file('')
                self.assertEqual('daemon output\n', errors.getvalue())
                (self.root / 'zap.out').rename('prior.log')
                (self.root / 'zap.out').write_text('unrelated')
                zap_common.dump_log_file('')
                self.assertEqual('daemon output\n', errors.getvalue())

    @unittest.skipUnless(os.name == 'nt', 'Windows output selection')
    def test_windows_uses_current_reserved_name_api_and_rejects_device_paths(self):
        for name in ('AUX.txt', 'NUL', 'ordinary:stream'):
            with self.subTest(name=name), self.assertRaises(OSError):
                zap_common.write_report(name, b'ignored')
        if hasattr(os.path, 'isreserved'):
            with patch.object(Path, 'is_reserved', create=True, side_effect=AssertionError):
                zap_common.write_report('ordinary.txt', b'ok')
        else:
            zap_common.write_report('ordinary.txt', b'ok')
        self.assertEqual(b'ok', (self.root / 'ordinary.txt').read_bytes())
