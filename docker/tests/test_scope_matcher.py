import multiprocessing
import os
import re
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import zap_common
import zap_scope


def _waiting_worker(channel):
    with channel, channel.makefile('rb') as reader:
        reader.readline()
        channel.sendall(b'R')
        reader.readline()
        time.sleep(60)


def _worker_with_sleeping_match(channel):
    # Exercise the real worker's independent deadline using a benign blocking stub.
    class Sleeper:
        def match(self, url):
            time.sleep(60)

    with patch.object(zap_scope, '_START_SECONDS', .15), patch.object(zap_scope.re, 'compile', return_value=Sleeper()):
        zap_scope._scope_worker(channel)


def _win_parent(marker):
    with patch.object(zap_scope, '_scope_worker', _waiting_worker), zap_scope.ScopeMatcher({'*': [re.compile('x')]}) as matcher:
        matcher._start()
        matcher.channel.sendall(zap_scope._message(('123', 'https://sample.invalid')))
        staged = Path(marker).with_suffix('.tmp')
        staged.write_text(str(matcher.process.pid), encoding='ascii')
        staged.replace(marker)
        time.sleep(60)


class TestScopeMatcher(unittest.TestCase):
    def test_original_python_flags_groups_and_unicode(self):
        declarations = [('7', r'(?i)^https://example\.test/hello'),
                        ('7', r'^https://example\.test/(?P<word>\w+)-(?P=word)$'),
                        ('7', r'^https://example\.test/a{e<=1}$'),
                        ('*', r'.*/robots\.txt')]
        urls = ['https://EXAMPLE.TEST/HELLOmore', 'https://example.test/a-a',
                'https://example.test/a', 'https://example.test/a{e<=1}',
                'https://example.test/e\u0301-e\u0301', 'https://example.test/robots.txt?q']
        rules = {}
        zap_common.load_config([f'{key}\tOUTOFSCOPE\t{value}' for key, value in declarations], {}, {}, rules)
        with zap_scope.ScopeMatcher(rules) as matcher:
            for key in ('7', '8'):
                for url in urls:
                    expected = not any(re.match(p, url) for k, p in declarations if k in ('*', key))
                    self.assertEqual(matcher.in_scope(key, url), expected, (key, url))
            self.assertTrue(matcher.process.is_alive())

    def test_no_worker_without_applicable_rules_and_oversize_is_visible(self):
        with patch.object(zap_scope.ScopeMatcher, '_start') as start, \
                zap_scope.ScopeMatcher({'7': [re.compile('test')]}) as matcher:
            self.assertTrue(matcher.in_scope('8', 'test'))
            with self.assertLogs(level='WARNING') as logs:
                for _ in range(2):
                    self.assertTrue(matcher.in_scope('7', 'PRIVATE' * zap_scope._MAX_URL_CHARS))
            start.assert_not_called()
            self.assertEqual(len(logs.output), 1)
            self.assertNotIn('PRIVATE', logs.output[0])

    def test_timeout_reaps_worker_and_keeps_current_and_subsequent_findings(self):
        url = 'https://sample.invalid/PRIVATE'
        with patch.object(zap_scope, '_scope_worker', _waiting_worker), \
                patch.object(zap_scope, '_MATCH_SECONDS', .03), \
                zap_scope.ScopeMatcher({'*': [re.compile('PRIVATE')]}) as matcher:
            matcher._start()
            pid = matcher.process.pid
            with self.assertLogs(level='WARNING') as logs:
                self.assertTrue(matcher.in_scope('7', url))
                self.assertTrue(matcher.in_scope('8', url))
            self.assertEqual(len(logs.output), 1)
            self.assertNotIn('PRIVATE', logs.output[0])
            self.assertIsNone(matcher.process)
            self.assertNotIn(pid, [p.pid for p in multiprocessing.active_children()])

    def test_ipc_send_and_receive_share_one_deadline(self):
        matcher = zap_scope.ScopeMatcher({})
        matcher.channel = Mock()
        matcher.channel.recv.return_value = b'X'
        with patch.object(zap_scope.time, 'monotonic', side_effect=[0, 1]), self.assertRaises(TimeoutError):
            matcher._request(('7', 'sample'), .25)
        matcher.channel.recv.assert_not_called()
        with patch.object(zap_scope.time, 'monotonic', side_effect=[0, .125, .3]), self.assertRaises(TimeoutError):
            matcher._request(('7', 'sample'), .25)
        matcher.channel.settimeout.assert_called_with(.125)

    def test_unavailable_worker_keeps_real_alerts_and_reports_once(self):
        url = 'https://sample.invalid/PRIVATE'
        alert = {'url': url, 'pluginId': '3', 'risk': 'High'}
        zap = Mock()
        zap.core.alerts.side_effect = [[alert, alert], []]
        with patch.object(zap_scope.ScopeMatcher, '_start', side_effect=OSError('PRIVATE')) as start, \
                self.assertLogs(level='WARNING') as logs:
            self.assertEqual(zap_common.zap_get_alerts(zap, 'https://sample.invalid', [], {'*': [re.compile('.*')]}),
                             {'3': [alert, alert]})
        start.assert_called_once()
        self.assertEqual(len(logs.output), 1)
        self.assertNotIn('PRIVATE', logs.output[0])

    def test_limits_include_comma_expansion_and_previously_loaded_rules(self):
        rules = {}
        zap_common.load_config(['7\tOUTOFSCOPE\t' + 'x' * zap_scope.MAX_PATTERN_CHARS], {}, {}, rules)
        for key, source in (('7', 'x' * (zap_scope.MAX_PATTERN_CHARS + 1)),
                            (','.join(['7'] * zap_scope.MAX_RULE_REFERENCES), 'x')):
            with self.assertRaisesRegex(zap_common.RuleConfigError, 'line 2'):
                zap_common.load_config(['# note', f'{key}\tOUTOFSCOPE\t{source}'], {}, {}, rules)
        self.assertEqual(len(rules['7']), 1)

    def test_automation_framework_subset_and_redacted_rejection(self):
        supported = [r'.*/robots\.txt', 'https://www.zaproxy.com/', r'^https://host/.*$', r'/file\?x=1']
        rejected = [r'/a.*b.*c', r'.*/(one|two)', r'\w+', r'/p[0-9]', r'^PRIVATE${value}$']
        for source in supported:
            zap_common.validate_af_scope_rules({'*': [re.compile(source)], '7': [re.compile(source)]})
        for source in rejected:
            for key in ('*', '7'):
                with self.assertRaisesRegex(zap_common.RuleConfigError, 'Automation Framework') as caught:
                    zap_common.validate_af_scope_rules({key: [re.compile(source)]})
                self.assertNotIn(source, str(caught.exception))

    def test_plan_only_rejection_preserves_prior_plan_and_never_launches(self):
        docker = Path(zap_common.__file__).parent
        baseline = runpy.run_path(str(docker / 'zap-baseline.py'))
        with tempfile.TemporaryDirectory() as directory:
            old = Path.cwd()
            os.chdir(directory)
            try:
                Path('config').write_text('7\tOUTOFSCOPE\t(private|PRIVATE)', encoding='utf-8')
                Path('zap.yaml').write_bytes(b'prior plan')
                with patch.dict(baseline['main'].__globals__, {'running_in_docker': lambda: False,
                                'check_zap_client_version': lambda: None, 'run_zap_inline': Mock(side_effect=AssertionError)}), \
                        self.assertLogs(level='WARNING') as logs, self.assertRaises(SystemExit) as caught:
                    baseline['main'](['--plan-only', '-t', 'https://sample.invalid', '-P', '8080', '-c', 'config'])
                self.assertEqual(caught.exception.code, 3)
                self.assertEqual(Path('zap.yaml').read_bytes(), b'prior plan')
                self.assertNotIn('PRIVATE', ''.join(logs.output))
            finally:
                os.chdir(old)

    @unittest.skipUnless(hasattr(zap_scope.signal, 'setitimer'), 'POSIX worker watchdog')
    def test_posix_worker_stops_if_parent_no_longer_enforces_the_deadline(self):
        with patch.object(zap_scope, '_scope_worker', _worker_with_sleeping_match), \
                zap_scope.ScopeMatcher({'*': [re.compile('sample')]}) as matcher:
            matcher._start()
            matcher.channel.sendall(zap_scope._message(('7', 'sample')))
            matcher.process.join(3)
            self.assertEqual(matcher.process.exitcode, -zap_scope.signal.SIGALRM)

    @unittest.skipUnless(os.name == 'nt', 'Windows job object')
    def test_windows_job_refusal_preserves_findings_without_sending_config(self):
        with patch('zap_scope_job.guard_scope_worker', side_effect=PermissionError), \
                zap_scope.ScopeMatcher({'*': [re.compile('.*')]}) as matcher, \
                patch.object(matcher, '_request') as request, self.assertLogs(level='WARNING'):
            self.assertTrue(matcher.in_scope('7', 'https://sample.invalid'))
            self.assertIsNone(matcher.process)
            request.assert_not_called()

    @unittest.skipUnless(os.name == 'nt', 'Windows job object')
    def test_windows_kernel_stops_busy_worker_when_parent_is_killed(self):
        import _winapi
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'pid'
            with subprocess.Popen([sys.executable, __file__, '--worker-parent', str(marker)]) as parent:
                handle = None
                try:
                    deadline = time.monotonic() + 15
                    while not marker.exists() and parent.poll() is None and time.monotonic() < deadline:
                        time.sleep(.05)
                    self.assertTrue(marker.exists(), 'parent did not start its worker')
                    handle = _winapi.OpenProcess(_winapi.SYNCHRONIZE, False, int(marker.read_text()))
                    parent.kill()
                    parent.wait(5)
                    self.assertEqual(_winapi.WaitForSingleObject(handle, 5000), _winapi.WAIT_OBJECT_0)
                finally:
                    if handle is not None:
                        _winapi.CloseHandle(handle)
                    if parent.poll() is None:
                        parent.kill()


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker-parent':
        _win_parent(sys.argv[2])
    else:
        unittest.main()
