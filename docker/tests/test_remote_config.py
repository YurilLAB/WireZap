from contextlib import ExitStack, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO, StringIO
from pathlib import Path
import runpy
import shutil
import signal
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError

import zap_common


class Response(BytesIO):
    def __init__(self, status, data=b'', **headers):
        super().__init__(data)
        self.status = status
        self.headers = headers


class TestRemoteConfig(unittest.TestCase):
    URL = 'https://config.example/private/rules?token=synthetic-secret'
    PRIVATE = 'synthetic-secret'
    RULE = b'10001\tFAIL\tRule description\tOperator message\n'

    def with_responses(self, *responses):
        opener = Mock()
        opener.open.side_effect = responses
        patched = patch.object(zap_common, 'build_opener', return_value=opener)
        patched.start()
        self.addCleanup(patched.stop)
        return opener

    def load(self, url=None):
        rules, messages, excluded = {}, {}, {}
        zap_common.load_remote_config(url or self.URL, rules, messages, excluded)
        return rules, messages, excluded

    @unittest.skipUnless(shutil.which('openssl'), 'requires OpenSSL to generate a disposable TLS certificate')
    def test_real_https_requires_trust_and_rejects_redirects_but_accepts_a_direct_private_url(self):
        paths = []
        rule = self.RULE

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                if self.path == '/config':
                    self.send_response(302)
                    self.send_header('Location', '/actual.conf')
                    self.end_headers()
                elif self.path == '/actual.conf':
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(rule)))
                    self.end_headers()
                    self.wfile.write(rule)
                else:
                    self.send_error(404)

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as temp, HTTPServer(('127.0.0.1', 0), Handler) as local:
            cert, key = Path(temp, 'cert.pem'), Path(temp, 'key.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=WireZap test', '-addext', 'subjectAltName=IP:127.0.0.1',
                            '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', str(key), '-out', str(cert)],
                           check=True, capture_output=True, timeout=10)
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert, key)
            local.socket = server_tls.wrap_socket(local.socket, server_side=True)
            worker = threading.Thread(target=local.serve_forever, kwargs={'poll_interval': .01})
            worker.start()
            try:
                with patch.dict('os.environ', {'no_proxy': '127.0.0.1'}):
                    base = 'https://127.0.0.1:%d' % local.server_port
                    with self.assertRaises(zap_common.RuleConfigError):
                        self.load(base + '/actual.conf')
                    self.assertEqual(paths, [])
                    with patch.dict('os.environ', {'SSL_CERT_FILE': str(cert)}):
                        with self.assertRaisesRegex(zap_common.RuleConfigError, 'Supply the final URL'):
                            self.load(base + '/config')
                        self.assertEqual(paths, ['/config'])
                        rules, messages, _ = self.load(base + '/actual.conf')
            finally:
                local.shutdown()
                worker.join()
        self.assertEqual(paths, ['/config', '/actual.conf'])
        self.assertEqual(rules, {'10001': 'FAIL'})
        self.assertEqual(messages, {'10001': 'Operator message'})

    def test_all_redirect_statuses_are_rejected_before_their_body_or_destination_is_read(self):
        for status in (301, 302, 303, 307, 308):
            for destination in ('/same-host', 'https://another.example/private?token=' + self.PRIVATE,
                                'http://config.example/downgrade'):
                with self.subTest(status=status, destination=destination):
                    response = Response(status, Location=destination)
                    response.read1 = response.read = Mock(side_effect=AssertionError('read redirect body'))
                    opener = self.with_responses(response)
                    with self.assertRaisesRegex(zap_common.RuleConfigError, 'Supply the final URL') as failure:
                        self.load()
                    self.assertNotIn(self.PRIVATE, str(failure.exception))
                    self.assertEqual(opener.open.call_count, 1)
                    self.assertTrue(response.closed)

    def test_initial_scheme_and_userinfo_are_checked_before_opening(self):
        opener = self.with_responses()
        for source in ('http://config.example/rules?token=' + self.PRIVATE, 'HTTP://localhost/rules',
                       'http://127.0.0.1:9999/rules', 'http://[::1]/rules', '//config.example/rules',
                       'file:///unused', 'ftp://config.example/rules', 'data:text/plain,rules',
                       'https://user:synthetic-secret@config.example/rules'):
            with self.subTest(url=source), self.assertRaises(zap_common.RuleConfigError) as failure:
                self.load(source)
            self.assertNotIn(self.PRIVATE, str(failure.exception))
        opener.open.assert_not_called()

    def test_slow_chunks_share_one_overall_deadline(self):
        elapsed = 0
        response = Response(200, self.RULE)
        def tiny_read(size):
            nonlocal elapsed
            elapsed += 1
            return BytesIO.read1(response, 1)
        response.read1 = tiny_read
        self.with_responses(response)
        with patch.object(zap_common, '_CONFIG_TIMEOUT_SECONDS', 3), \
                patch.object(zap_common.time, 'monotonic', side_effect=lambda: elapsed):
            with self.assertRaisesRegex(zap_common.RuleConfigError, 'timed out'):
                self.load()
        self.assertEqual(elapsed, 3)
        self.assertTrue(response.closed)

    def test_checks_actual_size_even_without_content_length(self):
        limit = len(self.RULE)
        exact, big, declared, partial = (Response(200, self.RULE), Response(200, self.RULE + b'x'),
                Response(200, b'', **{'Content-Length': str(limit + 1)}),
                Response(200, b'x', **{'Content-Length': '3'}))
        declared.read1 = Mock(side_effect=AssertionError('oversized declared data read'))
        self.with_responses(exact, big, declared, partial)
        with patch.object(zap_common, '_CONFIG_MAX_BYTES', limit):
            self.assertEqual(self.load()[0], {'10001': 'FAIL'})
            for response, expected in ((big, 'size limit'), (declared, 'size limit'), (partial, 'incomplete')):
                with self.assertRaisesRegex(zap_common.RuleConfigError, expected):
                    self.load()
                self.assertTrue(response.closed)

    @unittest.skipUnless(hasattr(signal, 'setitimer'), 'requires the packaged POSIX watchdog')
    def test_absolute_deadline_interrupts_a_read_and_releases_response(self):
        reply = Response(200)
        def slow_read(size):
            threading.Event().wait(.5)
            raise AssertionError('read exceeded the single overall deadline')
        reply.read1 = slow_read
        self.with_responses(reply)
        with patch.object(zap_common, '_CONFIG_TIMEOUT_SECONDS', .05):
            with self.assertRaisesRegex(zap_common.RuleConfigError, 'timed out'):
                self.load()
        self.assertTrue(reply.closed)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    def test_malformed_rules_only_expose_line_number(self):
        for line in (self.PRIVATE, '42\t' + self.PRIVATE + '\trule',
                     '42\tOUTOFSCOPE\t(?P<' + self.PRIVATE + '>',
                     # A rule ID that is not a number names no rule.
                     self.PRIVATE + '\tIGNORE\tdescription'):
            with self.subTest(line=line), self.assertRaises(ValueError) as failure:
                zap_common.load_config(['# comment', line], {}, {}, {})
            self.assertIn('line 2', str(failure.exception))
            self.assertNotIn(self.PRIVATE, str(failure.exception))
        with self.assertLogs(level='DEBUG') as logs:
            zap_common.load_config(['42\tIGNORE\t' + self.PRIVATE], {}, {}, {})
        self.assertNotIn(self.PRIVATE, ''.join(logs.output))

    def test_all_commands_fail_before_start_and_redact_remote_errors(self):
        docker = Path(zap_common.__file__).parent
        for name, extra in (('zap-baseline', []), ('zap-full-scan', []), ('zap-api-scan', ['-f', 'openapi'])):
            runner = runpy.run_path(str(docker / (name + '.py')))['main']
            for scheme in ('http', 'https'):
                url = self.URL.replace('https:', scheme + ':')
                with self.subTest(command=name, scheme=scheme), ExitStack() as guards:
                    start = Mock(side_effect=AssertionError('daemon started'))
                    guards.enter_context(patch.dict(runner.__globals__, {
                        'start_zap_in_own_session': start, 'run_zap_inline': start,
                        'running_in_docker': lambda: True, 'check_zap_client_version': Mock(),
                    }))
                    opener = self.with_responses(URLError(self.PRIVATE))
                    out = guards.enter_context(redirect_stdout(StringIO()))
                    err = guards.enter_context(redirect_stderr(StringIO()))
                    with self.assertLogs(level='WARNING') as logs, self.assertRaises(SystemExit) as exit_code:
                        runner(['-u', url, '-t', 'http://fixture.invalid/', '-P', '19864', *extra])
                    self.assertEqual(exit_code.exception.code, 3)
                    start.assert_not_called()
                    output = out.getvalue() + err.getvalue() + ''.join(logs.output)
                    self.assertNotIn(self.PRIVATE, output)
                    if scheme == 'http':
                        opener.open.assert_not_called()
                        self.assertIn('HTTPS', output)
                        self.assertIn('-c', output)
                    else:
                        opener.open.assert_called_once()
