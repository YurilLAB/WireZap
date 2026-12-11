from contextlib import ExitStack
import importlib.util
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

import requests
import yaml

import zap_common
import zap_errors

DOCKER = Path(__file__).resolve().parents[1]
REFERENCE = DOCKER.parent / 'docs' / 'error-codes.md'
LEGACY_STAGES = ('ZAPv2', 'check_zap_client_version', 'start_zap_in_own_session', 'wait_for_zap_start', 'zap_tune',
                 'zap_access_target', 'zap_spider', 'zap_client_spider', 'dump_log_file', 'stop_zap_process_group',
                 'zap_active_scan', 'zap_wait_for_passive_scan', 'zap_get_alerts', 'zap_target_url_count')


def load(script):
    spec = importlib.util.spec_from_file_location(script.replace('-', '_') + '_codes', DOCKER / (script + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestErrorCodes(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(zap_errors.EXIT_CODES_VARIABLE, None)
        os.environ.pop('ZAP_JOB_TIMEOUT_SECONDS', None)
        zap_errors._invalid_mode_reported = False

    def modes(self):
        for detailed in (False, True):
            if detailed:
                os.environ[zap_errors.EXIT_CODES_VARIABLE] = 'detailed'
            else:
                os.environ.pop(zap_errors.EXIT_CODES_VARIABLE, None)
            yield detailed

    def assertExit(self, category, detailed, code, logs):
        self.assertEqual(code, category.exit_status if detailed else 3)
        tagged = [line for line in logs.output if line.startswith('ERROR:') and '[' + category.code + ']' in line]
        self.assertTrue(tagged, logs.output)
        others = {c.code for c in zap_errors.CATEGORIES} - {category.code}
        self.assertFalse([line for line in logs.output if line.startswith('ERROR:')
                          and any('[' + other + ']' in line for other in others)], logs.output)

    def test_catalog_codes_and_statuses_are_unique_and_clear_of_alert_and_shell_values(self):
        codes = [category.code for category in zap_errors.CATEGORIES]
        statuses = [category.exit_status for category in zap_errors.CATEGORIES]
        self.assertEqual(len(set(codes)), len(codes))
        self.assertEqual(statuses, list(range(10, 10 + len(statuses))))
        self.assertLess(max(statuses), 125)
        for category in zap_errors.CATEGORIES:
            self.assertRegex(category.code, r'^WZ-[A-Z]+(-[A-Z]+)*$')
            self.assertTrue(category.summary.endswith('.'))

    def test_reference_page_lists_every_category_with_its_status(self):
        if not REFERENCE.is_file():
            self.skipTest('The documentation is not part of this checkout.')
        text = REFERENCE.read_text(encoding='utf-8')
        documented = re.findall(r'^\| `(WZ-[A-Z-]+)` \| ([0-9]+) \|', text, re.M)
        self.assertEqual(documented, [(c.code, str(c.exit_status)) for c in zap_errors.CATEGORIES])

    def test_exit_status_is_compatible_unless_detailed_is_requested(self):
        for value, expected in ((None, 3), ('', 3), ('compatible', 3), ('detailed', 17)):
            with self.subTest(value=value):
                if value is None:
                    os.environ.pop(zap_errors.EXIT_CODES_VARIABLE, None)
                else:
                    os.environ[zap_errors.EXIT_CODES_VARIABLE] = value
                self.assertEqual(zap_errors.exit_status(zap_errors.TIME_LIMIT), expected)
        os.environ[zap_errors.EXIT_CODES_VARIABLE] = 'Detailed'
        with self.assertLogs(level='WARNING') as logs:
            self.assertEqual(zap_errors.exit_status(zap_errors.CRASH), 3)
            self.assertEqual(zap_errors.exit_status(zap_errors.CRASH), 3)
        self.assertEqual(len(logs.output), 1)
        self.assertIn('[WZ-USAGE] WIREZAP_EXIT_CODES must be', logs.output[0])

    def test_exceptions_map_to_their_categories(self):
        cases = (
            (KeyboardInterrupt(), zap_errors.INTERRUPTED),
            (requests.exceptions.ConnectionError('refused'), zap_errors.CRASH),
            (ConnectionResetError(), zap_errors.CRASH),
            (TimeoutError('Timed out waiting for the spider control API.'), zap_errors.CRASH),
            (subprocess.CalledProcessError(137, 'zap'), zap_errors.CRASH),
            (zap_errors.EngineValueError('Spider returned an invalid progress value.'), zap_errors.CRASH),
            (zap_errors.TimeLimitError('Timed out waiting for the passive scan queue to drain.'), zap_errors.TIME_LIMIT),
            (zap_errors.StartError(5, 'Failed to connect to ZAP after 600 seconds'), zap_errors.START),
            (zap_errors.TargetError(5, 'ZAP failed to access: http://fixture.invalid/'), zap_errors.TARGET),
            (zap_errors.BrowserError('Client Spider did not complete a browser task.'), zap_errors.BROWSER),
            (zap_errors.OutputError(13, 'Could not write the report'), zap_errors.OUTPUT),
            (zap_common.ScanNotStartedException('Failed to start the scan'), zap_errors.TARGET),
            (zap_common.UserInputException('ZAP failed to find user: tester'), zap_errors.CONFIG),
            (zap_common.ReportScopeError('Target report incomplete.'), zap_errors.OUTPUT),
            (zap_common.RuleConfigError('Unsupported rule level on configuration line 2.'), zap_errors.CONFIG),
            (FileNotFoundError(2, 'No such file'), zap_errors.ENVIRONMENT),
            (ValueError('bug'), zap_errors.INTERNAL),
        )
        for error, category in cases:
            with self.subTest(error=repr(error)):
                self.assertEqual(zap_errors.category_of(error), category)
        # Categorised types keep the base types existing callers catch.
        self.assertIsInstance(zap_errors.TargetError(5, 'x'), IOError)
        self.assertIsInstance(zap_errors.TimeLimitError('x'), TimeoutError)
        self.assertIsInstance(zap_errors.EngineValueError('x'), ValueError)

    def test_messages_with_percent_signs_are_logged_verbatim(self):
        with self.assertLogs(level='WARNING') as logs:
            zap_errors.log_error(zap_errors.TARGET, 'ZAP failed to access: http://fixture.invalid/a%20b%s')
            zap_errors.log_warning(zap_errors.TIME_LIMIT, 'Waited %d seconds for %s', 5, 'a%d')
        self.assertEqual(logs.output, [
            'ERROR:root:ERROR [WZ-TARGET] ZAP failed to access: http://fixture.invalid/a%20b%s',
            'WARNING:root:WARNING [WZ-TIME-LIMIT] Waited 5 seconds for a%d'])

    def test_categorised_os_errors_are_described_without_their_errno(self):
        self.assertEqual(zap_errors.describe(zap_errors.TargetError(5, 'ZAP failed to access: http://fixture.invalid/')),
                         'ZAP failed to access: http://fixture.invalid/')
        self.assertEqual(zap_errors.describe(FileNotFoundError(2, 'No such file or directory', 'rules.conf')),
                         "[Errno 2] No such file or directory: 'rules.conf'")
        self.assertEqual(zap_errors.describe(zap_errors.BrowserError('Client Spider did not complete a browser task.')),
                         'Client Spider did not complete a browser task.')

    def test_unexpected_errors_include_the_traceback(self):
        try:
            raise ValueError('wrapper bug')
        except ValueError as error:
            with self.assertLogs(level='ERROR') as logs:
                self.assertEqual(zap_errors.report_failure(error), zap_errors.INTERNAL)
        self.assertIn('ERROR [WZ-INTERNAL] ValueError: wrapper bug', logs.output[0])
        self.assertIn('Traceback', logs.output[0])

    def test_job_lifetime_outcomes_keep_their_categories(self):
        def interrupted(category):
            def run(*_):
                raise zap_common.PackagedJobInterrupted('stopped', *([category] if category else []))
            return run

        def invalid_lifetime(*_):
            zap_common.packaged_job_seconds()

        cases = ((interrupted(None), zap_errors.TIME_LIMIT), (interrupted(zap_errors.INTERRUPTED), zap_errors.INTERRUPTED),
                 (invalid_lifetime, zap_errors.USAGE))
        for detailed in self.modes():
            for run, category in cases:
                os.environ['ZAP_JOB_TIMEOUT_SECONDS'] = '0'
                with self.subTest(detailed=detailed, category=category.code), self.assertLogs(level='ERROR') as logs, \
                        self.assertRaises(SystemExit) as stopped:
                    zap_common.run_packaged_cli('zap-baseline.py', [], run, standalone=False)
                self.assertExit(category, detailed, stopped.exception.code, logs)

    def run_script(self, script, argv, **setup):
        runner = load(script)
        with ExitStack() as mocks:
            stages = {name: mocks.enter_context(patch.object(runner, name)) for name in LEGACY_STAGES}
            stages['zap_target_url_count'].return_value = 1
            stages['zap_get_alerts'].return_value = {}
            stages['ZAPv2'].return_value.pscan.scanners = [{'id': '10020', 'name': 'Rule'}]
            for name, effect in setup.items():
                stages[name].side_effect = effect
            mocks.enter_context(patch.object(runner.time, 'sleep'))
            mocks.enter_context(patch.object(runner, 'running_in_docker', return_value=True))
            mocks.enter_context(patch('builtins.print'))
            logs = mocks.enter_context(self.assertLogs(level='INFO'))
            with self.assertRaises(SystemExit) as stopped:
                runner.main(argv)
        return stopped.exception.code, logs, stages

    def test_legacy_scan_failures_exit_with_their_category(self):
        target = ['-t', 'http://fixture.invalid/', '-P', '19864']
        cases = (
            ('wait_for_zap_start', zap_errors.StartError(5, 'Failed to connect to ZAP after 600 seconds'), zap_errors.START),
            ('zap_access_target', zap_errors.TargetError(5, 'ZAP failed to access: http://fixture.invalid/'),
             zap_errors.TARGET),
            ('zap_spider', requests.exceptions.ConnectionError('Connection refused'), zap_errors.CRASH),
            ('zap_client_spider', zap_errors.BrowserError('Client Spider did not complete a browser task.'),
             zap_errors.BROWSER),
            ('zap_wait_for_passive_scan', zap_errors.TimeLimitError('Timed out waiting for the passive scan.'),
             zap_errors.TIME_LIMIT),
            ('zap_spider', KeyboardInterrupt(), zap_errors.INTERRUPTED),
            ('zap_spider', ValueError('wrapper bug'), zap_errors.INTERNAL),
        )
        for script, options in (('zap-baseline', ['--autooff', '-j']), ('zap-full-scan', ['-j'])):
            for detailed in self.modes():
                for stage, error, category in cases:
                    with self.subTest(script=script, detailed=detailed, stage=stage, category=category.code):
                        code, logs, stages = self.run_script(script, [*target, *options], **{stage: error})
                        self.assertExit(category, detailed, code, logs)
                        if stage != 'zap_wait_for_passive_scan':
                            # A failed stage ends the scan before its remaining stages run.
                            stages['zap_wait_for_passive_scan'].assert_not_called()
                            stages['zap_active_scan'].assert_not_called()

    def test_scan_that_checked_nothing_is_a_target_error(self):
        target = ['-t', 'http://fixture.invalid/', '-P', '19864']
        cases = (('zap-baseline', ['--autooff'], {}), ('zap-full-scan', [], {}),
                 ('zap-api-scan', ['-f', 'openapi'], {'ZAPv2': self.zap_importing(['http://fixture.invalid/a'])}))
        for script, options, setup in cases:
            for detailed in self.modes():
                with self.subTest(script=script, detailed=detailed):
                    code, logs, stages = self.run_script(script, [*target, *options],
                                                         zap_target_url_count=lambda *_: 0, **setup)
                    self.assertExit(zap_errors.TARGET, detailed, code, logs)
                    self.assertTrue([line for line in logs.output if 'WARNING [WZ-TARGET] No URLs found' in line])
                    stages['zap_get_alerts'].assert_not_called()

    def test_api_definition_without_urls_is_a_target_error(self):
        for detailed in self.modes():
            with self.subTest(detailed=detailed):
                code, logs, stages = self.run_script(
                    'zap-api-scan', ['-t', 'http://fixture.invalid/openapi.json', '-f', 'openapi', '-P', '19864'],
                    ZAPv2=self.zap_importing([]))
                self.assertExit(zap_errors.TARGET, detailed, code, logs)
                self.assertTrue([line for line in logs.output
                                 if 'ERROR [WZ-TARGET] Failed to import any URLs from the API definition.' in line])
                stages['zap_active_scan'].assert_not_called()
                stages['zap_wait_for_passive_scan'].assert_not_called()

    @staticmethod
    def zap_importing(urls):
        def connect(*_args, **_kwargs):
            zap = MagicMock()
            zap.core.urls.return_value = urls
            return zap
        return connect

    def test_whole_number_options_accept_only_their_range(self):
        limits = ((zap_common.MAX_PORT, 65535), (zap_common.MAX_OPTION_MINUTES, 71582),
                  (zap_common.MAX_OPTION_SECONDS, 4294942))
        for maximum, expected in limits:
            self.assertEqual(expected, maximum)
            for value in ('0', '05', str(maximum)):
                self.assertEqual(int(value), zap_common.int_option('-X', value, maximum))
            for value in (str(maximum + 1), '-1', '+5', ' 5', '5 ', '1_0', '٥', '1.5', '', '9' * 11):
                with self.subTest(maximum=maximum, value=value), self.assertLogs(level='ERROR') as logs, \
                        self.assertRaises(SystemExit) as stopped:
                    zap_common.int_option('-X', value, maximum)
                self.assertEqual(3, stopped.exception.code)
                self.assertIn(f'[WZ-USAGE] Option -X needs a whole number from 0 to {maximum}', logs.output[0])

    def test_option_and_input_errors_exit_before_starting_zap(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / 'missing.conf')
            broken = Path(directory) / 'progress.json'
            broken.write_text('{"issues": [{"state": "inprogress"}]}')
            two_rules = Path(directory) / 'two-rules.conf'
            two_rules.write_text('10010,10011\tIGNORE\t(two rules)\n')
            cases = (
                ('zap-baseline', [], zap_errors.USAGE),
                # Mistakes in what the user supplied are not faults in WireZap (WZ-INTERNAL with a traceback).
                ('zap-baseline', ['-t', 'http:///x'], zap_errors.USAGE),
                ('zap-full-scan', ['-t', 'https://'], zap_errors.USAGE),
                ('zap-full-scan', ['-t', 'https://:8443/app'], zap_errors.USAGE),
                ('zap-api-scan', ['-t', 'http:///openapi.json', '-f', 'openapi'], zap_errors.USAGE),
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-z', '-config a="b'], zap_errors.USAGE),
                ('zap-full-scan', ['-t', 'http://fixture.invalid/', '-z', "-config a='b"], zap_errors.USAGE),
                ('zap-api-scan', ['-t', 'http://fixture.invalid/', '-f', 'openapi', '-z', '"'], zap_errors.USAGE),
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-c', str(two_rules)], zap_errors.CONFIG),
                ('zap-full-scan', ['-t', 'http://fixture.invalid/', '-c', str(two_rules)], zap_errors.CONFIG),
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-m', 'abc'], zap_errors.USAGE),
                ('zap-baseline', ['-t', 'ftp://fixture.invalid/'], zap_errors.USAGE),
                ('zap-baseline', ['--unknown'], zap_errors.USAGE),
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-c', missing], zap_errors.CONFIG),
                ('zap-full-scan', ['-t', 'http://fixture.invalid/', '-p', str(broken)], zap_errors.CONFIG),
                ('zap-full-scan', ['-t', 'http://fixture.invalid/', '-T', '1.5'], zap_errors.USAGE),
                # Negative values used to fail later as engine or start errors, and huge ones overflowed a timer.
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-m', '-1'], zap_errors.USAGE),
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-T', '-1'], zap_errors.USAGE),
                ('zap-baseline', ['-t', 'http://fixture.invalid/', '-T', '200000000000'], zap_errors.USAGE),
                ('zap-full-scan', ['-t', 'http://fixture.invalid/', '-m', '71583'], zap_errors.USAGE),
                ('zap-full-scan', ['-t', 'http://fixture.invalid/', '-D', '-5'], zap_errors.USAGE),
                ('zap-api-scan', ['-t', 'http://fixture.invalid/', '-f', 'openapi', '-P', '65536'], zap_errors.USAGE),
                ('zap-api-scan', ['-t', 'http://fixture.invalid/', '-f', 'openapi', '-P', '-1'], zap_errors.USAGE),
                ('zap-api-scan', ['-t', 'http://fixture.invalid/', '-f', 'wsdl'], zap_errors.USAGE),
                ('zap-api-scan', ['-t', missing, '-f', 'openapi'], zap_errors.CONFIG),
            )
            for detailed in self.modes():
                for script, argv, category in cases:
                    with self.subTest(script=script, argv=argv, detailed=detailed):
                        runner = load(script)
                        with patch.object(runner, 'running_in_docker', return_value=False), \
                                patch.object(runner, 'check_zap_client_version'), \
                                patch.object(runner, 'start_docker_zap') as start, \
                                patch('builtins.print'), self.assertLogs(level='ERROR') as logs, \
                                self.assertRaises(SystemExit) as stopped:
                            runner.main(argv)
                        self.assertExit(category, detailed, stopped.exception.code, logs)
                        start.assert_not_called()


class TestErrorCodesAutomationFramework(unittest.TestCase):
    priority = 1000

    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ[zap_errors.EXIT_CODES_VARIABLE] = 'detailed'
        self.baseline = load('zap-baseline')
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)

    def run_plan(self, outcome, *, output='', options=()):
        baseline = self.baseline

        def run_zap(_, options, **kwargs):
            logging.info('The fixture stands in for the inline ZAP run.')
            jobs = yaml.safe_load(Path(options[options.index('-autorun') + 1]).read_text())['jobs']
            summary = next(j['parameters']['summaryFile'] for j in jobs if j['type'] == 'outputSummary')
            if isinstance(outcome, BaseException):
                raise outcome
            if outcome is not None:
                Path(summary).write_text(json.dumps(outcome))
            return output

        with patch.object(baseline, 'running_in_docker', return_value=True), \
                patch.object(baseline, 'check_zap_client_version'), \
                patch.object(baseline.Path, 'home', return_value=self.root), \
                patch.object(baseline, 'AF_MAPPED_PLAN', str(self.root / 'mapped' / 'zap.yaml')), \
                patch.object(baseline, 'run_zap_inline', side_effect=run_zap), \
                patch('builtins.print') as printed, self.assertLogs(level='INFO') as logs, \
                self.assertRaises(SystemExit) as stopped:
            baseline.main(['-P', '19000', '-z', '-silent', '-j', *options, '-t', 'https://fixture.invalid'])
        self.printed = '\n'.join(' '.join(map(str, c.args)) for c in printed.call_args_list)
        return stopped.exception.code, logs

    def test_plan_outcomes_exit_with_their_category(self):
        browser_failure = ('Automation plan failures:\n\tJob spiderClient test of type stats failed: '
                           + zap_common.CLIENT_SPIDER_BROWSER_TEST + ' [0 < 1]\n')
        cases = (
            (subprocess.CalledProcessError(1, 'zap', output=browser_failure), zap_errors.BROWSER),
            (subprocess.CalledProcessError(1, 'zap', output='Automation plan failures:\n\tJob spider failed\n'),
             zap_errors.PLAN),
            (subprocess.CalledProcessError(137, 'zap', output=''), zap_errors.CRASH),
            ({'pass': 0, 'warn': 0, 'fail': 0}, zap_errors.TARGET),
            (None, zap_errors.OUTPUT),
        )
        for outcome, category in cases:
            with self.subTest(category=category.code):
                code, logs = self.run_plan(outcome)
                self.assertEqual(code, category.exit_status)
                self.assertTrue([line for line in logs.output if 'ERROR [' + category.code + ']' in line], logs.output)

    def test_alert_outcomes_keep_their_exit_codes_in_detailed_mode(self):
        for counts, expected in (({'pass': 3, 'warn': 0, 'fail': 0}, 0), ({'pass': 3, 'warn': 0, 'fail': 2}, 1),
                                 ({'pass': 3, 'warn': 1, 'fail': 0}, 2)):
            with self.subTest(counts=counts):
                code, logs = self.run_plan(counts)
                self.assertEqual(code, expected)
                self.assertFalse([line for line in logs.output if 'ERROR [WZ-' in line])

    def test_ajax_spider_stand_in_without_a_browser_fails_before_reports(self):
        # The plan output when the stand-in Client Spider started but no browser task finished.
        output = ('Automation plan warnings:\n\tJob spiderAjax test of type stats failed: '
                  + zap_common.AJAX_SPIDER_BROWSER_TEST + ' [0 < 1]\n')
        with patch.object(self.baseline, 'publish_af_reports') as publish:
            code, logs = self.run_plan({'pass': 3, 'warn': 0, 'fail': 0}, output=output, options=('--ajax-spider',))
        self.assertEqual(code, zap_errors.BROWSER.exit_status)
        self.assertTrue([line for line in logs.output if 'ERROR [WZ-BROWSER] Ajax Spider did not complete a browser task'
                         in line], logs.output)
        publish.assert_not_called()
        self.assertNotIn(zap_common.AJAX_SPIDER_BROWSER_TEST, self.printed)
        self.assertNotIn('Automation plan warnings', self.printed)

    def test_ajax_spider_add_on_keeps_the_alert_exit_code_and_hides_the_probes(self):
        # A separately installed AJAX Spider leaves the Client Spider counters at zero, so both probes fail.
        probes = ''.join('\tJob spiderAjax test of type stats failed: ' + name + ' [0 < 1]\n'
                         for name in (zap_common.AJAX_SPIDER_STAND_IN_TEST, zap_common.AJAX_SPIDER_BROWSER_TEST))
        other = '\tJob spider test of type stats failed: Other check [0 < 1]\n'
        for warnings, expected_output in ((probes, ''), (probes + other, 'Automation plan warnings:\n' + other.rstrip())):
            with self.subTest(other=bool(expected_output)), \
                    patch.object(self.baseline, 'publish_af_reports') as publish:
                code, logs = self.run_plan({'pass': 3, 'warn': 0, 'fail': 0}, output='Automation plan warnings:\n' + warnings,
                                           options=('--ajax-spider',))
            self.assertEqual(code, 0)
            self.assertFalse([line for line in logs.output if 'ERROR [WZ-' in line], logs.output)
            publish.assert_called_once()
            plan_output = self.printed.replace('Using the Automation Framework', '').strip()
            self.assertEqual(plan_output, expected_output)

    def test_client_spider_plan_ignores_ajax_spider_probe_names(self):
        output = ('Automation plan warnings:\n\tJob spiderAjax test of type stats failed: '
                  + zap_common.AJAX_SPIDER_BROWSER_TEST + ' [0 < 1]\n')
        code, logs = self.run_plan({'pass': 3, 'warn': 0, 'fail': 0}, output=output)
        self.assertEqual(code, 0)
        self.assertFalse([line for line in logs.output if 'ERROR [WZ-' in line], logs.output)


if __name__ == '__main__':
    unittest.main()
