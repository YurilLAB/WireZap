"""Check the baseline CLI's ownership and exit behavior using local fixtures."""

from contextlib import ExitStack, chdir, redirect_stdout
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import yaml
import zap_common


BASELINE = Path(zap_common.__file__).with_name('zap-baseline.py')


def install_standalone_fixture():
    """Executed in an isolated interpreter via sitecustomize, including on Windows."""
    zap_common._job_signal_available = lambda: False
    zap_common.running_in_docker = lambda: False
    zap_common.check_zap_client_version = lambda: None
    out = Path(os.environ['WIREZAP_FIXTURE_DIR'])
    if os.environ.get('_WIREZAP_STANDALONE_DEADLINE_WORKER') != '1':
        (out / 'supervisor').write_text(str(os.getpid()))
        return

    def output(args, **kwargs):
        if args[:2] == ['docker', 'create']:
            mount = next(csv.reader([args[args.index('--mount') + 1]]))
            snapshot = Path(next(value[7:] for value in mount if value.startswith('source=')))
            key, _ = zap_common._packaged_api.get()
            assert snapshot.is_file() and snapshot.read_bytes() == (out / 'selected.context').read_bytes()
            assert key.is_file() and '/tmp/wirezap-job-guard.py' in args
            (out / 'paths').write_text(json.dumps([str(snapshot), str(key)]))
            return b'fixture-container'
        if args[:2] == ['docker', 'network']:
            return '172.17.0.1'
        if args[:2] in (['docker', 'pull'], ['docker', 'start']):
            return b''
        raise AssertionError('Unexpected operation ' + repr(args[:2]))

    def run(args, **kwargs):
        if args[:2] == ['docker', 'cp']:
            return
        if args[:2] in (['docker', 'stop'], ['docker', 'rm']) and args[-1] == 'fixture-container':
            with (out / 'cleaned').open('a') as receipt:
                print(args[1], file=receipt)
            return
        raise AssertionError('Unexpected operation ' + repr(args[:2]))

    def blocked(*_):
        (out / 'provider').write_text(str(os.getpid()))
        threading.Event().wait(15)

    import zapv2
    zapv2.ZAPv2 = lambda **kwargs: object()
    zap_common.subprocess.check_output = output
    zap_common.subprocess.run = run
    zap_common.wait_for_zap_start = blocked


class TestBaselineLifetime(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('baseline_lifetime', BASELINE)
        self.cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cli)

    def test_signal_free_standalone_cleans_owned_container_and_snapshots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected = root / 'selected.context'
            selected.write_bytes(b'<configuration/>')
            (root / 'sitecustomize.py').write_text(
                'from test_baseline_lifetime import install_standalone_fixture\n'
                'install_standalone_fixture()\n')
            paths = [directory, str(Path(__file__).parent), str(BASELINE.parent), *sys.path]
            env = dict(os.environ, WIREZAP_FIXTURE_DIR=directory, ZAP_JOB_TIMEOUT_SECONDS='1',
                       PYTHONPATH=os.pathsep.join(paths))
            result = subprocess.run([sys.executable, str(BASELINE), '-P', '18765', '-n', str(selected),
                                     '-t', 'http://fixture.invalid/private'], env=env, cwd=root,
                                    capture_output=True, timeout=12)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertIn(b'exceeded', result.stderr)
            self.assertNotEqual((root / 'supervisor').read_text(), (root / 'provider').read_text())
            self.assertEqual((root / 'cleaned').read_text().splitlines(), ['stop', 'rm'])
            for path in json.loads((root / 'paths').read_text()):
                self.assertFalse(Path(path).parent.exists())
            self.assertEqual(selected.read_bytes(), b'<configuration/>')

    def test_help_and_export_skip_the_worker_and_option_values_cannot_bypass_it(self):
        cli = self.cli
        with tempfile.TemporaryDirectory() as directory, chdir(directory), \
                patch.dict(os.environ, ZAP_JOB_TIMEOUT_SECONDS='0'), \
                patch.object(cli, 'running_in_docker', return_value=False), \
                patch.object(cli, 'check_zap_client_version'), \
                patch.object(cli, 'AF_MAPPED_PLAN', str(Path(directory) / 'zap.yaml')), \
                patch.object(cli, 'run_packaged_cli') as dispatch, redirect_stdout(io.StringIO()):
            for args in (['-h'], ['--plan-only', '-t', 'http://fixture.invalid/', '-P', '18765', '-J', 'out.json']):
                with self.assertRaises(SystemExit) as result:
                    cli.main(args)
                self.assertEqual(result.exception.code, 0)
            dispatch.assert_not_called()
            plan = yaml.safe_load(Path('zap.yaml').read_bytes())
            reports = [row['parameters']['reportFile'] for row in plan['jobs'] if row['type'] == 'report']
            self.assertEqual(reports, ['out.json'])
            args = ['-t', 'http://fixture.invalid/', '-z', '--plan-only']
            cli.main(args)
            dispatch.assert_called_once_with(cli.__file__, args, cli.run, standalone=False)

    @unittest.skipUnless(zap_common._job_signal_available(), 'requires POSIX cancellation signals')
    def test_legacy_timeout_and_cancel_stop_only_the_owned_daemon(self):
        for deadline in (True, False):
            with self.subTest(deadline=deadline), ExitStack() as mocks:
                cli = self.cli
                client = MagicMock()
                mocks.enter_context(patch.object(cli, 'ZAPv2', return_value=client))
                mocks.enter_context(patch.object(cli, 'running_in_docker', return_value=True))
                mocks.enter_context(patch.object(cli, 'packaged_job_seconds', return_value=.25 if deadline else 5))
                mocks.enter_context(patch.object(cli.time, 'sleep'))
                mocks.enter_context(redirect_stdout(io.StringIO()))
                for name in ('check_zap_client_version', 'wait_for_zap_start', 'zap_tune', 'trigger_hook',
                             'zap_access_target', 'zap_spider', 'zap_wait_for_passive_scan', 'zap_get_alerts',
                             'start_zap_in_own_session', 'stop_zap_process_group', 'stop_docker', 'dump_log_file'):
                    mocks.enter_context(patch.object(cli, name))

                def block(*_):
                    if deadline:
                        threading.Event().wait(5)
                    else:
                        self.assertIsNotNone(zap_common._owned_job_expires.get())
                        os.kill(os.getpid(), signal.SIGTERM)

                cli.zap_wait_for_passive_scan.side_effect = block
                target = 'http://fixture.invalid/private/page'
                started = time.monotonic()
                with self.assertRaises(SystemExit) as result:
                    cli.main(['--autooff', '-z', '-silent', '-P', '18765', '-T', '0', '-t', target])
                self.assertEqual(result.exception.code, 3)
                self.assertLess(time.monotonic() - started, 2)
                cli.wait_for_zap_start.assert_called_once_with(client, 0)
                cli.zap_access_target.assert_called_once_with(client, target)
                cli.zap_spider.assert_called_once_with(client, 'http://fixture.invalid/')
                cli.zap_wait_for_passive_scan.assert_called_once_with(client, 0)
                cli.stop_zap_process_group.assert_called_once_with(cli.start_zap_in_own_session.return_value)
                cli.dump_log_file.assert_not_called()
                cli.zap_get_alerts.assert_not_called()
                cli.stop_docker.assert_not_called()

    @unittest.skipUnless(Path('/proc/self/stat').exists() and zap_common._job_signal_available(),
                         'requires Linux process state and POSIX cancellation signals')
    def test_af_deadline_reaps_inline_children_and_preserves_previous_report(self):
        cli = self.cli
        for phase in ('install', 'autorun'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory, ExitStack() as mocks:
                root = Path(directory)
                saved = root / 'report.json'
                saved.write_bytes(b'previous-complete-report')
                started = root / 'processes'
                script = (
                    'import os, subprocess, sys, time\n'
                    'from pathlib import Path\n'
                    'p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])\n'
                    'Path(sys.argv[1]).write_text(f"{os.getpid()} {p.pid}")\n'
                    'time.sleep(10)\n'
                )
                phase_deadlines = []

                def child_options(mode, port, options):
                    self.assertEqual(mode, '-cmd')
                    phase_deadlines.append(zap_common._owned_job_expires.get())
                    if phase == 'autorun' and '-autorun' not in options:
                        return [sys.executable, '-c', 'import time; time.sleep(.12)']
                    self.assertEqual('-autorun' in options, phase == 'autorun')
                    if phase == 'autorun':
                        plan = Path(options[options.index('-autorun') + 1])
                        jobs = yaml.safe_load(plan.read_text())['jobs']
                        params = next(job['parameters'] for job in jobs if job['type'] == 'report')
                        (Path(params['reportDir']) / params['reportFile']).write_bytes(b'unfinished')
                    return [sys.executable, '-c', script, str(started)]

                exists = os.path.exists
                get_report = cli.get_af_report
                mocks.enter_context(patch.object(cli, 'running_in_docker', return_value=True))
                mocks.enter_context(patch.object(cli, 'check_zap_client_version'))
                mocks.enter_context(patch.object(cli, 'packaged_job_seconds', return_value=1))
                mocks.enter_context(patch.object(cli.Path, 'home', return_value=root))
                mocks.enter_context(patch.object(cli, 'AF_MAPPED_PLAN', str(root / 'exported.yaml')))
                mocks.enter_context(patch.object(cli.os.path, 'exists', side_effect=lambda p: p == '/zap/wrk/' or exists(p)))
                mocks.enter_context(patch.object(cli, 'get_af_report', side_effect=lambda t, d, n, *args:
                                                 get_report(t, str(root), n, *args)))
                mocks.enter_context(patch.object(zap_common, 'create_start_options', side_effect=child_options))
                before = time.monotonic()
                with self.assertRaises(SystemExit) as result:
                    cli.main(['--auto', '-t', 'http://fixture.invalid/', '-P', '18765', '-J', 'report.json'])
                self.assertEqual(result.exception.code, 3)
                self.assertLess(time.monotonic() - before, 7)
                self.assertEqual(len(phase_deadlines), 1 if phase == 'install' else 2)
                self.assertIsNotNone(phase_deadlines[0])
                self.assertEqual(set(phase_deadlines), {phase_deadlines[0]})
                self.assertEqual(saved.read_bytes(), b'previous-complete-report')
                self.assertFalse(list(root.glob('zap-baseline-*')))
                self.assertTrue(started.exists(), 'Process fixture never started')
                for pid in map(int, started.read_text().split()):
                    try:
                        state = Path(f'/proc/{pid}/stat').read_text().rsplit(') ', 1)[1][0]
                    except FileNotFoundError:
                        continue
                    self.assertIn(state, ('Z', 'X'), 'An inline child outlived its cancelled job')
