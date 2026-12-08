"""Exercise the packaged job watchdog with local process and provider doubles."""

from contextlib import ExitStack, chdir, redirect_stdout
import csv
import importlib.util
import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import zap_common
import zap_errors


def stalled_container_copy(argv, resources, deadlines):
    cleaned, _handlers, selected, paths_file = map(Path, argv)
    path = Path(zap_common.__file__).with_name('zap-full-scan.py')
    spec = importlib.util.spec_from_file_location('fixture_full_scan', path)
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)

    def docker_output(command, **kwargs):
        if command[1] == 'pull':
            return b''
        if command[1] == 'network':
            return '172.17.0.1'
        if command[1] == 'create':
            mount = next(csv.reader([command[command.index('--mount') + 1]]))
            snapshot = Path(next(item for item in mount if item.startswith('source='))[7:])
            key, _ = zap_common._packaged_api.get()
            assert key.is_file() and snapshot.read_text() == selected.read_text()
            paths_file.write_text(f'{key.parent}\n{snapshot.parent}')
            return b'fixture-id'
        raise AssertionError(f'Unexpected Docker operation {command[1]}')

    def docker_run(command, **kwargs):
        if command[1] == 'cp':
            threading.Event().wait(10)
        elif command[1] in ('stop', 'rm'):
            assert command[-1] == 'fixture-id'
            with cleaned.open('a') as record:
                print(command[1], os.getpid(), file=record)
        else:
            raise AssertionError(f'Unexpected Docker operation {command[1]}')

    with patch.object(cli, 'running_in_docker', return_value=False), \
            patch.object(cli, 'check_zap_client_version'), \
            patch.object(cli, 'packaged_job_seconds', return_value=.2), \
            patch.object(zap_common.subprocess, 'check_output', side_effect=docker_output), \
            patch.object(zap_common.subprocess, 'run', side_effect=docker_run):
        cli.run(['-t', 'https://fixture.invalid/', '-P', '19000', '-n', str(selected)], resources, deadlines)


class TestPackagedJobLifetime(unittest.TestCase):
    def test_budget_is_finite_and_zero_does_not_disable_it(self):
        with patch.dict(os.environ, clear=True):
            self.assertEqual(zap_common.packaged_job_seconds(), 3600)
            for value in ('0', '-1', '1.5', 'invalid', str(zap_common._MAX_JOB_SECONDS + 1), ''):
                with self.subTest(value=value), patch.dict(os.environ, ZAP_JOB_TIMEOUT_SECONDS=value):
                    with self.assertRaisesRegex(zap_common.PackagedJobInterrupted, 'whole number'):
                        zap_common.packaged_job_seconds()
            for seconds in (12, 4294942):
                with patch.dict(os.environ, ZAP_JOB_TIMEOUT_SECONDS=str(seconds)):
                    self.assertEqual(zap_common.packaged_job_seconds(), seconds)

    @unittest.skipUnless(zap_common._job_signal_available(), 'requires an available POSIX CLI signal')
    def test_nested_control_timeout_and_external_signal_handlers_are_preserved(self):
        handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGALRM, signal.SIGUSR1, signal.SIGTERM, signal.SIGINT)}
        with zap_common.packaged_job_deadline(2):
            with self.assertRaises(TimeoutError), zap_common._spider_control_timeout(.02):
                threading.Event().wait(1)
            self.assertIsNotNone(zap_common._owned_job_expires.get())
        self.assertIsNone(zap_common._owned_job_expires.get())
        self.assertEqual(handlers, {sig: signal.getsignal(sig) for sig in handlers})

    def sleeper_tree(self, directory, *, exit_code=None):
        receipt = Path(directory, 'pids')
        code = (
            'import os, signal, subprocess, sys, time\n'
            'from pathlib import Path\n'
            'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
            'child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])\n'
            'out = Path(sys.argv[1]); tmp = out.with_suffix(".tmp")\n'
            'tmp.write_text(f"{os.getpid()} {child.pid}"); tmp.replace(out)\n'
        )
        code += 'time.sleep(30)' if exit_code is None else f'sys.exit({exit_code})'
        return receipt, [sys.executable, '-c', code, str(receipt)]

    def wait_for_pids(self, receipt):
        until = time.monotonic() + 5
        while not receipt.exists():
            self.assertLess(time.monotonic(), until, 'Fixture failed to publish its process IDs')
            time.sleep(.02)
        return [int(pid) for pid in receipt.read_text().split()]

    @staticmethod
    def is_live(pid):
        try:
            state = Path('/proc', str(pid), 'stat').read_text().rsplit(') ', 1)[1][0]
            return state not in ('Z', 'X')
        except FileNotFoundError:
            return False

    @unittest.skipUnless(Path('/proc/self/stat').is_file(), 'requires Linux process receipts')
    def test_worker_process_and_child_expire_independently_of_the_python_watchdog(self):
        for outcome, expected in (('deadline', 124), ('cancel', 143), ('normal exit', 7)):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as directory:
                receipt, command = self.sleeper_tree(directory, exit_code=7 if outcome == 'normal exit' else None)
                with chdir(directory), patch.object(zap_common, 'create_start_options', return_value=command), \
                        zap_common.packaged_job_deadline(1 if outcome == 'deadline' else 20):
                    process = zap_common.start_zap_in_own_session(19000, [])
                try:
                    worker, child = self.wait_for_pids(receipt)
                    if outcome == 'cancel':
                        process.terminate()
                    self.assertEqual(process.wait(timeout=8), expected)
                    until = time.monotonic() + 2
                    while self.is_live(worker) or self.is_live(child):
                        self.assertLess(time.monotonic(), until, 'The guard left a fixture process running')
                        time.sleep(.02)
                finally:
                    if process.returncode is None:
                        process.terminate()
                        process.wait(timeout=5)

    @unittest.skipUnless(Path('/proc/self/stat').is_file(), 'requires Linux process receipts')
    def test_parent_only_termination_leaves_a_live_child_in_the_negative_control(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt, command = self.sleeper_tree(directory)
            parent = subprocess.Popen(command, start_new_session=True)
            try:
                worker, child = self.wait_for_pids(receipt)
                self.assertEqual(worker, parent.pid)
                parent.kill()
                os.waitid(os.P_PID, parent.pid, os.WEXITED | os.WNOWAIT)
                self.assertFalse(self.is_live(worker))
                self.assertTrue(self.is_live(child))
            finally:
                # Leave the leader unreaped until the negative control's entire group is signalled.
                os.killpg(parent.pid, signal.SIGKILL)
                parent.wait(timeout=5)

    def test_signal_free_standalone_worker_exits_and_cleans_a_blocked_provider(self):
        for mode, status in ((None, 3), ('detailed', zap_errors.TIME_LIMIT.exit_status)):
            with self.subTest(mode=mode):
                self.run_stalled_worker(mode, status)

    def run_stalled_worker(self, mode, status):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / 'stalled_worker.py'
            cleaned = Path(directory) / 'cleanup.txt'
            seen = Path(directory) / 'handlers.txt'
            selected = Path(directory) / 'original.context'
            selected.write_text('<context>fixture</context>')
            paths_file = Path(directory) / 'private-paths.txt'
            fixture.write_text(
                'import os, signal, sys\n'
                'from pathlib import Path\n'
                'import zap_common\n'
                'def preserve(signum, frame): pass\n'
                'if hasattr(signal, "SIGUSR1"): signal.signal(signal.SIGUSR1, preserve)\n'
                'from test_packaged_job_lifetime import stalled_container_copy\n'
                'try: zap_common.run_packaged_cli(__file__, sys.argv[1:], stalled_container_copy, standalone=True)\n'
                'finally:\n'
                '    if not hasattr(signal, "SIGUSR1") or signal.getsignal(signal.SIGUSR1) is preserve:\n'
                '        Path(sys.argv[2]).write_text(str(os.getpid()))\n')
            paths = [str(Path(__file__).parent), str(Path(zap_common.__file__).parent), *sys.path]
            env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths))
            env.pop(zap_errors.EXIT_CODES_VARIABLE, None)
            if mode:
                env[zap_errors.EXIT_CODES_VARIABLE] = mode
            result = subprocess.run([sys.executable, str(fixture), str(cleaned), str(seen), str(selected), str(paths_file)],
                                    env=env, timeout=5, capture_output=True)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertIn(b'ERROR [WZ-TIME-LIMIT] The packaged ZAP job exceeded', result.stderr)
            self.assertTrue(cleaned.is_file(), 'Expired worker did not clean its created container')
            operations = [line.split() for line in cleaned.read_text().splitlines()]
            self.assertEqual([operation for operation, pid in operations], ['stop', 'rm'])
            for operation, pid in operations:
                self.assertNotEqual(pid, seen.read_text())
            private_directories = paths_file.read_text().splitlines()
            self.assertEqual(len(private_directories), 2)
            for private_directory in private_directories:
                self.assertFalse(Path(private_directory).exists())
            self.assertEqual(selected.read_text(), '<context>fixture</context>')

    @unittest.skipUnless(hasattr(os, 'pidfd_open'), 'requires Linux process descriptors')
    def test_sleeping_process_exits_promptly_after_graceful_signal(self):
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)
        try:
            started = time.monotonic()
            zap_common.stop_zap_process_group(process)
            self.assertLess(time.monotonic() - started, 2)
            self.assertEqual(process.returncode, -signal.SIGTERM)
        finally:
            if process.returncode is None:
                process.kill()
                process.wait(timeout=3)

    @unittest.skipUnless(zap_common._job_signal_available(), 'requires an available POSIX CLI signal')
    def test_sibling_receives_remaining_job_budget_as_container_command(self):
        with patch.object(zap_common.subprocess, 'check_output',
                          side_effect=[b'', '172.17.0.1', b'fixture-id', b'']) as run, \
                patch.object(zap_common.subprocess, 'run') as copy:
            with zap_common.packaged_job_deadline(5):
                cid = zap_common.start_docker_zap('fixture-image', 8090, [], '')
            self.assertEqual(cid, 'fixture-id')
            command, = [call.args[0] for call in run.call_args_list if call.args[0][:2] == ['docker', 'create']]
            prefix = command.index('fixture-image') + 1
            self.assertEqual(command[prefix:prefix + 2], ['python3', '/tmp/wirezap-job-guard.py'])
            with tarfile.open(fileobj=io.BytesIO(copy.call_args.kwargs['input'])) as archive:
                entry = archive.getmember('wirezap-job-guard.py')
                self.assertEqual((entry.uid, entry.gid, entry.mode), (1000, 1000, 0o600))
                self.assertEqual(archive.extractfile(entry).read(), Path(zap_common.__file__).with_name('zap_job_guard.py').read_bytes())
            self.assertGreater(float(command[prefix + 2]), 0)
            self.assertLessEqual(float(command[prefix + 2]), 5)
            launcher = command.index('/zap/zap-x.sh')
            self.assertLess(prefix + 2, launcher)
            self.assertEqual(command[launcher + 1], '-daemon')
        self.assertEqual(zap_common._owned_job_prefix(), [])

    def test_container_removal_still_runs_when_graceful_stop_times_out(self):
        with patch.object(zap_common.subprocess, 'run',
                          side_effect=[subprocess.TimeoutExpired('docker', 10), None]) as run:
            zap_common.stop_docker('fixture-id', owned_job=True)
            self.assertEqual([item.args[0] for item in run.call_args_list],
                             [['docker', 'stop', '--time=5', 'fixture-id'], ['docker', 'rm', '--force', 'fixture-id']])
            self.assertEqual([item.kwargs['timeout'] for item in run.call_args_list], [10, 10])

    @unittest.skipUnless(zap_common._job_signal_available(), 'requires an available POSIX CLI signal')
    def test_owned_clis_time_out_during_import_discovery_or_provider_work(self):
        for script, phase in [('zap-api-scan', 'import'), ('zap-api-scan', 'provider'),
                              ('zap-full-scan', 'discovery'), ('zap-full-scan', 'provider')]:
            for local in (True, False):
                with self.subTest(script=script, phase=phase, local=local):
                    self.exercise(script, local, phase)

    @unittest.skipUnless(zap_common._job_signal_available(), 'requires an available POSIX CLI signal')
    def test_cancel_and_post_launch_setup_failure_clean_the_owned_resource(self):
        for script in ('zap-api-scan', 'zap-full-scan'):
            for local in (True, False):
                with self.subTest(script=script, local=local):
                    self.exercise(script, local, 'cancel')
            with self.subTest(script=script, phase='client setup'):
                self.exercise(script, False, 'client setup')

    def exercise(self, script, local, phase):
        path = Path(zap_common.__file__).with_name(script + '.py')
        spec = importlib.util.spec_from_file_location(script, path)
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        zap = MagicMock()
        zap.core.urls.return_value = ['https://fixture.invalid/']
        args = ['-t', 'https://fixture.invalid/', '-P', '19000', '-T', '0']
        if script == 'zap-api-scan':
            args += ['-f', 'openapi']
        with ExitStack() as mocks:
            mocks.enter_context(redirect_stdout(io.StringIO()))
            mocks.enter_context(patch.object(cli, 'ZAPv2', return_value=zap))
            mocks.enter_context(patch.object(cli, 'running_in_docker', return_value=local))
            mocks.enter_context(patch.object(cli, 'packaged_job_seconds', return_value=.08))
            mocks.enter_context(patch.object(cli.time, 'sleep'))
            for name in ('check_zap_client_version', 'load_custom_hooks', 'trigger_hook',
                         'start_zap_in_own_session', 'cp_to_docker',
                         'wait_for_zap_start', 'zap_tune', 'zap_access_target', 'zap_spider',
                         'zap_active_scan', 'zap_wait_for_passive_scan', 'zap_get_alerts',
                         'stop_zap_process_group', 'stop_docker', 'dump_log_file'):
                mocks.enter_context(patch.object(cli, name))
            sibling_stop = mocks.enter_context(patch.object(zap_common, 'stop_docker'))
            docker_output = mocks.enter_context(patch.object(zap_common.subprocess, 'check_output',
                                                  side_effect=[b'', '172.17.0.1', b'fixture-id', b'']))
            mocks.enter_context(patch.object(zap_common.subprocess, 'run'))
            if script == 'zap-api-scan':
                mocks.enter_context(patch.object(cli, 'get_script_engine'))

            if phase == 'client setup':
                cli.ZAPv2.side_effect = OSError('local control endpoint unavailable')
            elif phase == 'cancel':
                cli.wait_for_zap_start.side_effect = lambda *args: os.kill(os.getpid(), signal.SIGTERM)
            else:
                blocker = {'import': zap.openapi.import_url, 'discovery': cli.zap_spider,
                           'provider': cli.zap_active_scan}[phase]
                blocker.side_effect = lambda *args, **kw: threading.Event().wait(2)
            started = time.monotonic()
            with self.assertRaises(SystemExit) as outcome:
                cli.main(args)
            self.assertEqual(outcome.exception.code, 3)
            self.assertLess(time.monotonic() - started, 1.5)
            if phase not in ('client setup', 'cancel'):
                blocker.assert_called_once()
                cli.wait_for_zap_start.assert_called_once_with(zap, 0)
            cli.zap_wait_for_passive_scan.assert_not_called()
            cli.zap_get_alerts.assert_not_called()
            if local:
                cli.stop_zap_process_group.assert_called_once_with(cli.start_zap_in_own_session.return_value)
                docker_output.assert_not_called()
                sibling_stop.assert_not_called()
            else:
                sibling_stop.assert_called_once_with('fixture-id', owned_job=True)
                cli.stop_zap_process_group.assert_not_called()
