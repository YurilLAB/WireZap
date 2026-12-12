import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml


class TestAfReportPublication(unittest.TestCase):
    def setUp(self):
        script = Path(__file__).resolve().parents[1] / 'zap-baseline.py'
        module = importlib.util.spec_from_file_location('baseline_af_publication', script)
        self.baseline = importlib.util.module_from_spec(module)
        module.loader.exec_module(self.baseline)
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.output = self.root / 'output'
        self.output.mkdir()

    def run_baseline(self, args, generate):
        baseline = self.baseline
        get_report = baseline.get_af_report
        exists = baseline.os.path.exists

        def make_report(template, directory, name, title, description):
            self.assertEqual(directory, '/zap/wrk/')
            return get_report(template, str(self.output), name, title, description)

        def run_zap(_, options, **kwargs):
            run_plan = Path(options[options.index('-autorun') + 1])
            jobs = yaml.safe_load(run_plan.read_text())['jobs']
            summary = next(j['parameters'] for j in jobs if j['type'] == 'outputSummary')
            Path(summary['summaryFile']).write_text(json.dumps({'warn': 0, 'pass': 1, 'fail': 0}))
            reports = [j['parameters'] for j in jobs if j['type'] == 'report']
            for report in reports:
                self.assertEqual(run_plan.parent, Path(report['reportDir']).parent)
            generate(reports)
            return ''
        with patch.object(baseline, 'running_in_docker', return_value=True), \
                patch.object(baseline, 'check_zap_client_version'), \
                patch.object(baseline.Path, 'home', return_value=self.root), \
                patch.object(baseline, 'AF_MAPPED_PLAN', str(self.output / 'zap.yaml')), \
                patch.object(baseline, 'get_af_report', side_effect=make_report), \
                patch.object(baseline.os.path, 'exists', side_effect=lambda p: p == '/zap/wrk/' or exists(p)), \
                patch.object(baseline, 'run_zap_inline', side_effect=run_zap), \
                self.assertRaises(SystemExit) as stopped:
            baseline.main(['-P', '19000', '-z', '-silent', '-t', 'https://fixture.invalid', *args])
        return stopped.exception.code

    def test_normal_execution_is_private_and_reusable_copy_keeps_user_paths(self):
        # Java File(parent, child) resolves even an initial slash under reportDir.
        flags = ['-r', 'nested/file', '-w', '/folder/name.md', '-x', 'CAPS.XML', '-J', 'file.json']
        expected = ['nested/file.html', 'folder/name.md', 'CAPS.XML.xml', 'file.json']
        if os.name == 'posix':
            previous = os.umask(0o022)
            self.addCleanup(os.umask, previous)
        (self.output / 'nested').mkdir()
        (self.output / 'folder').mkdir()
        (self.output / 'file.json').write_bytes(b'old')

        def write(reports):
            for report in reports:
                ext = report['template'].split('-')[-1]
                self.assertEqual(report['reportFile'], 'report.' + ext)
                (Path(report['reportDir']) / report['reportFile']).write_bytes(ext.encode())
        self.assertEqual(0, self.run_baseline(flags, write))
        for path, body in zip(expected, (b'html', b'md', b'xml', b'json')):
            self.assertEqual(body, (self.output / path).read_bytes())
            if os.name == 'posix':
                # Reports hold findings: readable by their owner only unless ZAP_REPORT_MODE says.
                self.assertEqual(0o600, stat.S_IMODE((self.output / path).stat().st_mode))
        if os.name == 'posix':
            self.assertEqual(0o600, stat.S_IMODE((self.output / 'zap.yaml').stat().st_mode))
        public = yaml.safe_load((self.output / 'zap.yaml').read_text())['jobs']
        self.assertEqual([p['parameters']['reportFile'] for p in public if p['type'] == 'report'], flags[1::2])
        self.assertFalse(list(self.root.glob('zap-baseline-*')))

    def test_child_failure_and_missing_requested_report_leave_old_output(self):
        for fail_child in (False, True):
            with self.subTest(fail_child=fail_child):
                report = self.output / 'report.json'
                report.write_bytes(b'previous')
                def generate(reports):
                    params = reports[0]
                    (Path(params['reportDir']) / params['reportFile']).write_bytes(b'new')
                    if fail_child:
                        raise subprocess.CalledProcessError(1, 'zap')
                self.assertEqual(3, self.run_baseline(['-J', 'report.json', '-x', 'report.xml'], generate))
                self.assertEqual(b'previous', report.read_bytes())
                self.assertFalse((self.output / 'report.xml').exists())

    def test_expanded_names_are_published_from_the_single_staged_file(self):
        job = self.baseline.get_af_report('traditional-html', str(self.output), '{{yyyy-MM-dd}}-[[site]]', '', '')
        reports = self.baseline.stage_af_reports([job], self.root, 'https://fixture.invalid/')
        generated = Path(job['parameters']['reportDir']) / '2030-01-02-fixture.invalid.html'
        generated.write_bytes(b'complete')
        self.baseline.publish_af_reports(reports)
        self.assertEqual(b'complete', (self.output / generated.name).read_bytes())

    def test_dynamic_or_nonregular_outputs_fail_closed(self):
        for filename in ('${DEST}/report', '{{yyyy}}/report', '../[[site]]/file', '{{MMMM}}-report'):
            with self.subTest(filename=filename), tempfile.TemporaryDirectory(dir=self.root) as run_dir:
                job = self.baseline.get_af_report('traditional-json', str(self.output), filename, '', '')
                with self.assertRaises(OSError):
                    self.baseline.stage_af_reports([job], run_dir, 'https://fixture.invalid')
        ordinary = self.output / 'ordinary.json'
        ordinary.write_bytes(b'preserved')
        for problem in ('empty', 'extra', 'link', 'wrong-name'):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory(dir=self.root) as run_dir:
                job = self.baseline.get_af_report('traditional-json', str(self.output), 'ordinary', '', '')
                staged = self.baseline.stage_af_reports([job], run_dir, 'https://fixture.invalid')
                source = Path(job['parameters']['reportDir']) / 'report.json'
                if problem == 'link':
                    source.symlink_to(ordinary)
                else:
                    source.write_bytes(b'' if problem == 'empty' else b'new')
                    if problem == 'wrong-name':
                        source.rename(source.with_name('other.json'))
                    if problem == 'extra':
                        (source.parent / 'unexpected').touch()
                with self.assertRaises(OSError):
                    self.baseline.publish_af_reports(staged)
                self.assertEqual(ordinary.read_bytes(), b'preserved')
