import importlib.util
import io
import json
import logging
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import yaml


class TestZapBaselinePlan(unittest.TestCase):
    target = "https://example.com/"
    config_content = "10001\tFAIL\tignore\tCustom message\n"

    def load_module(self):
        docker_dir = Path(__file__).resolve().parents[1]
        module_path = docker_dir / "zap-baseline.py"
        module_name = "zap_baseline_test"

        if module_name in sys.modules:
            del sys.modules[module_name]

        spec = importlib.util.spec_from_file_location(module_name, module_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module

    def load_fixture_plan(self, fixture_name, summary_file):
        fixtures_dir = Path(__file__).resolve().parent / "fixtures"
        fixture_path = fixtures_dir / fixture_name
        raw = fixture_path.read_text(encoding="utf-8")
        raw = raw.replace("{SUMMARY_FILE}", summary_file)
        return yaml.safe_load(raw)

    def generate_plan(self, args, config_content=None, url_content=None):
        zap_baseline = self.load_module()

        with tempfile.TemporaryDirectory() as home_dir:
            summary_file = os.path.join(home_dir, "zap_out.json")
            plan_path = os.path.join(home_dir, "zap.yaml")

            if config_content is not None:
                config_path = os.path.join(home_dir, "config.conf")
                Path(config_path).write_text(config_content, encoding="utf-8")

            original_cwd = os.getcwd()
            os.chdir(home_dir)
            try:
                with patch.dict(os.environ, {"HOME": home_dir}, clear=True):
                    with patch.object(zap_baseline, "check_zap_client_version"):
                        with patch.object(zap_baseline, "running_in_docker", return_value=False):
                            with patch.object(zap_baseline.Path, "home", return_value=Path(home_dir)):
                                urlopen_patch = patch(
                                    "zap_common._remote_config_lines",
                                    return_value=url_content.splitlines() if url_content is not None else [],
                                )
                                if url_content is not None:
                                    with urlopen_patch:
                                        with self.assertRaises(SystemExit) as exc:
                                            zap_baseline.main(args)
                                else:
                                    with self.assertRaises(SystemExit) as exc:
                                        zap_baseline.main(args)
                                self.assertEqual(0, exc.exception.code)
            finally:
                os.chdir(original_cwd)

            self.assertTrue(os.path.exists(plan_path))
            generated_plan = yaml.safe_load(Path(plan_path).read_text(encoding="utf-8"))
            return generated_plan, summary_file

    def assert_plan_matches_fixture(self, args, fixture_name, config_content=None, url_content=None):
        generated_plan, summary_file = self.generate_plan(
            args,
            config_content=config_content,
            url_content=url_content,
        )
        expected_plan = self.load_fixture_plan(fixture_name, summary_file)
        self.assertEqual(expected_plan, generated_plan)

    def run_plan_with_output(self, output, args=None):
        baseline = self.load_module()
        import zap_common

        def run_plan(port, plan_args, *, allowed_exit_codes):
            jobs = yaml.safe_load(Path(plan_args[plan_args.index("-autorun") + 1]).read_text())["jobs"]
            summary_job = next(job for job in jobs if job["type"] == "outputSummary")
            Path(summary_job["parameters"]["summaryFile"]).write_text(
                json.dumps({"fail": 0, "warn": 0, "pass": 3}))
            return output

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(baseline, "AF_MAPPED_PLAN", os.path.join(tmp, "absent", "zap.yaml")), \
                patch.object(baseline.Path, "home", return_value=Path(tmp)), \
                patch.object(baseline, "running_in_docker", return_value=True), \
                patch.object(baseline, "check_zap_client_version"), \
                patch.object(zap_common, "assessment_gaps", []), \
                patch.object(baseline, "run_zap_inline", side_effect=run_plan):
            out = io.StringIO()
            with redirect_stdout(out), self.assertLogs(level="DEBUG") as logs, \
                    self.assertRaises(SystemExit) as exc:
                logging.getLogger().debug("start")
                baseline.main(args or ["--auto", "-t", self.target, "-m", "1", "-z", "-silent", "-P", "12345"])
            return exc.exception.code, out.getvalue(), "\n".join(logs.output)

    def test_a_plan_spider_that_ran_to_its_time_limit_is_reported_incomplete(self):
        # W2: the legacy path warned; the plan path said nothing. The exit code stays as it was.
        status, printed, logged = self.run_plan_with_output(
            "Job spider started\nJob spider finished, time taken: 00:01:00\n")
        self.assertEqual(0, status)
        self.assertIn("ASSESSMENT: INCOMPLETE - the Spider stopped at its time limit.", printed)
        self.assertIn("WZ-TIME-LIMIT", logged)
        self.assertIn("Spider stopped at its time limit before finishing", logged)

    def test_a_plan_spider_that_finished_in_time_is_not_reported(self):
        status, printed, logged = self.run_plan_with_output(
            "Job spider started\nJob spider finished, time taken: 00:00:42\n"
            "Job spiderAjax finished, time taken: 00:05:00\n")
        self.assertEqual(0, status)
        self.assertNotIn("ASSESSMENT", printed)
        self.assertNotIn("WZ-TIME-LIMIT", logged)

    def test_executed_plans_read_only_their_own_summary(self):
        baseline = self.load_module()
        paths = []
        current_summary = None

        def run_plan(port, args, *, allowed_exit_codes):
            plan_path = Path(args[args.index("-autorun") + 1])
            if not mapped.is_symlink():
                self.assertEqual(plan_path.read_bytes(), mapped.read_bytes())
            jobs = yaml.safe_load(plan_path.read_text())["jobs"]
            summary_job = next(job for job in jobs if job["type"] == "outputSummary")
            summary_path = Path(summary_job["parameters"]["summaryFile"])
            paths.append((plan_path, summary_path))
            if current_summary is not None:
                summary_path.write_text(current_summary)
            return ""

        passed = json.dumps({"fail": 0, "warn": 0, "pass": 3})
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(baseline, "AF_MAPPED_PLAN", os.path.join(tmp, "mount", "zap.yaml")), \
                patch.object(baseline.Path, "home", return_value=Path(tmp)), \
                patch.object(baseline, "running_in_docker", return_value=True), \
                patch.object(baseline, "check_zap_client_version"), \
                patch.object(baseline, "run_zap_inline", side_effect=run_plan):
            mapped = Path(baseline.AF_MAPPED_PLAN)
            mapped.parent.mkdir()
            mapped.write_text("previous mapped plan")
            saved_summary = Path(tmp, "zap_out.json")
            saved_summary.write_text(passed)
            saved_plan = Path(tmp, "zap.yaml")
            saved_plan.write_text("existing plan")

            for current_summary, status in (
                (None, 3), (passed, 0),
                (json.dumps({"fail": 0, "warn": 1, "pass": 2}), 2),
                (json.dumps({"fail": 1, "warn": 0, "pass": 1}), 1),
                ("{", 3), ('{"pass": 1}', 3),
            ):
                with self.subTest(summary=current_summary):
                    with self.assertRaises(SystemExit) as exc:
                        baseline.main(["--auto", "-t", self.target, "-z", "-silent", "-P", "12345"])
                    self.assertEqual(status, exc.exception.code)

            mapped.unlink()
            mapped.symlink_to(saved_plan)
            current_summary = passed
            with self.assertLogs(level="WARNING") as messages, self.assertRaises(SystemExit) as exc:
                baseline.main(["--auto", "-t", self.target, "-z", "-silent", "-P", "12345"])
            self.assertEqual(0, exc.exception.code)
            self.assertTrue(any("Unable to copy yaml" in line for line in messages.output))
            self.assertTrue(mapped.is_symlink())
            self.assertEqual("existing plan", saved_plan.read_text())
            self.assertEqual(passed, saved_summary.read_text())
            self.assertEqual(len(paths), len({plan.parent for plan, _ in paths}))
            for plan, summary in paths:
                self.assertEqual(plan.parent, summary.parent)
                self.assertFalse(plan.parent.exists())

    def test_param_plan_only(self):
        args = ["--plan-only", "-t", self.target]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_plan-only.yaml")

    def test_plan_only_preserves_previous_plan_on_failure_and_refuses_links(self):
        baseline = self.load_module()
        args = ["--plan-only", "-t", self.target, "-P", "12345"]
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(baseline, "running_in_docker", return_value=False), \
                patch.object(baseline, "check_zap_client_version"), \
                patch.object(baseline, "AF_MAPPED_PLAN", os.path.join(tmp, "zap.yaml")):
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                plan = Path("zap.yaml")
                plan.write_bytes(b"previous")
                with patch.object(baseline.yaml, "dump", side_effect=["env: {}\n", OSError("could not render jobs")]), \
                        self.assertRaises(SystemExit) as exc:
                    baseline.main(args)
                self.assertEqual(3, exc.exception.code)
                self.assertEqual(b"previous", plan.read_bytes())

                with self.assertRaises(SystemExit) as exc:
                    baseline.main(args)
                self.assertEqual(0, exc.exception.code)
                self.assertIn("jobs", yaml.safe_load(plan.read_bytes()))

                saved = plan.rename("saved")
                saved.write_bytes(b"previous")
                plan.symlink_to(saved)
                with self.assertRaises(SystemExit) as exc:
                    baseline.main(args)
                self.assertEqual(3, exc.exception.code)
                self.assertTrue(plan.is_symlink())
                self.assertEqual(b"previous", saved.read_bytes())
            finally:
                os.chdir(cwd)

    def test_child_errors_take_precedence_over_the_current_summary(self):
        baseline = self.load_module()

        def completed_child(code, output):
            process = Mock(returncode=code, stdout=io.StringIO())
            process.communicate.return_value = (output, None)
            return process

        def run_child(args, **kwargs):
            if "-autorun" not in args:
                return completed_child(install_code, "install diagnostic")
            plan_path = Path(args[args.index("-autorun") + 1])
            jobs = yaml.safe_load(plan_path.read_text())["jobs"]
            self.assertNotIn("exitStatus", [job["type"] for job in jobs])
            summary_job = next(job for job in jobs if job["type"] == "outputSummary")
            Path(summary_job["parameters"]["summaryFile"]).write_text(
                json.dumps({"fail": 0, "warn": warnings, "pass": 1})
            )
            return completed_child(plan_code, "plan diagnostic")

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(baseline.Path, "home", return_value=Path(tmp)), \
                patch.object(baseline, "running_in_docker", return_value=True), \
                patch.object(baseline, "check_zap_client_version"), \
                patch("zap_common.subprocess.Popen", side_effect=run_child) as child:
            for install_code, plan_code, warnings, flags, expected in (
                (0, 0, 0, [], 0), (0, 2, 1, [], 2), (0, 2, 1, ["-I"], 0),
                (0, 2, 0, [], 0), (0, 1, 0, [], 3), (0, -9, 0, ["-I"], 3),
                (1, 0, 0, [], 3), (-9, 0, 0, [], 3),
            ):
                with self.subTest(install=install_code, plan=plan_code, flags=flags):
                    child.reset_mock()
                    output = io.StringIO()
                    with redirect_stdout(output), self.assertRaises(SystemExit) as result:
                        baseline.main(["--auto", "-t", self.target, "-P", "12345", *flags])
                    self.assertEqual(expected, result.exception.code)
                    self.assertEqual(1 if install_code else 2, child.call_count)
                    self.assertIn("install diagnostic" if install_code else "plan diagnostic", output.getvalue())

    def test_param_c(self):
        args = ["--plan-only", "-t", self.target, "-c", "config.conf"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_c.yaml", config_content=self.config_content)

    def test_param_u(self):
        args = ["--plan-only", "-t", self.target, "-u", "https://config.example.com/rules.conf"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_u.yaml", url_content=self.config_content)

    def test_param_m(self):
        args = ["--plan-only", "-t", self.target, "-m", "5"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_m.yaml")

    def test_param_r(self):
        args = ["--plan-only", "-t", self.target, "-r", "report.html"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_r.yaml")

    def test_param_w(self):
        args = ["--plan-only", "-t", self.target, "-w", "report.md"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_w.yaml")

    def test_param_x(self):
        args = ["--plan-only", "-t", self.target, "-x", "report.xml"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_x.yaml")

    def test_param_J(self):
        args = ["--plan-only", "-t", self.target, "-J", "report.json"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_uc_j.yaml")

    def test_param_a(self):
        args = ["--plan-only", "-t", self.target, "-a"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_a.yaml")

    def test_param_d(self):
        args = ["--plan-only", "-t", self.target, "-d"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_d.yaml")

    def test_param_P(self):
        args = ["--plan-only", "-t", self.target, "-P", "12345"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_uc_p.yaml")

    def test_param_I(self):
        args = ["--plan-only", "-t", self.target, "-I"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_uc_i.yaml")

    def test_param_j(self):
        args = ["--plan-only", "-t", self.target, "-j"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_j.yaml")

    def test_param_ajax_spider(self):
        args = ["--plan-only", "-t", self.target, "-j", "--ajax-spider"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_ajax_spider.yaml")

    def test_param_s(self):
        args = ["--plan-only", "-t", self.target, "-s"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_s.yaml")

    def test_param_T(self):
        args = ["--plan-only", "-t", self.target, "-T", "10"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_uc_t.yaml")

    def test_param_D(self):
        args = ["--plan-only", "-t", self.target, "-D", "5"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_uc_d.yaml")

    def test_param_z(self):
        args = ["--plan-only", "-t", self.target, "-z", "-config aaa=bbb"]
        self.assert_plan_matches_fixture(args, "baseline_plan_param_lc_z.yaml")

    def test_plan_only_unsupported_option(self):
        zap_baseline = self.load_module()
        args = ["--plan-only", "-t", self.target, "-n", "context.context"]

        with tempfile.TemporaryDirectory() as home_dir:
            plan_path = os.path.join(home_dir, "zap.yaml")
            original_cwd = os.getcwd()
            os.chdir(home_dir)
            try:
                with patch.dict(os.environ, {"HOME": home_dir}, clear=True):
                    with patch.object(zap_baseline, "check_zap_client_version"):
                        with patch.object(zap_baseline, "running_in_docker", return_value=False):
                            with patch.object(zap_baseline.Path, "home", return_value=Path(home_dir)):
                                with self.assertLogs(level="WARNING") as log_capture:
                                    with self.assertRaises(SystemExit) as exc:
                                        zap_baseline.main(args)
                                self.assertEqual(3, exc.exception.code)
            finally:
                os.chdir(original_cwd)

            self.assertTrue(any("-n" in message for message in log_capture.output))
            self.assertFalse(os.path.exists(plan_path))

    def test_plan_only_requires_mounted_workdir_in_docker(self):
        zap_baseline = self.load_module()
        args = ["--plan-only", "-t", self.target]

        real_exists = os.path.exists

        def exists_side_effect(path):
            if path == "/zap/wrk/":
                return False
            return real_exists(path)

        with patch.dict(os.environ, {"IS_CONTAINERIZED": "true"}):
            with patch("os.path.exists", side_effect=exists_side_effect):
                with self.assertLogs(level="WARNING") as log_capture:
                    with self.assertRaises(SystemExit) as exc:
                        zap_baseline.main(args)
                self.assertEqual(3, exc.exception.code)

        self.assertTrue(any("/zap/wrk" in message for message in log_capture.output))
