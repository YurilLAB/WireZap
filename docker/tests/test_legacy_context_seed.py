"""Run the legacy CLI entry points against a local double, without launching a scanner."""

import contextlib
import importlib.util
import io
import tempfile
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

import zap_common


class TestLegacyContextSeed(unittest.TestCase):
    origin = "https://museum.invalid/"
    seed = origin + "reading/editions"
    scripts = ("zap-baseline", "zap-full-scan")

    def exercise(self, script, *, context=False, imported="2", records=None, rejected_seed=False, extra_args=()):
        path = Path(__file__).resolve().parents[1] / (script + ".py")
        spec = importlib.util.spec_from_file_location(script, path)
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        zap = MagicMock()
        zap.core.urls.return_value = [self.seed]
        zap.pscan.scanners = [{"id": "1000", "name": "Fixture rule", "quality": "release"}]
        zap.ascan.scanners.return_value = []
        zap.context.import_context.return_value = imported
        if records is None:
            records = {"Reading": "2", "Another context": "3"}
        zap.context.context_list = list(records)
        zap.context.context.side_effect = lambda name: {"id": records[name], "name": name}
        args = ["-t", self.seed, "-P", "8090", "-s"]
        if script == "zap-api-scan":
            args += ["-f", "openapi"]
        else:
            args += ["-j", "--client-spider"]
        if script == "zap-baseline":
            args.append("--autooff")
        args.extend(extra_args)
        with contextlib.ExitStack() as stack:
            if context:
                directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                selected = directory / "spring reading, room.context"
                selected.write_bytes(b"<context/>")
                args += ["-n", str(selected)]
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(patch.multiple(zap_common, context_name=None, context_id=None,
                                               context_users=None, scan_user=None, zap_hooks=None))
            stack.enter_context(patch.object(cli, "running_in_docker", return_value=False))
            stack.enter_context(patch.object(cli, "ZAPv2", return_value=zap))
            stack.enter_context(patch.object(cli.time, "sleep"))
            for name in ("load_custom_hooks", "check_zap_client_version", "start_docker_zap", "ipaddress_for_cid",
                         "stop_docker", "cp_to_docker", "wait_for_zap_start", "zap_tune", "dump_log_file"):
                stack.enter_context(patch.object(cli, name))
            calls = {}
            for name in ("zap_access_target", "zap_spider", "zap_client_spider", "zap_active_scan",
                         "zap_wait_for_passive_scan", "zap_get_alerts"):
                calls[name] = stack.enter_context(patch.object(cli, name))
            calls["zap_get_alerts"].return_value = {}
            if rejected_seed:
                calls["zap_spider"].side_effect = zap_common.ScanNotStartedException()
            def check_launch(image, port, params, staged):
                self.assertEqual(image, zap_common.STANDALONE_ZAP_IMAGE)
                if context:
                    self.assertEqual(Path(staged).read_bytes(), selected.read_bytes())
                    self.assertNotEqual(Path(staged).parent, selected.parent)
                else:
                    self.assertFalse(staged)
                return "fixture-container"

            cli.start_docker_zap.side_effect = check_launch
            with self.assertRaises(SystemExit) as result:
                cli.main(args)
            cli.start_docker_zap.assert_called_once()
            if context:
                self.assertFalse(Path(cli.start_docker_zap.call_args.args[3]).exists())
                zap.context.import_context.assert_called_once_with(zap_common.STANDALONE_CONTEXT_PATH)
            return result.exception.code, zap, calls, zap_common.context_name

    def test_generated_rule_configs_replace_existing_files_and_refuse_linked_outputs(self):
        for script in (*self.scripts, "zap-api-scan"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as directory:
                config = Path(directory, "rules.conf")
                config.write_text("previous rules")
                args = ["-g", str(config)]
                code, *_ = self.exercise(script, extra_args=args)
                self.assertEqual(0, code)
                lines = config.read_text().splitlines()
                self.assertEqual(f"# {script} rule configuration file", lines[0])
                rule = "Fixture rule" if script == "zap-baseline" else "Fixture rule - Passive/release"
                self.assertEqual(f"1000\tWARN\t({rule})", lines[-1])

                config.write_bytes(b"previous rules")
                with patch.object(zap_common.os, "replace", side_effect=OSError("publication failed")):
                    code, *_ = self.exercise(script, extra_args=args)
                self.assertEqual(3, code)
                self.assertEqual(b"previous rules", config.read_bytes())
                self.assertEqual([config], list(config.parent.iterdir()))

                saved = config.rename(Path(directory, "saved"))
                config.symlink_to(saved)
                code, *_ = self.exercise(script, extra_args=args)
                self.assertEqual(3, code)
                self.assertTrue(config.is_symlink())
                self.assertEqual(b"previous rules", saved.read_bytes())

    def test_context_seed_reaches_each_stage_while_no_context_uses_host(self):
        for script in self.scripts:
            for context in (True, False):
                with self.subTest(script=script, context=context):
                    code, zap, calls, selected = self.exercise(script, context=context)
                    self.assertEqual(code, 0)
                    if context:
                        self.assertEqual(selected, "Reading")
                        calls["zap_access_target"].assert_not_called()
                    else:
                        calls["zap_access_target"].assert_called_once_with(zap, self.seed)
                    target = self.seed if context else self.origin
                    for stage in ("zap_spider", "zap_client_spider", "zap_get_alerts"):
                        self.assertEqual(calls[stage].call_args.args[1], target)
                    if script == "zap-full-scan":
                        self.assertEqual(calls["zap_active_scan"].call_args.args[1], target)

    def test_rejected_context_seed_triggers_no_preflight_or_further_work(self):
        for script in self.scripts:
            with self.subTest(script=script):
                code, zap, calls, selected = self.exercise(script, context=True, rejected_seed=True)
                self.assertEqual((code, selected), (3, "Reading"))
                calls["zap_spider"].assert_called_once_with(zap, self.seed)
                for name in ("zap_access_target", "zap_client_spider", "zap_active_scan", "zap_get_alerts"):
                    calls[name].assert_not_called()

    def test_missing_failed_or_ambiguous_context_cannot_start(self):
        for script in (*self.scripts, "zap-api-scan"):
            for imported, records in ((None, {}), ("context_error", {}), ("2", {"Other": "3"}),
                                      ("2", {"First": "2", "Second": "2"})):
                with self.subTest(script=script, imported=imported, records=records):
                    code, zap, calls, selected = self.exercise(script, context=True, imported=imported, records=records)
                    self.assertEqual((code, selected), (3, None))
                    zap.context.import_context.assert_called_once_with(zap_common.STANDALONE_CONTEXT_PATH)
                    zap.script.load.assert_not_called()
                    zap.openapi.import_url.assert_not_called()
                    for name in ("zap_access_target", "zap_spider", "zap_client_spider", "zap_active_scan", "zap_get_alerts"):
                        calls[name].assert_not_called()
