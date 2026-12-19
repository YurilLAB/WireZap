from contextlib import ExitStack
import importlib.util
import logging
from pathlib import Path
import signal
import tempfile
import threading
import unittest
from unittest.mock import Mock, PropertyMock, call, patch

import zap_common
import zap_errors


class TestSpiderPolling(unittest.TestCase):
    def run_spider(self, engine_name, states, *, minutes=0, cancel_stop=False, stats=None):
        self.engine = Mock()
        self.engine.option_max_duration = str(minutes)
        self.engine.set_option_max_duration.return_value = "OK"
        self.engine.scan.return_value = "7"
        self.engine.status.side_effect = states
        self.engine.stop.return_value = "OK"
        if cancel_stop:
            self.engine.stop.side_effect = OSError("control unavailable")
        zap = Mock()
        setattr(zap, engine_name, self.engine)
        if stats is not None:
            zap.stats.stats.side_effect = stats
        self.zap = zap
        self.elapsed = 0

        def advance(seconds):
            self.elapsed += seconds
            if self.elapsed > 180:
                raise AssertionError("wait exceeded the test's independent time limit")

        with patch.object(zap_common.time, "monotonic", side_effect=lambda: self.elapsed), \
                patch.object(zap_common.time, "sleep", side_effect=advance):
            if engine_name == "spider":
                self.result = zap_common.zap_spider(zap, "http://fixture.invalid/")
            else:
                self.result = zap_common.zap_client_spider(zap, "http://fixture.invalid/", minutes)

    def test_passive_native_ajax_polls_only_the_status_even_with_debug_logging(self):
        for debug in (False, True):
            with self.subTest(debug=debug):
                provider = Mock()
                provider.scan.return_value = "OK"
                status = PropertyMock(side_effect=["running"] * 4 + ["stopped"])
                result_count = PropertyMock(side_effect=AssertionError("Unexpected result-count read"))
                type(provider).status = status
                type(provider).number_of_results = result_count
                zap = Mock(ajaxSpider=provider)
                hooks = Mock()
                hooks.zap_ajax_spider.return_value = None
                capture = self.assertLogs(level=logging.DEBUG) if debug else self.assertNoLogs(level=logging.INFO)
                with capture as logs, patch.object(zap_common.time, "sleep") as sleep, \
                        patch.object(zap_common, "zap_hooks", hooks):
                    zap_common.zap_baseline_ajax_spider(zap, "http://fixture.invalid/", None)
                self.assertEqual(status.call_count, 5)
                self.assertEqual(sleep.call_count, 5)
                result_count.assert_not_called()
                hooks.zap_ajax_spider.assert_called_once_with(zap, "http://fixture.invalid/", None)
                hooks.zap_ajax_spider_wrap.assert_called_once_with(None)
                if debug:
                    self.assertEqual([record.getMessage() for record in logs.records].count("Ajax Spider running"), 4)

    def test_ajax_rejected_budget_prevents_start(self):
        engine = Mock()
        engine.set_option_max_duration.return_value = "illegal_parameter"
        with patch.object(zap_common.time, "sleep"), self.assertRaisesRegex(zap_errors.EngineError, "time budget"):
            zap_common.zap_ajax_spider(Mock(ajaxSpider=engine), "http://fixture.invalid/", 1)
        engine.scan.assert_not_called()
        engine.stop.assert_not_called()

    def test_ajax_checks_the_requested_deadline_and_declines_a_global_stop(self):
        for last_status, extra_delay, error in (("running", 0, TimeoutError),
                                                ("stopped", 5, TimeoutError),
                                                ("stopped", 0, None)):
            with self.subTest(status=last_status, delay=extra_delay):
                elapsed = 0
                engine = Mock()
                engine.set_option_max_duration.return_value = "OK"
                engine.scan.return_value = "OK"

                def advance(seconds):
                    nonlocal elapsed
                    elapsed += seconds
                    if elapsed > 90:
                        raise AssertionError("runner continued after its deadline")

                def read_status():
                    if elapsed < 60:
                        return "running"
                    advance(extra_delay)
                    return last_status

                status = PropertyMock(side_effect=read_status)
                type(engine).status = status
                with patch.object(zap_common.time, "monotonic", side_effect=lambda: elapsed), \
                        patch.object(zap_common.time, "sleep", side_effect=advance):
                    if error:
                        with self.assertRaises(error):
                            zap_common.zap_ajax_spider(Mock(ajaxSpider=engine), "http://fixture.invalid/", 1)
                    else:
                        zap_common.zap_ajax_spider(Mock(ajaxSpider=engine), "http://fixture.invalid/", 1)
                self.assertEqual(status.call_count, 12)
                engine.stop.assert_not_called()

    @unittest.skipUnless(hasattr(signal, "setitimer"), "requires POSIX interval timers")
    def test_ajax_control_calls_are_bounded_without_stopping_a_shared_daemon(self):
        for stage in ("set_option_max_duration", "scan", "status", "number_of_results"):
            with self.subTest(stage=stage):
                engine = Mock()
                engine.set_option_max_duration.return_value = "OK"
                engine.scan.return_value = "OK"
                engine.status = "running"

                def stalled(*args, **kwargs):
                    threading.Event().wait(.5)
                    raise AssertionError("control call outlived the watchdog")

                if stage in ("status", "number_of_results"):
                    setattr(type(engine), stage, PropertyMock(side_effect=stalled))
                else:
                    getattr(engine, stage).side_effect = stalled
                with patch.object(zap_common, "_SPIDER_CONTROL_SECONDS", .05), \
                        patch.object(zap_common.time, "sleep"), self.assertRaises(TimeoutError):
                    zap_common.zap_ajax_spider(Mock(ajaxSpider=engine), "http://fixture.invalid/", 1)
                engine.stop.assert_not_called()
                if stage == "set_option_max_duration":
                    engine.scan.assert_not_called()

    def test_ajax_cli_timeout_stops_its_own_launcher_and_skips_remaining_stages(self):
        docker_dir = Path(zap_common.__file__).parent
        for script, options in (("zap-baseline", ["--autooff"]), ("zap-full-scan", [])):
            with self.subTest(script=script), ExitStack() as mocks:
                spec = importlib.util.spec_from_file_location("packaged_scan", docker_dir / (script + ".py"))
                runner = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(runner)
                for name in ("ZAPv2", "check_zap_client_version", "start_zap_in_own_session", "wait_for_zap_start", "zap_tune",
                             "zap_access_target", "zap_spider", "dump_log_file", "stop_zap_process_group",
                             "zap_active_scan", "zap_wait_for_passive_scan", "zap_get_alerts"):
                    mocks.enter_context(patch.object(runner, name))
                mocks.enter_context(patch.object(runner.time, "sleep"))
                mocks.enter_context(patch.object(runner, "running_in_docker", return_value=True))
                provider_name = "zap_baseline_ajax_spider" if script == "zap-baseline" else "zap_ajax_spider"
                provider = mocks.enter_context(patch.object(runner, provider_name, side_effect=TimeoutError("fixture deadline")))
                mocks.enter_context(patch("builtins.print"))
                with self.assertRaises(SystemExit) as result:
                    runner.main(["-t", "http://fixture.invalid/", "-P", "19864", "-j", "--ajax-spider", *options])
                self.assertEqual(result.exception.code, 3)
                provider.assert_called_once()
                runner.stop_zap_process_group.assert_called_once_with(runner.start_zap_in_own_session.return_value)
                runner.zap_active_scan.assert_not_called()
                runner.zap_wait_for_passive_scan.assert_not_called()
                runner.zap_get_alerts.assert_not_called()

    def test_ajax_owned_process_group_is_signalled_before_reaping_and_only_once(self):
        proc = Mock(pid=8452, returncode=None)
        def reaped(timeout):
            proc.returncode = 0
        proc.wait.side_effect = reaped
        with patch.object(zap_common, 'open_wrapper_output', side_effect=lambda path: tempfile.TemporaryFile()), \
                patch.object(zap_common.subprocess, "Popen", return_value=proc) as spawn, \
                patch.object(zap_common.os, "killpg") as killpg, patch.object(zap_common.time, "sleep"):
            owner = zap_common.start_zap_in_own_session(19864, [])
            self.assertTrue(spawn.call_args.kwargs["start_new_session"])
            zap_common.stop_zap_process_group(owner)
            zap_common.stop_zap_process_group(owner)
        self.assertEqual(killpg.call_args_list, [call(8452, signal.SIGTERM), call(8452, signal.SIGKILL)])
        proc.wait.assert_called_once_with(timeout=5)

    def test_each_reported_percentage_is_sampled_once(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                self.run_spider(name, ["0", "50", "100"])
                self.assertEqual(self.engine.status.call_count, 3)
                # The Traditional Spider is looked at after 0.5, 1 and 2 seconds; the Client Spider every five.
                self.assertEqual(self.elapsed, 3.5 if name == "spider" else 15)
                self.engine.stop.assert_not_called()

    def test_traditional_spider_is_looked_at_soon_then_every_five_seconds(self):
        waits = []
        self.engine = Mock()
        self.engine.option_max_duration = "0"
        self.engine.set_option_max_duration.return_value = "OK"
        self.engine.scan.return_value = "7"
        self.engine.status.side_effect = ["10"] * 7 + ["100"]
        with patch.object(zap_common.time, "sleep", side_effect=waits.append):
            zap_common.zap_spider(Mock(spider=self.engine), "http://fixture.invalid/")
        self.assertEqual(waits, [0.5, 1, 2, 4, 5, 5, 5, 5])

    def test_poll_delays_grow_to_their_most_and_stay_there(self):
        delays = zap_common._poll_delays()
        self.assertEqual([next(delays) for _ in range(7)], [0.5, 1, 2, 4, 5, 5, 5])
        delays = zap_common._poll_delays(first=0.25, most=2)
        self.assertEqual([next(delays) for _ in range(6)], [0.25, 0.5, 1, 2, 2, 2])

    def test_a_wait_near_the_budget_is_cut_to_what_is_left(self):
        waits = []
        self.elapsed = 0

        def advance(seconds):
            waits.append(seconds)
            self.elapsed += seconds

        self.engine = Mock()
        self.engine.option_max_duration = "1"
        self.engine.set_option_max_duration.return_value = "OK"
        self.engine.scan.return_value = "7"
        self.engine.status.side_effect = ["10"] * 14 + ["100"]
        with patch.object(zap_common.time, "monotonic", side_effect=lambda: self.elapsed), \
                patch.object(zap_common.time, "sleep", side_effect=advance):
            zap_common.zap_spider(Mock(spider=self.engine), "http://fixture.invalid/")
        # 57.5 seconds after fourteen looks: the last wait is the 2.5 seconds left of the minute, not five.
        self.assertEqual(waits[:5], [0.5, 1, 2, 4, 5])
        self.assertEqual(waits[-1], 2.5)
        self.assertEqual(self.elapsed, 60)

    def test_run_still_going_at_its_budget_is_stopped_once_as_a_time_limit(self):
        # The add-ons time their own limits from a later start, so the budget can end the run here.
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name), self.assertLogs(level="WARNING") as logs:
                self.run_spider(name, ["47"] * 100, minutes=1,
                                stats=[self.client_stats(0, 0, 0), self.client_stats(1, 3, 0)])
            self.assertEqual(self.elapsed, 60)
            self.engine.stop.assert_called_once_with("7")
            self.assertEqual(len(logs.output), 1)
            self.assertIn("stopped at its time limit before finishing", logs.output[0])
            self.assertEqual(self.result, "time_limit" if name == "clientSpider" else None)

    def test_only_a_timeout_after_the_budget_counts_as_a_time_limit(self):
        for name in ("spider", "clientSpider"):
            for stalls_at, raised in ((30, TimeoutError), (60, None)):
                def status(_):
                    if self.elapsed >= stalls_at:
                        raise TimeoutError("Timed out waiting for the spider control API.")
                    return "47"

                with self.subTest(name=name, stalls_at=stalls_at):
                    stats = [self.client_stats(0, 0, 0), self.client_stats(1, 3, 0)]
                    if raised:
                        with self.assertRaises(raised):
                            self.run_spider(name, status, minutes=1, stats=stats)
                    else:
                        self.run_spider(name, status, minutes=1, stats=stats)
                        self.assertEqual(self.result, "time_limit" if name == "clientSpider" else None)
                    self.engine.stop.assert_called_once_with("7")

    def test_final_sample_at_the_budget_can_finish_without_a_stop(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                with patch.object(zap_common, "_spider_control_timeout",
                                  wraps=zap_common._spider_control_timeout) as watchdog:
                    # The Traditional Spider's first looks come sooner, so more of them fit before the budget.
                    self.run_spider(name, ["37"] * (14 if name == "spider" else 11) + ["100"], minutes=1)
                self.assertEqual(self.elapsed, 60)
                timeouts = [watch.args[0] for watch in watchdog.call_args_list]
                if name == "clientSpider":
                    # Run health statistics are read after the final sample with a short bound.
                    self.assertEqual(timeouts.pop(), zap_common._CLIENT_SPIDER_STATS_SECONDS)
                self.assertEqual(timeouts[-1], 1)
                self.engine.stop.assert_not_called()

    def test_late_terminal_reply_is_not_accepted_as_a_normal_end(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                def late_status(looks=14 if name == "spider" else 11):
                    for _ in range(looks):
                        yield "47"
                    self.elapsed += 10
                    yield "100"

                with self.assertLogs(level="WARNING") as logs:
                    self.run_spider(name, late_status(), minutes=1,
                                    stats=[self.client_stats(0, 0, 0), self.client_stats(1, 3, 0)])
                self.engine.stop.assert_called_once_with("7")
                self.assertIn("stopped at its time limit", logs.output[-1])
                self.assertEqual(self.result, "time_limit" if name == "clientSpider" else None)

    @unittest.skipUnless(hasattr(signal, "setitimer"), "requires POSIX interval timers")
    def test_unacknowledged_start_is_bounded_and_never_retried_or_stopped(self):
        gate = threading.Event()
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                engine = Mock()
                engine.set_option_max_duration.return_value = "OK"
                engine.scan.side_effect = lambda *args, **kwargs: gate.wait(1)
                zap = Mock(**{name: engine})
                with patch.object(zap_common, "_SPIDER_CONTROL_SECONDS", 0.05), \
                        self.assertRaises(TimeoutError):
                    if name == "spider":
                        zap_common.zap_spider(zap, "http://fixture.invalid/")
                    else:
                        zap_common.zap_client_spider(zap, "http://fixture.invalid/", 1)
                self.assertEqual(engine.scan.call_count, 1)
                engine.status.assert_not_called()
                engine.stop.assert_not_called()

    @unittest.skipUnless(hasattr(signal, "setitimer"), "requires POSIX interval timers")
    def test_unacknowledged_duration_change_prevents_start(self):
        engine = Mock()
        engine.set_option_max_duration.side_effect = lambda _: threading.Event().wait(1)
        with patch.object(zap_common, "_SPIDER_CONTROL_SECONDS", 0.05), self.assertRaises(TimeoutError):
            zap_common.zap_client_spider(Mock(clientSpider=engine), "http://fixture.invalid/", 1)
        engine.scan.assert_not_called()
        engine.stop.assert_not_called()

    def test_rejected_duration_prevents_start(self):
        engine = Mock()
        engine.set_option_max_duration.return_value = "illegal_parameter"
        with self.assertRaisesRegex(zap_errors.EngineError, "time budget"):
            zap_common.zap_client_spider(Mock(clientSpider=engine), "http://fixture.invalid/", 1)
        engine.scan.assert_not_called()
        engine.stop.assert_not_called()

    @staticmethod
    def client_stats(started, finished, time_limit, *, wrapped=False):
        counters = {"stats.client.spider.started": started, "stats.client.spider.task.finished": finished,
                    "stats.client.spider.event.max.time": time_limit, "stats.client.spider.task.failed": "9"}
        return {"stats": counters} if wrapped else counters

    def test_client_spider_outcome_comes_from_its_counters_not_its_progress(self):
        before = self.client_stats(0, 0, 0)
        cases = (
            ("completed", self.client_stats(1, 4, 0), None),
            ("time_limit", self.client_stats(1, 4, 1), "stopped at its time limit"),
            ("unknown", self.client_stats(0, 0, 0), "run health is unknown"),
        )
        for expected, after, warning in cases:
            with self.subTest(outcome=expected), self.assertLogs(level="DEBUG") as logs:
                self.run_spider("clientSpider", ["50", "100"], minutes=1, stats=[before, after])
                self.assertEqual(self.result, expected)
                self.engine.stop.assert_not_called()
                warnings = [line for line in logs.output if line.startswith("WARNING:")]
                self.assertEqual([warning in line for line in warnings], [True] if warning else [])

    def test_client_spider_without_a_finished_browser_task_fails(self):
        # A time limit cannot hide a browser that never completed a task.
        for after in (self.client_stats(1, 0, 0), self.client_stats(1, 0, 1)):
            with self.subTest(after=after), \
                    self.assertRaisesRegex(zap_errors.BrowserError, "did not complete a browser task"):
                self.run_spider("clientSpider", ["100"], minutes=1, stats=[self.client_stats(0, 0, 0), after])
            self.engine.stop.assert_not_called()
        with self.assertRaisesRegex(zap_errors.BrowserError, "did not complete a browser task"):
            self.run_spider("clientSpider", ["47"] * 100, minutes=1,
                            stats=[self.client_stats(0, 0, 0), self.client_stats(1, 0, 0)])
        self.engine.stop.assert_called_once_with("7")

    def run_ajax(self, stats):
        # The wrapper reports the outcome itself and returns nothing, as zap_ajax_spider_wrap hooks expect.
        self.ajax = Mock()
        self.ajax.set_option_max_duration.return_value = "OK"
        self.ajax.scan.return_value = "OK"
        type(self.ajax).status = PropertyMock(side_effect=["running", "stopped"])
        zap = Mock(ajaxSpider=self.ajax)
        zap.stats.stats.side_effect = stats
        with patch.object(zap_common.time, "sleep"):
            self.assertIsNone(zap_common.zap_ajax_spider(zap, "http://fixture.invalid/", 1))

    def test_ajax_stand_in_reports_its_client_spider_outcome(self):
        # Without the AJAX Spider add-on, the Client Spider runs the scan and updates its counters.
        before = self.client_stats(0, 0, 0)
        for outcome, after, warning in (("completed", self.client_stats(1, 4, 0), None),
                                        ("time_limit", self.client_stats(1, 4, 1),
                                         "WARNING [WZ-TIME-LIMIT] Ajax Spider stopped at its time limit")):
            with self.subTest(outcome=outcome), self.assertLogs(level="DEBUG") as logs:
                self.run_ajax([before, after])
            warnings = [line for line in logs.output if line.startswith("WARNING:")]
            self.assertEqual([warning in line for line in warnings], [True] if warning else [])
            self.ajax.stop.assert_not_called()

    def test_ajax_stand_in_without_a_finished_browser_task_fails(self):
        for after in (self.client_stats(1, 0, 0), self.client_stats(1, 0, 1)):
            with self.subTest(after=after), \
                    self.assertRaisesRegex(zap_errors.BrowserError, "Ajax Spider did not complete a browser task"):
                self.run_ajax([self.client_stats(0, 0, 0), after])
            self.ajax.stop.assert_not_called()

    def test_native_ajax_spider_is_not_judged_by_client_spider_counters(self):
        # A separately installed AJAX Spider leaves the Client Spider counters unchanged.
        earlier = self.client_stats(2, 0, 1)
        for before, after in ((earlier, earlier), (self.client_stats(0, 0, 0), self.client_stats(0, 0, 0)),
                              (OSError("control unavailable"), earlier), (earlier, ["not", "a", "map"])):
            with self.subTest(before=before, after=after), self.assertLogs(level="DEBUG") as logs:
                self.run_ajax([before, after])
            self.assertFalse([line for line in logs.output if not line.startswith("DEBUG:")], logs.output)
            self.assertIn("Ajax Spider run health is unknown", "\n".join(logs.output))

    def test_time_limit_with_unreadable_counters_reports_both(self):
        with self.assertLogs(level="WARNING") as logs:
            self.run_spider("clientSpider", ["47"] * 100, minutes=1, stats=[OSError("control unavailable")] * 2)
        self.assertEqual(self.result, "unknown")
        self.assertEqual(len(logs.output), 2)
        self.assertIn("stopped at its time limit", logs.output[0])
        self.assertIn("run health is unknown", logs.output[1])

    def test_client_spider_counters_are_measured_for_this_run_only(self):
        # Counters are global. An earlier run's time limit or tasks cannot decide this run.
        earlier = self.client_stats(2, 5, 1)
        self.run_spider("clientSpider", ["100"], minutes=1,
                        stats=[earlier, self.client_stats("3", "7", "1", wrapped=True)])
        self.assertEqual(self.result, "completed")
        with self.assertRaisesRegex(zap_errors.BrowserError, "did not complete a browser task"):
            self.run_spider("clientSpider", ["100"], minutes=1, stats=[earlier, self.client_stats(3, 5, 2)])

    def test_unreadable_client_spider_counters_leave_the_outcome_unknown(self):
        good = self.client_stats(0, 0, 0)
        for before, after in ((OSError("control unavailable"), self.client_stats(1, 1, 0)),
                              (good, ["not", "a", "map"]), (good, self.client_stats(1, "-1", 0)),
                              (good, self.client_stats(1, 1, "1e3")), (good, {"stats": "Does Not Exist"})):
            with self.subTest(before=before, after=after), self.assertLogs(level="WARNING") as logs:
                self.run_spider("clientSpider", ["100"], minutes=1, stats=[before, after])
                self.assertEqual(self.result, "unknown")
                self.engine.stop.assert_not_called()
            self.assertIn("run health is unknown", logs.output[-1])
            self.zap.stats.stats.assert_called_with(keyprefix="stats.client.spider")

    @staticmethod
    def signin_stats(unrevisited, wrapped=False):
        counters = {zap_common.SPIDER_SIGNIN_UNREVISITED: unrevisited}
        return {"stats": counters} if wrapped else counters

    def test_spider_warns_of_pages_it_left_behind_a_sign_in_during_this_run(self):
        # The count is global: an earlier crawl's pages do not count, only those this run added.
        with self.assertLogs(level="WARNING") as logs:
            self.run_spider("spider", ["50", "100"],
                            stats=[self.signin_stats(2), self.signin_stats("5", wrapped=True)])
        self.assertEqual(len(logs.output), 1)
        self.assertIn("WARNING The Spider signed in through a form partway through its crawl", logs.output[0])
        self.assertIn("so 3 page(s) that asked for a sign-in", logs.output[0])
        self.assertIn("(-n and -U)", logs.output[0])
        self.zap.stats.stats.assert_called_with(keyprefix=zap_common.SPIDER_SIGNIN_UNREVISITED)

    def test_spider_is_quiet_without_new_pages_left_behind_a_sign_in(self):
        good = self.signin_stats(1)
        for before, after in ((good, self.signin_stats(1)), (self.signin_stats(0), {}),
                              (OSError("control unavailable"), self.signin_stats(4)),
                              (good, OSError("control unavailable")), (good, ["not", "a", "map"]),
                              (good, self.signin_stats("-3")), (good, self.signin_stats("1e3")),
                              (good, {"stats": "Does Not Exist"}), (good, self.signin_stats(0))):
            with self.subTest(before=before, after=after), self.assertNoLogs(level="WARNING"):
                self.run_spider("spider", ["100"], stats=[before, after])

    def test_spider_crawling_as_a_user_is_not_checked_for_a_sign_in(self):
        user = {"id": "4", "name": "reader"}
        with patch.object(zap_common, "scan_user", user), patch.object(zap_common, "context_id", "2"), \
                self.assertNoLogs(level="WARNING"):
            self.engine = None
            zap = Mock()
            zap.spider.scan_as_user.return_value = "7"
            zap.spider.option_max_duration = "0"
            zap.spider.status.side_effect = ["100"]
            zap.stats.stats.side_effect = AssertionError("statistics read for a user's crawl")
            with patch.object(zap_common.time, "sleep"):
                zap_common.zap_spider(zap, "http://fixture.invalid/")
        zap.stats.stats.assert_not_called()

    def test_spider_still_warns_after_stopping_at_its_time_limit(self):
        with self.assertLogs(level="WARNING") as logs:
            self.run_spider("spider", ["50"] * 40, minutes=1, stats=[self.signin_stats(0), self.signin_stats(1)])
        self.assertTrue(self.result is None)
        self.assertEqual(len(logs.output), 2)
        self.assertIn("WZ-TIME-LIMIT", logs.output[0])
        self.assertIn("so 1 page(s)", logs.output[1])

    def test_plan_spider_job_warns_of_pages_left_behind_a_sign_in(self):
        job = zap_common.get_af_spider("http://fixture.invalid/", 2)
        self.assertEqual(job["parameters"], {"url": "http://fixture.invalid/", "maxDuration": 2})
        self.assertEqual(job["tests"], [{"name": zap_common.SPIDER_SIGNIN_TEST, "type": "stats",
                                         "statistic": "stats.wirezap.spider.signin.unrevisited",
                                         "operator": "==", "value": 0, "onFail": "warn"}])

    def test_plan_output_gives_the_sign_in_advice_only_when_its_test_failed(self):
        failed = ("Job spider test of type stats failed: " + zap_common.SPIDER_SIGNIN_TEST + " [2 != 0]")
        advice = zap_common.af_spider_signin_advice("Automation plan warnings:\n\t" + failed + "\n")
        self.assertIn("so 2 page(s) that asked for a sign-in", advice)
        self.assertIn("(-n and -U)", advice)
        unreadable = zap_common.af_spider_signin_advice(failed.replace("[2 != 0]", "[two]"))
        self.assertIn("so some page(s)", unreadable)
        for output in (None, "", "Job spider test of type stats passed: " + zap_common.SPIDER_SIGNIN_TEST,
                       "Job spiderClient test of type stats failed: Client Spider finished before its time limit [1 != 0]"):
            with self.subTest(output=output):
                self.assertIsNone(zap_common.af_spider_signin_advice(output))

    def test_plan_output_tells_when_the_spider_job_ran_to_its_time_limit(self):
        for output, mins, expected in (
                ("Job spider finished, time taken: 00:01:00", 1, True),
                ("Job spider finished, time taken: 00:02:03", 2, True),
                ("Job spider finished, time taken: 01:00:00", 60, True),
                ("Job spider finished, time taken: 00:00:59", 1, False),
                ("Job spiderAjax finished, time taken: 00:01:00", 1, False),
                ("Job spider finished, time taken: 00:05:00", 0, False),
                ("", 1, False), (None, 1, False)):
            with self.subTest(output=output, mins=mins):
                self.assertEqual(expected, zap_common.af_spider_ran_to_time_limit(output, mins))

    def test_invalid_budget_stops_an_active_run(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "invalid time budget"):
                    self.run_spider(name, ["50"], minutes="unknown")
                self.engine.stop.assert_called_once_with("7")

    def test_unlimited_run_can_be_quiet_then_finish(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                self.run_spider(name, ["12"] * 15 + ["100"])
                self.assertEqual(self.elapsed, 67.5 if name == "spider" else 80)
                self.engine.stop.assert_not_called()

    def test_bad_status_and_interruption_stop_only_the_started_run(self):
        for name in ("spider", "clientSpider"):
            for state, error in (("101", ValueError), ("-1", ValueError), (True, ValueError),
                                 ("missing", ValueError), (OSError(), OSError),
                                 (KeyboardInterrupt(), KeyboardInterrupt)):
                with self.subTest(name=name, state=state), self.assertRaises(error):
                    self.run_spider(name, [state], cancel_stop=True)
                self.engine.stop.assert_called_once_with("7")

    def test_caller_exit_stops_only_the_started_run_and_preserves_exit_code(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                with self.assertRaises(SystemExit) as result:
                    self.run_spider(name, [SystemExit(143)])
                self.assertEqual(result.exception.code, 143)
                self.engine.stop.assert_called_once_with("7")

    @unittest.skipUnless(hasattr(signal, "setitimer"), "requires POSIX interval timers")
    def test_silent_control_and_unresponsive_stop_both_return_to_caller(self):
        gate = threading.Event()
        engine = Mock()
        engine.set_option_max_duration.return_value = "OK"
        engine.scan.return_value = "7"
        engine.status.side_effect = lambda _: gate.wait(2)
        engine.stop.side_effect = lambda _: gate.wait(2)
        zap = Mock(clientSpider=engine)
        with patch.object(zap_common, "_SPIDER_CONTROL_SECONDS", 0.1), \
                patch.object(zap_common.time, "sleep"), self.assertRaises(TimeoutError):
            zap_common.zap_client_spider(zap, "http://fixture.invalid/", 1)
        engine.stop.assert_called_once_with("7")
        self.assertEqual(signal.getsignal(signal.SIGALRM), signal.SIG_DFL)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    @unittest.skipUnless(hasattr(signal, "setitimer"), "requires POSIX interval timers")
    def test_existing_caller_timer_is_preserved(self):
        previous = signal.signal(signal.SIGALRM, lambda *_: None)
        try:
            signal.setitimer(signal.ITIMER_REAL, 30)
            self.run_spider("clientSpider", ["10", "100"])
            remaining, _ = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(remaining, 0)
            self.assertLessEqual(remaining, 30)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
