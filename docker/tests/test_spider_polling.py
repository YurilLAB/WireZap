import signal
import threading
import unittest
from unittest.mock import Mock, patch

import zap_common


class TestSpiderPolling(unittest.TestCase):
    def run_spider(self, engine_name, states, *, minutes=0, cancel_stop=False):
        self.engine = Mock()
        self.engine.option_max_duration = str(minutes)
        self.engine.set_option_max_duration.return_value = "OK"
        self.engine.scan.return_value = "7"
        self.engine.status.side_effect = states
        if cancel_stop:
            self.engine.stop.side_effect = OSError("control unavailable")
        zap = Mock()
        setattr(zap, engine_name, self.engine)
        self.elapsed = 0

        def advance(seconds):
            self.elapsed += seconds
            if self.elapsed > 180:
                raise AssertionError("wait exceeded the test's independent time limit")

        with patch.object(zap_common.time, "monotonic", side_effect=lambda: self.elapsed), \
                patch.object(zap_common.time, "sleep", side_effect=advance):
            if engine_name == "spider":
                zap_common.zap_spider(zap, "http://fixture.invalid/")
            else:
                zap_common.zap_client_spider(zap, "http://fixture.invalid/", minutes)

    def test_each_reported_percentage_is_sampled_once(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                self.run_spider(name, ["0", "50", "100"])
                self.assertEqual(self.engine.status.call_count, 3)
                self.assertEqual(self.elapsed, 15)
                self.engine.stop.assert_not_called()

    def test_stuck_engine_with_budget_is_stopped_once(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name), self.assertRaises(TimeoutError):
                self.run_spider(name, ["47"] * 100, minutes=1)
            self.assertEqual(self.elapsed, 60)
            self.engine.stop.assert_called_once_with("7")

    def test_final_sample_at_the_budget_can_finish_without_a_stop(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                with patch.object(zap_common, "_spider_control_timeout",
                                  wraps=zap_common._spider_control_timeout) as watchdog:
                    self.run_spider(name, ["37"] * 11 + ["100"], minutes=1)
                self.assertEqual(self.elapsed, 60)
                self.assertEqual(watchdog.call_args.args, (1,))
                self.engine.stop.assert_not_called()

    def test_late_terminal_reply_is_not_accepted(self):
        for name in ("spider", "clientSpider"):
            with self.subTest(name=name):
                def late_status():
                    for _ in range(11):
                        yield "47"
                    self.elapsed += 10
                    yield "100"

                with self.assertRaises(TimeoutError):
                    self.run_spider(name, late_status(), minutes=1)
                self.engine.stop.assert_called_once_with("7")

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
        with self.assertRaisesRegex(IOError, "time budget"):
            zap_common.zap_client_spider(Mock(clientSpider=engine), "http://fixture.invalid/", 1)
        engine.scan.assert_not_called()
        engine.stop.assert_not_called()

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
                self.assertEqual(self.elapsed, 80)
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
