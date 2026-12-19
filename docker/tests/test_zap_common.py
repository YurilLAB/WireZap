import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from unittest.mock import Mock, PropertyMock, call, patch

import zap_common
import zapv2

class TestZapCommon(unittest.TestCase):

    def setUp(self):
        zap_common.context_id = None
        zap_common.context_name = None
        zap_common.context_users = None
        zap_common.scan_user = None

    def tearDown(self):
        zap_common.context_id = None
        zap_common.context_name = None
        zap_common.context_users = None
        zap_common.scan_user = None

    def test_load_config(self):
        config, messages, scope = {}, {}, {}
        lines = ['\ufeff10010\tFAIL\t(Cookie No HttpOnly Flag)\tFix by Friday',
                 '# 10011\tIGNORE\t(comment)', '', '10011\tIGNORE\t(Cookie Without Secure Flag)\r',
                 '10020,10021\tOUTOFSCOPE\thttps://app\\.example/static/.*']
        zap_common.load_config(lines, config, messages, scope)
        # A byte order mark used to become part of the first rule ID, so its level was ignored.
        self.assertEqual({'10010': 'FAIL', '10011': 'IGNORE'}, config)
        self.assertEqual({'10010': 'Fix by Friday', '10011': ''}, messages)
        self.assertEqual(['10020', '10021'], sorted(scope))
        # A rule level names one rule: a list or a name matched nothing and was ignored without a word.
        for line in ('10010\tWARN', '10010\tSEVERE\t(x)', '10010\tWARN\t(x)\ty\tz', 'x\tOUTOFSCOPE\t(',
                     '10010,10011\tIGNORE\t(two rules)', 'cookies\tWARN\t(x)', ' 10010\tWARN\t(x)',
                     '-1\tWARN\t(x)', '\tWARN\t(x)'):
            with self.subTest(line=line), self.assertRaises(zap_common.RuleConfigError):
                zap_common.load_config([line], {}, {}, {})

    def test_rule_and_progress_files_are_utf8_whatever_the_locale(self):
        with tempfile.TemporaryDirectory() as directory:
            rules = Path(directory) / 'rules.conf'
            rules.write_bytes('\ufeff10010\tFAIL\t(Cookie)\tPrüfen bis Freitag\n'.encode('utf-8'))
            progress = Path(directory) / 'progress.json'
            progress.write_bytes('\ufeff{"issues": [{"id": "10010", "state": "inprogress", "link": "https://tracker.example/Ä"}]}'
                                 .encode('utf-8'))
            script = ('import json, sys, zap_common\n'
                      'config, messages, issues = {}, {}, {}\n'
                      'zap_common.load_config_file(sys.argv[1], config, messages, {})\n'
                      'zap_common.load_progress_file(sys.argv[2], issues)\n'
                      'print(json.dumps([config, messages, issues["10010"]["link"]]))\n')
            # An ASCII locale without UTF-8 mode stands in for a Windows code page.
            environment = dict(os.environ, LC_ALL='C', PYTHONCOERCECLOCALE='0', PYTHONUTF8='0',
                               PYTHONPATH=str(Path(zap_common.__file__).parent))
            result = subprocess.run([sys.executable, '-X', 'utf8=0', '-c', script, str(rules), str(progress)],
                                    capture_output=True, env=environment, check=False)
            self.assertEqual(0, result.returncode, result.stderr.decode('utf-8', 'replace'))
            self.assertEqual([{'10010': 'FAIL'}, {'10010': 'Prüfen bis Freitag'}, 'https://tracker.example/Ä'],
                             json.loads(result.stdout))

    def test_progress_file_issues_need_a_rule_id_and_may_omit_their_link(self):
        cases = (
            ({'id': '10010', 'state': 'inprogress'}, {'10010': ''}),
            ({'id': 10010, 'state': 'inprogress', 'link': None}, {'10010': ''}),
            ({'id': '10010', 'state': 'inprogress', 'link': 'https://tracker.example/1'},
             {'10010': 'https://tracker.example/1'}),
            ({'id': '10010', 'state': 'fixed'}, {}),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'progress.json'
            for issue, expected in cases:
                with self.subTest(issue=issue):
                    path.write_text(json.dumps({'issues': [issue]}), encoding='utf-8')
                    issues = {}
                    zap_common.load_progress_file(str(path), issues)
                    self.assertEqual(expected, {rule: entry['link'] for rule, entry in issues.items()})
            for issue in ({'id': True, 'state': 'inprogress'}, {'id': -1, 'state': 'inprogress'},
                          {'id': ['10010'], 'state': 'inprogress'}, {'id': '10010', 'state': 'inprogress', 'link': 7},
                          {'state': 'inprogress'}, 'inprogress'):
                with self.subTest(issue=issue), self.assertLogs(level='ERROR') as logs, \
                        self.assertRaises(SystemExit):
                    path.write_text(json.dumps({'issues': [issue]}), encoding='utf-8')
                    zap_common.load_progress_file(str(path), {})
                self.assertIn('[WZ-CONFIG] Failed to load progress file', logs.output[0])

    def test_in_progress_rule_without_a_link_prints_without_a_link_line(self):
        alerts = [{'pluginId': '10010', 'alert': 'Cookie No HttpOnly Flag', 'url': 'https://app.example/'}]
        with patch('builtins.print') as printed:
            zap_common.print_rule(Mock(), 'FAIL', alerts, False, '', {'10010': {'id': '10010', 'state': 'inprogress'}})
        self.assertEqual([call('FAIL-IN_PROGRESS: Cookie No HttpOnly Flag [10010] x 1 ')], printed.call_args_list)


    def test_is_in_scope(self):
        pass


    def test_alert_pages_remain_scoped_to_the_report_target(self):
        base = 'https://app.example'
        urls = [base + '/item/' + str(i) for i in range(5001)]
        history = [base + '.other.example/private', base + ':8443/private', *urls,
                   'https://other.example/private']
        zap = Mock()

        def alerts(*, start, count, baseurl=''):
            page = [url for url in history if url.startswith(baseurl)][start:start + count]
            return [{'pluginId': '1', 'risk': 'Low', 'url': url} for url in page]

        zap.core.alerts.side_effect = alerts
        result = zap_common.zap_get_alerts(zap, base, [], {})
        self.assertEqual(urls, [alert['url'] for alert in result['1']])
        self.assertTrue(all(call.kwargs['baseurl'] == base for call in zap.core.alerts.call_args_list))

    def test_report_url_count_uses_the_target_subtree(self):
        base = 'https://app.example/docs'
        zap = Mock()
        history = [base, base + '/page', base + '?page=1', base + '-private',
                   'https://app.example.other.example/docs']
        zap.core.urls.side_effect = lambda baseurl: [url for url in history if url.startswith(baseurl)]
        self.assertEqual(3, zap_common.zap_target_url_count(zap, base))
        zap.core.urls.assert_called_once_with(baseurl=base)
        self.assertEqual(0, zap_common.zap_target_url_count(zap, 'https://other.example'))

    def test_report_path_normalization_keeps_only_unambiguous_target_history(self):
        origin = 'https://app.example'
        base = origin + '/museum'
        accepted = [
            base, base + '/maps/floor%2Eplan', base + '/maps/../tickets',
            base + '/hall%20A', base + '?q=../other%2Fpage', base + '#/../other',
            # Path parameters on ordinary segments, and a dot segment that stays inside.
            base + '/maps;v=1/floor', base + '/maps/..;jsessionid=1',
        ]
        excluded = [
            base + '/../other', base + '/.%2e/other', base + '/%2E%2e/other',
            base + '/%252e%252E/other', base + '/gallery%2fitem', base + '/gallery%5Citem',
            base + '/gallery%255citem', base + '/gallery\\item', base + '/../other//../museum/item',
            base + '/%25252525252e%25252525252e/other',
            base + '/../other/%252e%252e/museum/item',
            # Servlet containers such as Tomcat and Jetty drop ;parameters before resolving
            # dot segments, so these reach /other.
            base + '/..;/other', base + '/..;jsessionid=1/other', base + '/..%3B/other',
            base + '/maps/..;/..;x/other', base + '/%2e%2e;/other', base + '/..%253b/other',
        ]
        zap = Mock()
        urls = accepted + excluded
        zap.core.urls.return_value = urls
        zap.core.alerts.side_effect = [
            [{'pluginId': '1', 'risk': 'Low', 'url': url} for url in urls], [],
        ]
        self.assertEqual(len(accepted), zap_common.zap_target_url_count(zap, base))
        alerts = zap_common.zap_get_alerts(zap, base, [], {})
        self.assertEqual(accepted, [alert['url'] for alert in alerts['1']])
        for root in (origin, origin + '/'):
            self.assertEqual(len(urls), zap_common.zap_target_url_count(zap, root))


    def test_zap_spider(self):
        """Spider is started and waits until finished."""
        scan_id = 1
        zap = Mock()
        zap.spider.scan.return_value = scan_id
        zap.spider.option_max_duration = "0"
        zap.spider.status.side_effect = ["0", "50", "100"]
        target = "http://target.example.com"

        with patch("time.sleep"):
            zap_common.zap_spider(zap, target)

        zap.spider.scan.assert_called_once_with(target, contextname=None)
        zap.spider.status.assert_called_with(scan_id)
        self.assertEqual(3, zap.spider.status.call_count)

    def test_zap_spider_raises_exception_if_not_started(self):
        """Spider raises exception if not started."""
        zap = Mock()
        zap.spider.scan.return_value = "url_not_in_context"
        target = "http://target.example.com"

        with self.assertRaises(zap_common.ScanNotStartedException):
            zap_common.zap_spider(zap, target)

        zap.spider.scan.assert_called_once_with(target, contextname=None)
        zap.spider.status.assert_not_called()

    def test_zap_ajax_spider(self):
        """AJAX Spider is started and waits until finished."""
        zap = Mock()
        zap.ajaxSpider.scan.return_value = "OK"
        status = PropertyMock(side_effect=Mock(side_effect=["running", "running", "stopped"]))
        type(zap.ajaxSpider).status = status
        number_of_results = PropertyMock(return_value=10)
        type(zap.ajaxSpider).number_of_results = number_of_results
        target = "http://target.example.com"
        max_time = None

        with patch("time.sleep"):
            zap_common.zap_ajax_spider(zap, target, max_time)

        zap.ajaxSpider.scan.assert_called_once_with(target, contextname=None)
        status.assert_called_with()
        self.assertEqual(3, status.call_count)
        number_of_results.assert_called_with()
        self.assertEqual(2, number_of_results.call_count)

    def test_zap_ajax_spider_rejects_unconfirmed_completion(self):
        zap = zapv2.ZAPv2()
        for reply in ({"code": "internal_error", "message": "Status unavailable"},
                      {"status": ""}, {"status": None}):
            # The wrapper reads the Client Spider counters before it starts the scan.
            with self.subTest(reply=reply), patch("time.sleep"), \
                    patch.object(zap, "_request", side_effect=[{"stats": {}}, {"Result": "OK"}, reply]) as request:
                with self.assertRaisesRegex(IOError, "Ajax Spider.*status"):
                    zap_common.zap_ajax_spider(zap, "http://fixture.invalid/", None)
                self.assertEqual(request.call_count, 3)
                self.assertEqual(request.call_args_list[0].args,
                                 (zap.base + "stats/view/stats/", {"keyPrefix": "stats.client.spider"}))

    def test_zap_ajax_spider_raises_exception_if_not_started(self):
        """AJAX Spider raises exception if not started."""
        zap = Mock()
        zap.ajaxSpider.scan.return_value = "url_not_in_context"
        status = PropertyMock()
        type(zap.ajaxSpider).status = status
        target = "http://target.example.com"
        max_time = None

        with self.assertRaises(zap_common.ScanNotStartedException):
            zap_common.zap_ajax_spider(zap, target, max_time)

        zap.ajaxSpider.scan.assert_called_once_with(target, contextname=None)
        status.assert_not_called()

    def test_zap_ajax_spider_with_max_time(self):
        """AJAX Spider is started with specified maximum time."""
        zap = Mock()
        zap.ajaxSpider.scan.return_value = "OK"
        zap.ajaxSpider.set_option_max_duration.return_value = "OK"
        zap.ajaxSpider.status = "stopped"
        target = "http://target.example.com"
        max_time = 10

        with patch("time.sleep"):
            zap_common.zap_ajax_spider(zap, target, max_time)

        zap.ajaxSpider.set_option_max_duration.assert_called_once_with(str(max_time))

    def test_zap_active_scan_is_looked_at_soon_then_every_five_seconds(self):
        zap = Mock()
        zap.ascan.scan.return_value = 1
        # One status read for each look, and one more for the debug line of each look that is not the last.
        zap.ascan.status.side_effect = ["10", "10"] * 6 + ["100"]

        with patch("time.sleep") as sleep:
            zap_common.zap_active_scan(zap, "http://target.example.com", "MyScanPolicy.policy")

        self.assertEqual(sleep.call_args_list, [call(0.5), call(1.0), call(2.0), call(4.0), call(5), call(5), call(5)])

    def test_zap_ajax_spider_is_still_looked_at_every_five_seconds(self):
        # Its status says "stopped" until its thread starts, so it is not asked sooner than before.
        zap = Mock()
        zap.ajaxSpider.scan.return_value = "OK"
        zap.ajaxSpider.set_option_max_duration.return_value = "OK"
        type(zap.ajaxSpider).status = PropertyMock(side_effect=["running", "running", "stopped"])

        with patch("time.sleep") as sleep:
            zap_common.zap_ajax_spider(zap, "http://target.example.com", 0)

        self.assertEqual(sleep.call_args_list, [call(5)] * 3)

    def test_zap_active_scan(self):
        """Active Scan is started and waits until finished."""
        scan_id = 1
        zap = Mock()
        zap.ascan.scan.return_value = scan_id
        zap.ascan.status.side_effect = ["0", "50", "100"]
        target = "http://target.example.com"
        scan_policy_name = "MyScanPolicy.policy"

        with patch("time.sleep"):
            zap_common.zap_active_scan(zap, target, scan_policy_name)

        zap.ascan.scan.assert_called_once_with(target, recurse=True, scanpolicyname=scan_policy_name, contextid=None)
        zap.ascan.status.assert_called_with(scan_id)
        self.assertEqual(3, zap.ascan.status.call_count)

    def test_zap_active_scan_raises_exception_if_not_started(self):
        """Active Scan raises exception if not started."""
        zap = Mock()
        zap.ascan.scan.return_value = "url_not_found"
        target = "http://target.example.com"
        scan_policy_name = "MyScanPolicy.policy"

        with self.assertRaises(zap_common.ScanNotStartedException):
            zap_common.zap_active_scan(zap, target, scan_policy_name)

        zap.ascan.scan.assert_called_once_with(target, recurse=True, scanpolicyname=scan_policy_name, contextid=None)
        zap.ascan.status.assert_not_called()

    def test_zap_wait_for_passive_scan(self):
        for budget in (None, 0, 60):
            with self.subTest(budget=budget):
                zap = Mock()
                queue = PropertyMock(side_effect=["15", 10, "5", "0"])
                type(zap.pscan).records_to_scan = queue
                with patch("time.sleep") as sleep:
                    zap_common.zap_wait_for_passive_scan(zap, budget)
                self.assertEqual(queue.call_count, 4)
                # Soon at first, so that a queue that empties within a second is not waited on for two.
                self.assertEqual(sleep.call_args_list, [call(0.25), call(0.5), call(1.0)])

    def test_zap_wait_for_passive_scan_settles_at_two_seconds(self):
        zap = Mock()
        type(zap.pscan).records_to_scan = PropertyMock(side_effect=["9"] * 6 + ["0"])
        with patch("time.sleep") as sleep:
            zap_common.zap_wait_for_passive_scan(zap)
        self.assertEqual(sleep.call_args_list, [call(0.25), call(0.5), call(1.0), call(2), call(2), call(2)])

    def test_zap_wait_for_passive_scan_until_timeout(self):
        zap = Mock()
        queue = PropertyMock(return_value="10")
        type(zap.pscan).records_to_scan = queue
        elapsed = 0
        def advance(seconds):
            nonlocal elapsed
            elapsed += seconds
            self.assertLessEqual(elapsed, 3)
        with patch("time.monotonic", side_effect=lambda: elapsed), patch("time.sleep", side_effect=advance):
            with self.assertRaisesRegex(TimeoutError, "passive scan"):
                zap_common.zap_wait_for_passive_scan(zap, 3)
        self.assertEqual(elapsed, 3)
        # Read at 0, 0.25, 0.75 and 1.75 seconds; the wait after that is cut to the 1.25 seconds left.
        self.assertEqual(queue.call_count, 4)

    def test_passive_queue_requires_a_nonnegative_integer(self):
        for value in ("-1", -1, "", None, True, 0.0, {"code": "internal_error"}):
            with self.subTest(value=value):
                zap = Mock()
                zap.pscan.records_to_scan = value
                with patch("time.sleep") as sleep, self.assertRaisesRegex(IOError, "queue count"):
                    zap_common.zap_wait_for_passive_scan(zap)
                sleep.assert_not_called()
        for value in (0, "0"):
            with self.subTest(value=value):
                zap = Mock()
                zap.pscan.records_to_scan = value
                with patch("time.sleep") as sleep:
                    zap_common.zap_wait_for_passive_scan(zap, 10)
                sleep.assert_not_called()

    def test_passive_queue_rejects_late_zero(self):
        # A delayed response still consumes elapsed time when the caller owns the OS timer.
        elapsed = 0
        def late_zero():
            nonlocal elapsed
            elapsed = 4
            return "0"
        zap = Mock()
        type(zap.pscan).records_to_scan = PropertyMock(side_effect=late_zero)
        with patch("time.monotonic", side_effect=lambda: elapsed), self.assertRaisesRegex(TimeoutError, "passive scan"):
            zap_common.zap_wait_for_passive_scan(zap, 3)

    @unittest.skipUnless(hasattr(signal, 'setitimer'), 'requires POSIX interval timers')
    def test_passive_queue_read_honors_the_requested_timeout(self):
        def stalled():
            threading.Event().wait(.5)
            raise AssertionError("queue read outlived its timeout")
        zap = Mock()
        type(zap.pscan).records_to_scan = PropertyMock(side_effect=stalled)
        with self.assertRaisesRegex(TimeoutError, "passive scan"):
            zap_common.zap_wait_for_passive_scan(zap, .05)

    def test_zap_import_context(self):
        """Context is imported."""
        context_id = "1"
        zap = Mock()
        zap.context.import_context.return_value = context_id
        context_file = "MyContext.context"
        context_name = "My Context"
        type(zap.context).context_list = PropertyMock(return_value=["Default Context", context_name])
        zap.context.context.side_effect = lambda name: {"name": name, "id": context_id if name == context_name else "0"}

        imported_context_id = zap_common.zap_import_context(zap, context_file)

        zap.context.import_context.assert_called_once_with(context_file)
        self.assertEqual(context_id, imported_context_id)
        self.assertEqual(context_id, zap_common.context_id)
        self.assertEqual(context_name, zap_common.context_name)

    def test_zap_import_context_returns_none_if_not_imported(self):
        """Context not imported returns none."""
        context_id = "does_not_exist"
        zap = Mock()
        zap.context.import_context.return_value = context_id
        context_file = "MyContext.context"

        imported_context_id = zap_common.zap_import_context(zap, context_file)

        zap.context.import_context.assert_called_once_with(context_file)
        self.assertIsNone(imported_context_id)
        self.assertIsNone(zap_common.context_id)
        self.assertIsNone(zap_common.context_name)

    def test_zap_import_context_sets_users(self):
        """Context is imported."""
        context_id = "1"
        zap = Mock()
        zap.context.import_context.return_value = context_id

        context_file = "MyContext.context"
        context_name = "My Context"
        context_users = [{'name': 'user1', 'id': '1'}]
        type(zap.context).context_list = PropertyMock(return_value=["Default Context", context_name])
        zap.context.context.side_effect = lambda name: {"name": name, "id": context_id if name == context_name else "0"}
        zap.users.users_list.return_value = context_users

        imported_context_id = zap_common.zap_import_context(zap, context_file)

        zap.context.import_context.assert_called_once_with(context_file)
        self.assertEqual(context_id, imported_context_id)
        self.assertEqual(context_id, zap_common.context_id)
        self.assertEqual(context_name, zap_common.context_name)
        self.assertEqual(context_users, zap_common.context_users)

    def test_zap_spider_uses_imported_context(self):
        """Spider uses imported context."""
        context_name = "My Context"
        zap_common.context_name = context_name

        zap = Mock()
        scan_id = 1
        zap.spider.scan.return_value = scan_id
        zap.spider.status.side_effect = ["100"]
        target = "http://target.example.com"

        with patch("time.sleep"):
            zap_common.zap_spider(zap, target)

        zap.spider.scan.assert_called_once_with(target, contextname=context_name)

    def test_zap_spider_uses_user(self):
        """Spider uses specified user."""
        context_id = 11
        zap_common.context_id = context_id

        user = "user1"
        user_id = "12"
        zap_common.scan_user = {'name': user, 'id': user_id}

        zap = Mock()
        scan_id = 1
        zap.spider.scan_as_user.return_value = scan_id
        zap.spider.status.side_effect = ["100"]
        target = "http://target.example.com"

        with patch("time.sleep"):
            zap_common.zap_spider(zap, target)

        zap.spider.scan_as_user.assert_called_once_with(context_id, user_id, url=target)

    def test_user_spider_does_not_fall_back_to_context_when_target_is_rejected(self):
        zap_common.context_id = 11
        zap_common.scan_user = {"id": "12", "name": "reviewer"}
        zap = Mock()
        target = "http://outside.example.test/exhibit/"
        # A target outside the chosen context is rejected by the provider. An
        # omitted URL would instead permit seeding from the session's context.
        zap.spider.scan_as_user.side_effect = lambda *args, **params: (
            {"code": "url_not_in_context"} if params.get("url") == target else "1"
        )
        zap.spider.status.return_value = "100"
        with patch("time.sleep"), self.assertRaises(zap_common.ScanNotStartedException):
            zap_common.zap_spider(zap, target)
        zap.spider.scan_as_user.assert_called_once_with(11, "12", url=target)
        zap.spider.status.assert_not_called()

    def test_zap_ajax_spider_uses_imported_context(self):
        """AJAX Spider uses imported context."""
        context_name = "My Context"
        zap_common.context_name = context_name

        zap = Mock()
        zap.ajaxSpider.scan.return_value = "OK"
        type(zap.ajaxSpider).status = PropertyMock(side_effect=Mock(side_effect=["stopped"]))
        target = "http://target.example.com"
        max_time = None

        with patch("time.sleep"):
            zap_common.zap_ajax_spider(zap, target, max_time)

        zap.ajaxSpider.scan.assert_called_once_with(target, contextname=context_name)

    def test_zap_ajax_spider_uses_user(self):
        """AJAX Spider uses specified user."""
        context_name = "My Context"
        zap_common.context_name = context_name

        user_name = "user1"
        user_id = "12"
        zap_common.scan_user = {'name': user_name, 'id': user_id}

        zap = Mock()
        zap.ajaxSpider.scan_as_user.return_value = "OK"
        type(zap.ajaxSpider).status = PropertyMock(side_effect=Mock(side_effect=["stopped"]))
        target = "http://target.example.com"
        max_time = None

        with patch("time.sleep"):
            zap_common.zap_ajax_spider(zap, target, max_time)

        zap.ajaxSpider.scan_as_user.assert_called_once_with(context_name, user_name, target)

    def test_zap_active_scan_uses_imported_context(self):
        """Active Scan uses imported context."""
        context_id = "1"
        zap_common.context_id = context_id

        zap = Mock()
        zap.ascan.scan.return_value = 1
        zap.ascan.status.side_effect = ["100"]
        target = "http://target.example.com"
        scan_policy_name = "MyScanPolicy.policy"

        with patch("time.sleep"):
            zap_common.zap_active_scan(zap, target, scan_policy_name)

        zap.ascan.scan.assert_called_once_with(target, recurse=True, scanpolicyname=scan_policy_name,
                                               contextid=context_id)

    def test_zap_active_scan_uses_user(self):
        """Active Scan uses specified user."""
        context_id = "1"
        zap_common.context_id = context_id

        user_id = "12"
        zap_common.scan_user = {'name': 'user1', 'id': user_id}

        zap = Mock()
        zap.ascan.scan_as_user.return_value = 1
        zap.ascan.status.side_effect = ["100"]
        target = "http://target.example.com"
        scan_policy_name = "MyScanPolicy.policy"

        with patch("time.sleep"):
            zap_common.zap_active_scan(zap, target, scan_policy_name)

        zap.ascan.scan_as_user.assert_called_once_with(target, recurse=True, scanpolicyname=scan_policy_name,
                                               contextid=context_id, userid=user_id)

    def test_zap_tune(self):
        """Tune makes expected API calls."""
        zap = Mock()
        
        zap.pscan.disable_all_tags.return_value = "OK"
        zap.pscan.set_max_alerts_per_rule.return_value = "OK"

        zap_common.zap_tune(zap)

        zap.pscan.disable_all_tags.assert_called_once_with()
        zap.pscan.set_max_alerts_per_rule.assert_called_once_with(10)

    def test_zap_set_scan_user_with_one_user(self):
        """Scan_user is set."""
        context_id = "1"
        zap = Mock()

        user_name = 'user1'
        user = {'name': user_name, 'id': '1'}
        zap_common.context_users = [user]

        zap_common.zap_set_scan_user(zap, user_name)

        self.assertEqual(user, zap_common.scan_user)

    def test_zap_set_scan_user_with_multiple_users(self):
        """Scan_user is set."""
        context_id = "1"
        zap = Mock()

        user_name = 'user2'
        user = {'name': user_name, 'id': '1'}
        zap_common.context_users = [{'name': 'user1', 'id': '1'}, user]

        zap_common.zap_set_scan_user(zap, user_name)

        self.assertEqual(user, zap_common.scan_user)

    def test_zap_set_scan_user_with_no_users(self):
        """Exception is raised."""
        context_id = "1"
        zap = Mock()
        zap_common.context_users = []

        with self.assertRaises(zap_common.UserInputException):
            zap_common.zap_set_scan_user(zap, 'user1')

        self.assertEqual(None, zap_common.scan_user)

    def test_zap_set_scan_user_with_bad_user(self):
        """Exception is raised."""
        context_id = "1"
        zap = Mock()

        user_name = 'user1'
        user = {'name': 'user2', 'id': '1'}
        zap_common.context_users = [user]

        with self.assertRaises(zap_common.UserInputException):
            zap_common.zap_set_scan_user(zap, user_name)

        self.assertEqual(None, zap_common.scan_user)

