import unittest
from unittest.mock import Mock

import zap_common


class TestReportPathOctets(unittest.TestCase):
    base = 'https://museum.example:8443/collection'

    def results(self, records, base=None, ignored=(), exclusions=None):
        target = base or self.base
        zap = Mock()
        zap.core.urls.return_value = [row.get('url') for row in records]
        zap.core.alerts.side_effect = [records, []]
        count = zap_common.zap_target_url_count(zap, target)
        alerts = zap_common.zap_get_alerts(zap, target, ignored, exclusions or {})
        zap.core.urls.assert_called_once_with(baseurl=target)
        self.assertEqual([(target, 0), (target, 5000)],
                         [(c.kwargs['baseurl'], c.kwargs['start']) for c in zap.core.alerts.call_args_list])
        return count, alerts

    def records(self, urls, rule='7'):
        return [{'url': url, 'pluginId': rule, 'risk': 'Low'} for url in urls]

    def test_all_percent_encoded_octets_preserve_the_original_record(self):
        urls = [f'{self.base}/objects/part%{octet:02x}label' for octet in range(256)]
        records = self.records(urls)
        # The two encoded path separators retain their pre-existing exclusion.
        expected = [row for n, row in enumerate(records) if n not in (0x2f, 0x5c)]
        count, alerts = self.results(records)
        self.assertEqual(count, len(expected))
        self.assertEqual(alerts, {'7': expected})

    def test_opaque_target_and_suffix_keep_origin_segment_and_escape_boundaries(self):
        base = self.base + '/caf%E9'
        accepted = [base, base + '/%FE', base + '/mixed%ff%20file', base + '/100%25',
                    base + '/r%C3%A9sum%C3%A9', base + '?relative=%2F%EE', base + '#/%2e%2e/other']
        excluded = [base + 'teria/%FE', base + '/%FF/%2e%2e/%2e%2e/other',
                    base + '/%ff%252fitem', self.base.replace(':8443', ':9443') + '/caf%E9/%FE',
                    self.base.replace('.example', '.example.invalid') + '/caf%E9/%FE']
        count, alerts = self.results(self.records(accepted + excluded), base=base)
        self.assertEqual(count, len(accepted))
        self.assertEqual([row['url'] for row in alerts['7']], accepted)

    def test_malformed_actionable_record_marks_scoped_grading_incomplete_without_private_data(self):
        for suffix in ('/%', '/%A', '/%Q1', '/bad\rline', '/unpaired\ud800'):
            with self.subTest(suffix=ascii(suffix)):
                zap = Mock()
                private = self.base + '/PRIVATE' + suffix + '?token=PRIVATE'
                zap.core.alerts.side_effect = [self.records([private]), []]
                with self.assertRaisesRegex(zap_common.UserInputException, 'incomplete') as error:
                    zap_common.zap_get_alerts(zap, self.base, (), {})
                self.assertNotIn('PRIVATE', str(error.exception))

    def test_unrelated_and_nonactionable_records_do_not_prevent_grading(self):
        bad = self.base + '/PRIVATE/%Q'
        outside = self.records([self.base + '-other/%Q', self.base + '/%2e%2e/other/%Q',
                                'https://other.example/PRIVATE/%Q'])
        ignored = self.records([bad], '8')
        info = [{'url': bad, 'risk': 'Informational', 'pluginId': '9'}]
        accepted = self.records([self.base + '/%F1'])
        count, alerts = self.results(outside + ignored + info + accepted, ignored=['8'])
        self.assertEqual(count, 1)
        self.assertEqual(alerts, {'7': accepted})
