"""分数归因核对，包括多步骤告警和仅通过前驱触发的满分。"""
import unittest

from fox_experiment import collapse
from fox_score_audit import report, score
from nodoze import Event, History


class AuditTests(unittest.TestCase):
    def test_unknown_predecessor_still_sets_path_maximum(self):
        a, b, c, d = ('IP[' + i + ']' for i in '1234')
        hist = History([Event('h1', 1, b, c, 'request'),
                        Event('h2', 2, d, b, 'incoming')], 1)
        graph, groups = collapse([Event('1', 1, a, b, 'incoming'),
                                  Event('2', 2, b, c, 'request')])
        result = report(score(graph, groups, hist), {1:'named', 2:'-'})['unnamed']
        self.assertEqual(result['causes']['center_seen_zero_weight'], 1)
        self.assertEqual(result['causes']['center_unseen'], 0)
        self.assertEqual(result['causes']['any_path_unseen'], 1)
        self.assertEqual(result['modes']['single_no_ip_stability']['excluded'], 1)
        self.assertEqual(result['modes']['path_no_ip_stability']['full'], 1)

    def test_multi_step_alert_counted_once(self):
        hist = History([Event('h', 1, 'U', 'P', 'mail')], 1)
        graph, groups = collapse([Event('1/a', 3, 'U', 'P', 'mail'),
                                  Event('1/b', 3, 'IP[3]', 'P', 'mail')])
        result = report(score(graph, groups, hist), {1:'named'})['all']
        self.assertEqual(result['n'], 1)
        self.assertEqual(result['causes']['center_unseen'], 1)
        self.assertEqual(result['causes']['center_seen_zero_weight'], 0)
        self.assertEqual(result['modes']['path']['full'], 1)
