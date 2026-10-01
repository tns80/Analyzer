"""TEST_SEAM independent oracle positives/negatives, not REAL_OS evidence."""
import copy
import unittest
from trace_n7_partition_oracle import validate_partition
from trace_n7_observation import ObservationWatchdog


class PartitionTests(unittest.TestCase):
    def setUp(self):
        self.c = [f'p:{p}:123' for p in range(42, 60)]
        self.prefix = self.c[:16]
        self.attempts = self.prefix.copy()
        self.causes = {}
        self.capture = {'snapshotIsFinal': True, 'traceStatus': 'partial',
                        'cleanup': {'cleanupStatus': 'complete'},
                        'targets': [{'processId': p, 'status': 'recorded', 'reasonCodes': []} for p in self.prefix],
                        'excluded': [{'processId': p, 'reasonCode': 'PROCESS_BUDGET'} for p in self.c[16:]],
                        'bindings': [{'processId': p, 'windows': [{'activeUntil': 'actual-close'}]} for p in self.prefix]}

    def check(self):
        return validate_partition(self.capture, self.c, self.prefix, self.attempts, self.causes)

    def test_A_all16_success(self):
        self.assertEqual(self.check()['status'], 'PASS')

    def test_B_some_failed_others_recording(self):
        p = self.prefix[1]
        self.capture['targets'][1].update(status='failed', reasonCodes=['TRACE_TIMEOUT'])
        self.capture['bindings'].pop(1); self.causes[p] = ['TRACE_TIMEOUT']
        self.assertEqual(self.check()['traceStatus'], 'partial')

    def test_C_all_attempted_failed(self):
        self.capture.update(bindings=[], traceStatus='failed')
        self.causes[None] = ['IPC_ERROR']
        for t in self.capture['targets']: t.update(status='failed', reasonCodes=['IPC_ERROR'])
        self.assertEqual(self.check()['traceStatus'], 'failed')

    def test_D_unattempted_prefix_real_causes(self):
        for reason in ['TRACE_CANCELLED', 'TRACE_TIMEOUT', 'BACKEND_UNAVAILABLE']:
            with self.subTest(reason=reason):
                fixture = copy.deepcopy(self.capture)
                fixture['targets'] = fixture['targets'][:4]; fixture['bindings'] = fixture['bindings'][:4]
                fixture['excluded'] = [{'processId': p, 'reasonCode': reason} for p in self.prefix[4:]] + fixture['excluded']
                self.assertEqual(validate_partition(fixture, self.c, self.prefix, self.attempts[:4], {None: [reason]})['status'], 'PASS')

    def test_E_beyond_prefix_only_budget(self):
        for reason in ['TRACE_TIMEOUT', 'BACKEND_UNAVAILABLE', 'TRACE_CANCELLED']:
            self.capture['excluded'][0]['reasonCode'] = reason
            with self.assertRaises(AssertionError): self.check()

    def test_F_unconfirmed_terminal(self):
        self.capture['cleanup']['cleanupStatus'] = 'unconfirmed'
        for t in self.capture['targets']: t.update(status='partial', reasonCodes=['CLEANUP_UNCONFIRMED'])
        self.capture['bindings'][-1]['windows'][0]['activeUntil'] = None
        self.assertEqual(self.check()['cleanupStatus'], 'unconfirmed')
        self.capture['targets'][0]['reasonCodes'] = []; self.capture['targets'][0]['status'] = 'recorded'
        with self.assertRaises(AssertionError): self.check()

    def test_G_wrong_partition_refill_reason_missing_candidate(self):
        for mutation in ['duplicate', 'missing', 'refill', 'wrongreason', 'selected', 'nonterminal', 'wrongprefix']:
            with self.subTest(mutation=mutation):
                self.setUp()
                if mutation == 'duplicate': self.capture['excluded'].append(self.capture['targets'][0])
                if mutation == 'missing': self.capture['excluded'].pop()
                if mutation == 'refill': self.attempts.append(self.c[16])
                if mutation == 'wrongreason': self.capture['targets'][0]['reasonCodes'] = ['ATTACH_DENIED']
                if mutation == 'selected': self.capture['targets'][0]['status'] = 'selected'
                if mutation == 'nonterminal': self.capture['snapshotIsFinal'] = False
                if mutation == 'wrongprefix': self.prefix[-1] = self.c[16]
                with self.assertRaises(AssertionError): self.check()

    def test_observation_drain_is_not_product_timeout(self):
        watch = ObservationWatchdog(0)
        # Actual budget-denied evidence continued delivering initial-window frames
        # when the old total-15s observation deadline killed its owned host.
        watch.observe(10, 1); watch.observe(14.9, 2); watch.observe(15.1, 3)
        self.assertGreaterEqual(15.1, 15)  # old total-time predicate expired
        self.assertFalse(watch.expired(15.1))
        watch.observe(29, 3)  # duplicate cannot revive
        self.assertTrue(watch.expired(30.1))
        self.assertEqual(watch.seconds, 15)


if __name__ == '__main__': unittest.main(verbosity=2)
