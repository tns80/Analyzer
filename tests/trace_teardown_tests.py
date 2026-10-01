"""Focused A–E held-handle/persistence TEST_SEAM, no target launch/attach."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from trace_teardown_evidence import observe_exit, persist_final_result


class Clock:
    at = 0
    def now(self): return self.at
    def sleep(self, seconds): self.at += max(seconds, .001)


class TeardownTests(unittest.TestCase):
    def run_case(self, wait, exit_code, marker=None, query_succeeded=True, query_error=None):
        record = {'identity': {'pid': 42, 'creationTimeTicks': '123', 'path': 'owned.exe', 'architecture': 'x64'},
                  'heldHandleIdentityVerified': True, 'qAttempts': [{'sent': True, 'result': {'kind': 'exit', 'pid': 42, 'exitCode': 0}}]}
        clock = Clock(); saved = []
        query = lambda: {'waitResult': wait, 'waitError': 6 if wait == 0xffffffff else None,
                         'exitQuerySucceeded': query_succeeded, 'exitCode': exit_code, 'exitQueryError': query_error}
        persist = lambda r: saved.append(json.loads(json.dumps(r)))
        result = observe_exit(record, query, lambda: (marker, {'kind':'exit','pid':42,'exitCode':0}), persist, clock.now, clock.sleep)
        self.assertEqual(saved[-1], result)
        self.assertEqual(result['identity']['creationTimeTicks'], '123')
        self.assertTrue(result['qAttempts'][0]['sent'])
        return result

    def test_A_marker_present_OS_exit0(self):
        r = self.run_case(0, 0, {'kind':'naturalExit','pid':42,'exitCode':0})
        self.assertEqual(r['firstFinalState'], 'EXIT_ZERO'); self.assertTrue(r['markerPresent']); self.assertFalse(r['timedOut'])

    def test_B_marker_absent_held_handle_exit0(self):
        r = self.run_case(0, 0)
        self.assertFalse(r['markerPresent']); self.assertEqual(r['firstFinalState'], 'EXIT_ZERO')
        self.assertEqual(r['observations'][0]['exitCode'], 0); self.assertEqual(r['observations'][0]['waitResult'], 0)

    def test_C_marker_absent_active_timeout(self):
        r = self.run_case(258, 259)
        self.assertEqual(r['firstFinalState'], 'ACTIVE_TIMEOUT'); self.assertTrue(r['timedOut'])
        self.assertGreaterEqual(r['observations'][-1]['elapsedSeconds'], 12)

    def test_D_marker_absent_nonzero_exit(self):
        r = self.run_case(0, 0xc0000005)
        self.assertEqual(r['firstFinalState'], 'EXIT_NONZERO'); self.assertEqual(r['observations'][0]['exitCode'], 0xc0000005)

    def test_E_assertion_and_teardown_errors_both_persist(self):
        original = {'status': 'FAIL', 'assertionFailure': {'type':'AssertionError','message':'original assertion'}}
        class Failure(RuntimeError):
            report = {'status': 'FAIL', 'targets': [{'identity': {'pid':42}, 'finalOwnedTargetState':'ACTIVE_TIMEOUT'}]}
        def finish(): raise Failure('independent teardown timeout')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'result.json'; persist_final_result(original, finish, path)
            stored = json.loads(path.read_text()); self.assertEqual(stored['assertionFailure']['message'], 'original assertion')
            self.assertEqual(stored['teardownFailure']['message'], 'independent teardown timeout')
            self.assertEqual(stored['teardown']['targets'][0]['finalOwnedTargetState'], 'ACTIVE_TIMEOUT')

    def test_F_Win32_errors_remain_unknown(self):
        r = self.run_case(0xffffffff, None, query_succeeded=False, query_error=6)
        self.assertEqual(r['firstFinalState'], 'UNKNOWN'); self.assertEqual(r['observations'][-1]['waitError'], 6)
        self.assertEqual(r['observations'][-1]['exitQueryError'], 6); self.assertIsNone(r['observations'][-1]['exitCode'])

    def test_G_late_exit_does_not_erase_timeout(self):
        r = self.run_case(258, 259)
        clock = Clock(); clock.at = 20
        observe_exit(r, lambda:{'waitResult':0,'waitError':None,'exitQuerySucceeded':True,'exitCode':0,'exitQueryError':None}, lambda:(None,None), lambda r:None, clock.now, clock.sleep)
        self.assertEqual(r['firstFinalState'], 'ACTIVE_TIMEOUT'); self.assertTrue(r['timedOut'])

    def test_H_actual_finish_retains_all_targets_after_one_failure(self):
        from trace_tree_oracle import Tree, TeardownFailure
        with tempfile.TemporaryDirectory() as directory:
            tree = Tree.__new__(Tree); tree.directory = Path(directory)
            tree.nodes = {p:{'pid':p,'parentPid':0} for p in (42,43)}
            tree.handles = {42:'held42',43:'held43'}
            tree.exit_records = {p:{'identity':dict(tree.nodes[p]),'heldHandleIdentityVerified':True,'qAttempts':[],'observations':[]} for p in tree.nodes}
            tree.refresh = lambda:None
            tree.query_exit = lambda p:{'waitResult':0,'waitError':None,'exitQuerySucceeded':True,'exitCode':7 if p==42 else 0,'exitQueryError':None}
            tree.exit_markers = lambda p:(None,None)
            with patch('trace_tree_oracle.kernel.CloseHandle') as close:
                with self.assertRaises(TeardownFailure) as failure: tree.finish()
                self.assertEqual(close.call_count,2)
            report = failure.exception.report
            self.assertEqual(len(report['targets']),2); self.assertFalse(report['targetKill'])
            self.assertEqual({r['firstFinalState'] for r in report['targets']},{'EXIT_ZERO','EXIT_NONZERO'})
            self.assertTrue((tree.directory/'exit-42.json').exists()); self.assertTrue((tree.directory/'exit-43.json').exists())


if __name__ == '__main__': unittest.main(verbosity=2)
