"""Independent TR-028 final partition checker. No all-ready/clean-exit gate.

expected_c/prefix come from fixture identities + frozen Observer cycle, never
from final arrays. attempts is the accept-before-ACK ledger, cross-checked with
the private wire by the real driver. causes is the actually observed ledger.
"""


def validate_partition(capture, expected_c, prefix, attempts, causes):
    assert expected_c and len(expected_c) == len(set(expected_c)), 'invalid independent C'
    assert prefix == expected_c[:16], 'wrong frozen prefix'
    assert len(attempts) == len(set(attempts)), 'duplicate attempt'
    assert set(attempts) <= set(prefix), 'refill/outside-prefix attempt'
    assert attempts == [p for p in prefix if p in attempts], 'unstable attempt order'
    assert capture['snapshotIsFinal'] is True, 'non-terminal snapshot'
    assert capture['cleanup']['cleanupStatus'] in ('complete', 'unconfirmed')
    targets, excluded = capture['targets'], capture['excluded']
    tids = [t['processId'] for t in targets]
    eids = [e['processId'] for e in excluded]
    assert len(tids + eids) == len(set(tids + eids)), 'duplicate/overlapping partition'
    assert set(tids + eids) == set(expected_c), 'missing/extra candidate'
    assert len(tids) <= 16 and tids == [p for p in expected_c if p in attempts], 'attempted partition mismatch'
    assert eids == [p for p in expected_c if p not in attempts], 'excluded partition mismatch'
    windows = {p: [] for p in expected_c}
    for b in capture['bindings']:
        assert b['processId'] in tids, 'registration outside attempted targets'
        windows[b['processId']].extend(b['windows'])
    for t in targets:
        p, status, reasons = t['processId'], t['status'], t['reasonCodes']
        assert len(reasons) == len(set(reasons)) and 'PROCESS_BUDGET' not in reasons
        allowed = set(causes.get(p, ())) | set(causes.get(None, ()))
        if capture['cleanup']['cleanupStatus'] == 'unconfirmed' or any(w['activeUntil'] is None for w in windows[p]):
            allowed.add('CLEANUP_UNCONFIRMED')
        assert set(reasons) <= allowed, 'unsubstantiated target reason'
        assert status == ('failed' if not windows[p] else 'partial' if reasons else 'recorded'), 'window/status mismatch or selected residue'
        assert status != 'failed' or reasons, 'failed without actual reason'
        if capture['cleanup']['cleanupStatus'] == 'unconfirmed':
            assert 'CLEANUP_UNCONFIRMED' in reasons, 'unconfirmed cleanup disguised'
    for e in excluded:
        p, reason = e['processId'], e['reasonCode']
        if p not in prefix:
            assert reason == 'PROCESS_BUDGET', 'beyond-prefix reason'
        else:
            assert reason != 'PROCESS_BUDGET', 'budget applied inside prefix'
            assert reason in set(causes.get(p, ())) | set(causes.get(None, ())), 'unsubstantiated exclusion reason'
    recorded = any(windows.values())
    if not recorded:
        assert capture['traceStatus'] == 'failed', 'no window must be failed'
    elif excluded or any(t['status'] != 'recorded' for t in targets):
        assert capture['traceStatus'] == 'partial', 'incomplete session must be partial'
    else:
        assert capture['traceStatus'] in ('complete', 'partial')
    return {'status': 'PASS', 'candidateCount': len(expected_c), 'attemptCount': len(attempts),
            'targetCount': len(targets), 'excludedCount': len(excluded), 'traceStatus': capture['traceStatus'],
            'cleanupStatus': capture['cleanup']['cleanupStatus']}
