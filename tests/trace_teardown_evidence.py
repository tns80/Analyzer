"""Private independent fixture teardown evidence; no product/normalized notices."""
import json
import time
import traceback


def error_fact(error):
    return {'type': type(error).__name__, 'message': str(error),
            'win32Error': getattr(error, 'winerror', None)}


def observe_exit(record, query, read_marker, persist, clock=time.monotonic, sleep=time.sleep):
    """Use the original held handle throughout the unchanged 12s observation.

    The marker is independent supplemental evidence. Absence cannot suppress
    Wait/GetExitCodeProcess, and cannot manufacture exit0. Signaled+OS exit0
    suffices even if the fixture failed to flush its final marker.
    """
    start = record.setdefault('observationStartedMonotonic', clock()); deadline = start + 12
    record.setdefault('observations', [])
    record['observationWindowSeconds'] = 12
    while True:
        at = clock()
        try:
            marker, reply = read_marker()
            record['naturalExitMarker'] = marker
            record['markerPresent'] = marker is not None
            record['fixtureExitLogReply'] = reply
        except Exception as error:
            record['markerReadError'] = error_fact(error)
            record.setdefault('markerPresent', False)
        try:
            observation = query()
        except Exception as error:
            observation = {'waitResult': None, 'waitError': None,
                           'exitQuerySucceeded': False, 'exitCode': None,
                           'exitQueryError': getattr(error, 'winerror', None), 'queryException': error_fact(error)}
        observation['elapsedSeconds'] = max(0, at - start)
        record['observations'].append(observation)
        state = None
        if observation['waitResult'] == 0 and observation['exitQuerySucceeded']:
            state = 'EXIT_ZERO' if observation['exitCode'] == 0 else 'EXIT_NONZERO'
        elif at >= deadline:
            state = 'ACTIVE_TIMEOUT' if observation['waitResult'] == 258 and observation['exitQuerySucceeded'] and observation['exitCode'] == 259 else 'UNKNOWN'
        if state is not None:
            record.setdefault('firstFinalState', state)
            record.update(finalOwnedTargetState=state, timedOut=record.get('timedOut',False) or (at >= deadline and state in ('ACTIVE_TIMEOUT', 'UNKNOWN')))
            marker = record.get('naturalExitMarker')
            if state == 'EXIT_ZERO' and marker is not None and marker.get('exitCode') != 0:
                record['finalOwnedTargetState'] = 'ORACLE_CONFLICT'
            persist(record)
            return record
        persist(record)
        sleep(min(.02, max(0, deadline - clock())))


def persist_final_result(result, finish, path):
    """Teardown error never replaces the original assertion or blocks result write."""
    try:
        report = finish()
        result['teardown'] = report
        if report['status'] != 'PASS': result['status'] = 'FAIL'
    except Exception as error:
        result['status'] = 'FAIL'
        result['teardownFailure'] = error_fact(error)
        result['teardownTraceback'] = traceback.format_exc()
        if hasattr(error, 'report'): result['teardown'] = error.report
    finally:
        path.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8', newline='\n')
    return result
