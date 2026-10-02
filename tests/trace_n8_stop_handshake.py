"""TEST_ONLY root-stop milestone consumer; no normalized/backend facts generated."""


class RootStopHandshake:
    def __init__(self):
        self.stop_seen = False
        self.terminal = None
        self.prepared_count = 0
        self.commands = []
        self.late_prepared = 0

    def command(self, text):
        if self.terminal is not None:
            raise AssertionError('control command after terminal')
        assert text == 'prepare' and not self.commands, 'root-before-prepare never sends record or a second prepare'
        self.commands.append(text)

    def observe(self, row):
        kind = row['kind']
        if self.terminal is not None:
            if kind == 'prepared': self.late_prepared += 1
            return 'terminal'
        if kind == 'stopRequested':
            assert row['reason'] == 'parent_exit', 'root-stop reason must stay parent_exit'
            self.stop_seen = True
        elif kind == 'prepared':
            assert self.stop_seen, 'root-before-prepare settlement must follow real parent exit stop'
            self.prepared_count += 1
        elif kind in ('detached', 'terminal'):
            assert self.stop_seen and self.commands == ['prepare'], 'required prepare/parent-exit progression missing'
            self.terminal = kind
            return 'terminal'
        elif kind in ('recording', 'event'):
            raise AssertionError('root-before-prepare must never record')
        return 'pending'

    def report(self):
        return {'stopRequestedParentExit': self.stop_seen, 'preparedCount': self.prepared_count,
                'terminal': self.terminal, 'commands': self.commands, 'latePrepared': self.late_prepared,
                'recordSent': 'record' in self.commands}


def validate_terminal(snapshot, root_pid, controller_exit):
    assert snapshot['snapshotIsFinal'], 'not a terminal snapshot'
    root = next(row for row in snapshot['targets'] + snapshot['excluded'] if row['pid'] == root_pid)
    reasons = root.get('reasonCodes', [root.get('reasonCode')])
    assert 'PROCESS_EXITED' in reasons and 'BACKEND_UNAVAILABLE' not in reasons, 'root cause changed'
    cleanup = snapshot['cleanup']['cleanupStatus']
    assert cleanup in ('complete', 'unconfirmed')
    if cleanup == 'complete':
        assert controller_exit == 0 and snapshot['workerExitCode'] == 0
    else:
        assert snapshot['cleanup']['reasonCode'] == 'CLEANUP_UNCONFIRMED'
        assert controller_exit == 1 and snapshot['driverFailure']['code'] == 'CLEANUP_UNCONFIRMED'
        assert 'workerObservation' in snapshot, 'unconfirmed worker observation missing'
    return {'snapshotIsFinal': True, 'cleanupStatus': cleanup, 'workerExitCode': snapshot['workerExitCode'],
            'rootReason': reasons, 'controllerExitCode': controller_exit}
