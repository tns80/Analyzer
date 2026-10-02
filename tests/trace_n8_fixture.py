"""N8 independent owned-fixture held-handle exit persistence; no target kill."""
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import time
from trace_timezone_oracle import Fixture
from trace_tree_oracle import kernel
from trace_teardown_evidence import observe_exit, error_fact


class HeldFixture(Fixture):
    def __init__(self, binary, oracle):
        self.oracle = Path(oracle)
        self.exit_path = self.oracle.with_name(self.oracle.stem + '-held-exit.json')
        super().__init__(binary, oracle)
        self.handle = w.HANDLE(int(self.process._handle))
        self.exit_record = {'pid': self.process.pid, 'binary': str(binary), 'qAttempts': [],
                            'handleProvenance': 'original Popen handle, never PID-reopened',
                            'finalOwnedTargetState': 'NOT_OBSERVED'}
        times = [w.FILETIME() for _ in range(4)]
        ok = bool(kernel.GetProcessTimes(self.handle, *[c.byref(t) for t in times]))
        self.exit_record['creationQuery'] = {'succeeded': ok, 'nativeError': None if ok else c.get_last_error()}
        self.exit_record['creationTimeTicks'] = str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime) if ok else None
        buffer = c.create_unicode_buffer(32768); length = w.DWORD(len(buffer))
        ok = bool(kernel.QueryFullProcessImageNameW(self.handle, 0, buffer, c.byref(length)))
        self.exit_record['pathQuery'] = {'succeeded': ok, 'path': buffer.value if ok else None,
                                        'nativeError': None if ok else c.get_last_error()}
        self.persist(self.exit_record)

    def persist(self, record):
        self.exit_path.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')

    def command(self, text):
        if text != 'q':
            return super().command(text)
        fact = {'requestedAt': time.time(), 'sent': False, 'error': None}
        self.exit_record['qAttempts'].append(fact)
        try:
            super().command(text); fact['sent'] = True
        except Exception as error:
            fact['error'] = error_fact(error); raise
        finally:
            self.persist(self.exit_record)

    def finish(self):
        try:
            if self.process.poll() is None:
                self.command('q')
        except Exception as error:
            self.exit_record['teardownCommandFailure'] = error_fact(error)
        def query():
            result = kernel.WaitForSingleObject(self.handle, 0)
            wait_error = c.get_last_error() if result == 0xffffffff else None
            code = w.DWORD(); ok = bool(kernel.GetExitCodeProcess(self.handle, c.byref(code)))
            return {'waitResult': result, 'waitError': wait_error, 'exitQuerySucceeded': ok,
                    'exitCode': code.value if ok else None, 'exitQueryError': None if ok else c.get_last_error()}
        def marker():
            rows = [json.loads(line) for line in self.oracle.read_text(encoding='utf-8').splitlines()]
            exit_row = next((row for row in reversed(rows) if row.get('kind') == 'natural_exit'), None)
            return exit_row, exit_row
        observed = observe_exit(self.exit_record, query, marker, self.persist)
        if observed['finalOwnedTargetState'] != 'EXIT_ZERO':
            raise RuntimeError('N8 owned fixture OS exit not confirmed: ' + observed['finalOwnedTargetState'])
        return self.process.wait(timeout=0)
