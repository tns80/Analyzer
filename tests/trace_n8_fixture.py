"""N8 independent owned-fixture held-handle exit persistence; no target kill."""
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import time
import queue
import subprocess
from trace_timezone_oracle import Fixture
from trace_tree_oracle import kernel
from trace_teardown_evidence import observe_exit, error_fact
from trace_n8_oracle_io import ReaderCapture


class HeldFixture(Fixture):
    def __init__(self, binary, oracle):
        self.oracle = Path(oracle)
        self.exit_path = self.oracle.with_name(self.oracle.stem + '-held-exit.json')
        self.command_path = self.oracle.with_name(self.oracle.stem + '-commands.json')
        self.commands = []; self.unprompted = []
        reader_dir = self.oracle.with_name(self.oracle.stem + '-readers')
        reader_dir.mkdir(parents=True, exist_ok=False)
        self.process = subprocess.Popen([str(binary), str(oracle)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, encoding='utf-8')
        self.capture = ReaderCapture(self.process, reader_dir)
        self.lines = self.capture.messages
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
        command = {'ordinal': len(self.commands)+1, 'command': text, 'sent': False, 'requestedAtNs': time.monotonic_ns(), 'replies': []}
        self.commands.append(command); self.persist_commands()
        if text != 'q':
            try:
                super().command(text); command.update(sent=True, sentAtNs=time.monotonic_ns())
            except Exception as error: command['error'] = error_fact(error); raise
            finally: self.persist_commands()
            return
        fact = {'requestedAt': time.time(), 'sent': False, 'error': None}
        self.exit_record['qAttempts'].append(fact)
        try:
            super().command(text); fact['sent'] = True; command.update(sent=True, sentAtNs=time.monotonic_ns())
        except Exception as error:
            fact['error'] = error_fact(error); command['error'] = error_fact(error); raise
        finally:
            self.persist(self.exit_record)
            self.persist_commands()

    def persist_commands(self):
        self.command_path.write_text(json.dumps({'commands': self.commands, 'unprompted': self.unprompted}, indent=2) + '\n', encoding='utf-8')

    def record_reply(self, value):
        if self.commands:
            self.commands[-1]['replies'].append(value)
            if value.get('kind') in ('complete', 'error', 'natural_exit', 'heartbeat'):
                self.commands[-1]['replyAtNs'] = time.monotonic_ns()
        else: self.unprompted.append(value)
        self.persist_commands()

    def next(self, timeout=10):
        value = self.lines.get(timeout=timeout); self.record_reply(value)
        if value['kind'] in ('error', 'EOF', 'READER_FAILURE'): raise RuntimeError(value)
        return value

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
        self.exit_record['readers'] = self.capture.finish()
        try:
            self.process.stdin.close()
            self.exit_record['stdinClose'] = {'succeeded': True}
        except Exception as error:
            self.exit_record['stdinClose'] = {'succeeded': False, 'error': error_fact(error)}
        self.persist(self.exit_record)
        while True:
            try: self.record_reply(self.lines.get_nowait())
            except queue.Empty: break
        if observed['finalOwnedTargetState'] != 'EXIT_ZERO':
            raise RuntimeError('N8 owned fixture OS exit not confirmed: ' + observed['finalOwnedTargetState'])
        if self.exit_record['readers']['status'] != 'PASS':
            raise RuntimeError('N8 owned fixture reader failure')
        return self.process.wait(timeout=0)
