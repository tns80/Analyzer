"""TEST_ONLY reader/workload evidence; no backend/model or synthetic trace facts."""
from collections import Counter
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import queue
import threading
import time
from trace_tree_oracle import kernel
from trace_teardown_evidence import error_fact


def held_process_fact(process):
    handle = w.HANDLE(int(process._handle))
    wait = kernel.WaitForSingleObject(handle, 0)
    wait_error = c.get_last_error() if wait == 0xffffffff else None
    code = w.DWORD(); ok = bool(kernel.GetExitCodeProcess(handle, c.byref(code)))
    fact = {'pid': process.pid, 'handleProvenance': 'original Popen handle; never PID reopened',
            'waitResult': wait, 'waitError': wait_error, 'exitQuerySucceeded': ok,
            'exitCode': code.value if ok else None, 'exitQueryError': None if ok else c.get_last_error()}
    times = [w.FILETIME() for _ in range(4)]
    got = bool(kernel.GetProcessTimes(handle, *[c.byref(t) for t in times]))
    fact['creationTimeTicks'] = str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime) if got else None
    fact['creationQueryError'] = None if got else c.get_last_error()
    fact['state'] = ('EXIT_ZERO' if code.value == 0 else 'EXIT_NONZERO') if wait == 0 and ok else 'STILL_ACTIVE' if wait == 258 and ok and code.value == 259 else 'UNKNOWN'
    return fact


class ReaderCapture:
    """Own log handles through actual reader EOF and join, including exceptions."""
    def __init__(self, process, directory):
        self.process = process; self.directory = Path(directory)
        self.messages = queue.Queue(); self.records = {}; self.threads = {}; self.logs = {}
        for name, stream in [('stdout', process.stdout), ('stderr', process.stderr)]:
            self.logs[name] = (self.directory / ('host.' + name + '.log')).open('wb')
            self.records[name] = {'eof': False, 'joined': False, 'logClosed': False, 'exceptions': [], 'lines': 0}
            thread = threading.Thread(target=self.read, args=(name, stream), daemon=True)
            self.threads[name] = thread; thread.start()

    def read(self, name, stream):
        record = self.records[name]
        try:
            raw = getattr(stream, 'buffer', stream)
            for line in iter(raw.readline, b''):
                self.logs[name].write(line); self.logs[name].flush(); record['lines'] += 1
                if name == 'stdout':
                    try: self.messages.put(json.loads(line.decode('utf-8')))
                    except Exception as error:
                        record['exceptions'].append(error_fact(error))
                        self.messages.put({'kind': 'READER_FAILURE', 'readerError': error_fact(error)})
            record.update(eof=True, eofAtNs=time.monotonic_ns())
        except Exception as error:
            record['exceptions'].append(error_fact(error))
            self.messages.put({'kind': 'READER_FAILURE', 'readerError': error_fact(error)})
        finally:
            record['readerEndedAtNs'] = time.monotonic_ns()
            if name == 'stdout': self.messages.put({'kind': 'EOF'})

    def finish(self):
        for name, thread in self.threads.items():
            thread.join(timeout=5)
            record = self.records[name]; record.update(joined=not thread.is_alive(), joinObservedAtNs=time.monotonic_ns())
            if record['joined'] and record['eof']:
                self.logs[name].close(); record.update(logClosed=True, logClosedAtNs=time.monotonic_ns())
        report = {'readers': self.records,
                  'status': 'PASS' if all(r['joined'] and r['eof'] and r['logClosed'] and not r['exceptions'] for r in self.records.values()) else 'FAIL'}
        (self.directory / 'reader-result.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        return report


def localtime_workload(fixture, commands):
    """Count actual successful replies and completion, never Analyzer events."""
    records = []; total = 0
    for text in commands:
        words = text.split(); assert words[:2] == ['call', 'GetLocalTime']
        per_thread, threads = int(words[2]), int(words[3])
        assert per_thread in (1, 5, 7) and threads in (1, 4) and words[4] in ('null', 'explicit')
        record = {'command': text, 'ordinal': len(records)+1, 'startedAtNs': time.monotonic_ns(), 'calls': []}
        fixture.command(text)
        while True:
            row = fixture.next()
            if row['kind'] == 'complete':
                record['completion'] = row; break
            assert row['kind'] == 'call' and row['api'] == 'GetLocalTime'
            assert row['clockBoundsValid'] and row['return'] is None and isinstance(row['output'], str)
            assert row['lastError'] == 0x5a123456 and row['errno'] == 0x1234
            record['calls'].append(row)
        tids = Counter(row['tid'] for row in record['calls'])
        assert len(tids) == threads and all(n == per_thread for n in tids.values())
        assert len(record['calls']) == record['completion']['actualCalls'] == per_thread * threads
        record.update(completedAtNs=time.monotonic_ns(), actualCalls=record['completion']['actualCalls'], actualThreads=len(tids))
        records.append(record); total += record['completion']['actualCalls']
    return {'commands': records, 'actualCalls': total, 'countSource': 'independent fixture successful call rows and completions',
            'elapsedNs': records[-1]['completedAtNs']-records[0]['startedAtNs'], 'ordered': True}
