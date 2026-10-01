"""Independent fixed owned-tree controller. No Analyzer-derived expected identities/calls."""
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import subprocess
import time
import uuid
from trace_teardown_evidence import observe_exit, error_fact

kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];kernel.WaitForSingleObject.restype=wintypes.DWORD
kernel.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)];kernel.GetExitCodeProcess.restype=wintypes.BOOL
kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
kernel.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,wintypes.LPVOID,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE];kernel.CreateFileW.restype=wintypes.HANDLE
kernel.WriteFile.argtypes=[wintypes.HANDLE,wintypes.LPVOID,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.LPVOID];kernel.WriteFile.restype=wintypes.BOOL
kernel.ReadFile.argtypes=kernel.WriteFile.argtypes;kernel.ReadFile.restype=wintypes.BOOL
kernel.PeekNamedPipe.argtypes=[wintypes.HANDLE,wintypes.LPVOID,wintypes.DWORD,wintypes.LPVOID,ctypes.POINTER(wintypes.DWORD),wintypes.LPVOID];kernel.PeekNamedPipe.restype=wintypes.BOOL
kernel.GetProcessTimes.argtypes=[wintypes.HANDLE]+[ctypes.POINTER(wintypes.FILETIME)]*4;kernel.GetProcessTimes.restype=wintypes.BOOL
kernel.QueryFullProcessImageNameW.argtypes=[wintypes.HANDLE,wintypes.DWORD,wintypes.LPWSTR,ctypes.POINTER(wintypes.DWORD)];kernel.QueryFullProcessImageNameW.restype=wintypes.BOOL


class TeardownFailure(RuntimeError):
    def __init__(self, report):
        super().__init__('owned fixture teardown did not confirm every held-handle exit0')
        self.report = report


class Tree:
    def __init__(self, fixture, directory, depth=2, fanout=0):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=False)
        self.run = uuid.uuid4().hex
        (self.directory / 'controller.json').write_text(json.dumps({'run': self.run, 'fixture': str(Path(fixture).resolve())}), encoding='utf-8')
        self.process = subprocess.Popen([str(Path(fixture).resolve()), str(self.directory), self.run,
                                         'holder', str(depth), str(fanout)], creationflags=subprocess.CREATE_NO_WINDOW)
        self.nodes = {}
        self.handles = {}
        self.exit_records = {}
        self.await_count(5 if depth == 2 and fanout == 0 else fanout + 3)
        self.root = next(n for n in self.nodes.values() if n['role'] == 'root')
        self.sibling = next(n for n in self.nodes.values() if n['role'] == 'sibling')
        self.holder = next(n for n in self.nodes.values() if n['role'] == 'holder')
        assert self.holder['pid'] == self.process.pid
        assert self.root['parentPid'] == self.sibling['parentPid'] == self.process.pid

    def refresh(self):
        for p in self.directory.glob('*.jsonl'):
            if int(p.stem) in self.nodes:
                continue
            lines = p.read_text(encoding='utf-8').splitlines()
            if lines:
                try:
                    row = json.loads(lines[0])
                except json.JSONDecodeError:
                    continue
                assert row['kind'] == 'ready' and row['pid'] == int(p.stem)
                handle = kernel.OpenProcess(0x1000 | 0x100000, False, row['pid'])
                if not handle:
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    times = [wintypes.FILETIME() for _ in range(4)]
                    if not kernel.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]): raise ctypes.WinError(ctypes.get_last_error())
                    ticks = str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)
                    buffer = ctypes.create_unicode_buffer(32768); length = wintypes.DWORD(len(buffer))
                    if not kernel.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(length)): raise ctypes.WinError(ctypes.get_last_error())
                    assert ticks == row['creationTimeTicks'] and buffer.value.casefold() == row['path'].casefold(), 'owned held-handle identity mismatch'
                except Exception:
                    kernel.CloseHandle(handle); raise
                self.nodes[row['pid']] = row
                self.handles[row['pid']] = handle
                self.exit_records[row['pid']] = {'identity': dict(row), 'heldHandleIdentityVerified': True,
                    'handleProvenance': 'opened once at fixture ready, retained throughout attach/teardown; never PID-reopened',
                    'qAttempts': [], 'observations': [], 'finalOwnedTargetState': 'NOT_OBSERVED'}
                self.persist_exit(self.exit_records[row['pid']])

    def await_count(self, count):
        deadline = time.monotonic() + 8
        while len(self.nodes) < count:
            self.refresh()
            if time.monotonic() > deadline or self.process.poll() is not None:
                raise RuntimeError('owned tree did not become ready')
            time.sleep(.02)

    def command(self, pid, command):
        q = None
        if command == 'q':
            q = {'requestedAt': time.time(), 'sent': False, 'bytesWritten': 0, 'result': None, 'error': None}
            self.exit_records[pid]['qAttempts'].append(q); self.persist_exit(self.exit_records[pid])
        try:
            result = self._command(pid, command, q)
            if q is not None: q['result'] = result
            return result
        except Exception as error:
            if q is not None: q['error'] = error_fact(error)
            raise
        finally:
            if q is not None: self.persist_exit(self.exit_records[pid])

    def _command(self, pid, command, q):
        assert pid in self.nodes and (command in ('h', 'q', 'spawn') or command in ('g 1', 'g 7'))
        name = rf'\\.\pipe\analyzer-n7-{self.run}-{pid}'
        deadline = time.monotonic() + 3
        while True:
            pipe = kernel.CreateFileW(name, 0xc0000000, 0, None, 3, 0, None)
            if pipe != ctypes.c_void_p(-1).value:
                break
            error = ctypes.get_last_error()
            if error not in (2, 231) or time.monotonic() >= deadline:
                raise ctypes.WinError(error)
            time.sleep(.01)
        try:
            request=ctypes.create_string_buffer((command+'\n').encode('ascii'));written=wintypes.DWORD()
            succeeded = bool(kernel.WriteFile(pipe,request,len(request.value),ctypes.byref(written),None))
            write_error = None if succeeded else ctypes.get_last_error()
            if q is not None:
                q.update(sent=succeeded and written.value==len(request.value), bytesWritten=written.value, writeSucceeded=succeeded, writeWin32Error=write_error)
                self.persist_exit(self.exit_records[pid])
            if not succeeded or written.value!=len(request.value):
                raise ctypes.WinError(write_error or 0)
            response = b''
            response_deadline = time.monotonic() + 3
            while b'\n' not in response:
                available = wintypes.DWORD()
                if not kernel.PeekNamedPipe(pipe,None,0,None,ctypes.byref(available),None): raise ctypes.WinError(ctypes.get_last_error())
                if not available.value:
                    if time.monotonic() >= response_deadline: raise TimeoutError('owned fixture reply timeout (3s)')
                    time.sleep(.01); continue
                buffer=ctypes.create_string_buffer(4096);received=wintypes.DWORD()
                if not kernel.ReadFile(pipe,buffer,min(len(buffer),available.value),ctypes.byref(received),None) or not received.value:
                    raise ctypes.WinError(ctypes.get_last_error())
                response += buffer.raw[:received.value]
                if len(response) > 4096:
                    raise RuntimeError('owned fixture oversized reply')
        finally:
            kernel.CloseHandle(pipe)
        result = json.loads(response.decode('utf-8'))
        if q is not None:
            q['result'] = result; self.persist_exit(self.exit_records[pid])
        assert result['pid'] == pid
        return result

    def spawn_late(self):
        expected = len(self.nodes) + 1
        response = self.command(self.root['pid'], 'spawn')
        self.await_count(expected)
        late = self.nodes[response['childPid']]
        assert late['role'] == 'late' and late['parentPid'] == self.root['pid']
        return late

    def descendants(self):
        selected = {self.root['pid']}
        changed = True
        while changed:
            changed = False
            for n in self.nodes.values():
                if n['pid'] not in selected and n['parentPid'] in selected:
                    parent = self.nodes[n['parentPid']]
                    assert int(parent['creationTimeTicks']) <= int(n['creationTimeTicks'])
                    selected.add(n['pid']); changed = True
        return selected

    def wait_exit(self, pid):
        record = observe_exit(self.exit_records[pid], lambda: self.query_exit(pid), lambda: self.exit_markers(pid), self.persist_exit)
        if record['firstFinalState'] != 'EXIT_ZERO': raise TeardownFailure({'status': 'FAIL', 'targets': [record]})
        return record

    def exit_markers(self, pid):
        rows = []
        for line in (self.directory / f'{pid}.jsonl').read_text(encoding='utf-8').splitlines():
            try: rows.append(json.loads(line))
            except json.JSONDecodeError: continue  # concurrent incomplete tail, not a fabricated marker
        return (next((r for r in reversed(rows) if r['kind']=='naturalExit'),None),
                next((r for r in reversed(rows) if r['kind']=='exit'),None))

    def query_exit(self, pid):
        wait = kernel.WaitForSingleObject(self.handles[pid],0)
        wait_error = ctypes.get_last_error() if wait == 0xffffffff else None
        code = wintypes.DWORD(); succeeded = bool(kernel.GetExitCodeProcess(self.handles[pid],ctypes.byref(code)))
        error = None if succeeded else ctypes.get_last_error()
        return {'waitResult': wait, 'waitError': wait_error, 'exitQuerySucceeded': succeeded,
                'exitCode': code.value if succeeded else None, 'exitQueryError': error}

    def persist_exit(self, record):
        (self.directory / f"exit-{record['identity']['pid']}.json").write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8',newline='\n')

    def finish(self):
        failures = []; command_errors = []
        try: self.refresh()
        except Exception as error: failures.append(error_fact(error))
        # Descendants first: never consume foreign references or force target termination.
        remaining = set(self.nodes)
        while remaining:
            leaves = [pid for pid in remaining if not any(self.nodes[q]['parentPid'] == pid for q in remaining)]
            if not leaves:
                failures.append({'type':'RuntimeError','message':'independent tree cycle'}); break
            for pid in leaves:
                record = self.exit_records[pid]
                try:
                    observed = self.query_exit(pid)
                    # Never send q to a signaled handle or repeat a previously sent q.
                    if observed['waitResult'] == 258 and not any(q['sent'] for q in record['qAttempts']):
                        try: self.command(pid,'q')
                        except Exception as error: command_errors.append({'pid':pid,'phase':'q','error':error_fact(error)})
                    self.wait_exit(pid)
                except Exception as error: failures.append({'pid':pid,'phase':'exit-observation','error':error_fact(error)})
                remaining.remove(pid)
        report = {'status': 'PASS' if not failures and all(r.get('firstFinalState')=='EXIT_ZERO' for r in self.exit_records.values()) else 'FAIL',
                  'failures': failures, 'commandErrors': command_errors, 'targets': list(self.exit_records.values()), 'targetKill': False}
        (self.directory/'teardown.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8',newline='\n')
        for handle in self.handles.values():
            kernel.CloseHandle(handle)
        self.handles.clear()
        if report['status'] != 'PASS': raise TeardownFailure(report)
        return report


def standalone(fixture, directory):
    tree = Tree(fixture, directory)
    try:
        for pid in tree.nodes:
            before = tree.command(pid, 'h')
            call = tree.command(pid, 'g 1')
            assert call['actualCalls'] == call['totalCalls'] == 1 and call['lastError'] == 0x5a123456 and call['year'] >= 2020
            time.sleep(.03)
            assert tree.command(pid, 'h')['value'] > before['value']
        initial = tree.descendants()
        assert len(initial) == 3 and tree.sibling['pid'] not in initial and tree.holder['pid'] not in initial
        late = tree.spawn_late()
        assert late['pid'] not in initial and len(tree.descendants()) == 4
        assert tree.command(late['pid'], 'g 7')['actualCalls'] == 7
    finally:
        tree.finish()
    return {'status': 'PASS', 'kind': 'INDEPENDENT_UNATTACHED_OWNED_TREE_ORACLE', 'nodes': list(tree.nodes.values()), 'naturalExit': 0}


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('fixture', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    result = standalone(args.fixture, args.output)
    (args.output / 'standalone.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('independent tree oracle PASS', len(result['nodes']))
