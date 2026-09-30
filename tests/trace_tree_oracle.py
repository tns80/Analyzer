"""Independent fixed owned-tree controller. No Analyzer-derived expected identities/calls."""
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import subprocess
import time
import uuid

kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];kernel.WaitForSingleObject.restype=wintypes.DWORD
kernel.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)];kernel.GetExitCodeProcess.restype=wintypes.BOOL
kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
kernel.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,wintypes.LPVOID,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE];kernel.CreateFileW.restype=wintypes.HANDLE
kernel.WriteFile.argtypes=[wintypes.HANDLE,wintypes.LPVOID,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.LPVOID];kernel.WriteFile.restype=wintypes.BOOL
kernel.ReadFile.argtypes=kernel.WriteFile.argtypes;kernel.ReadFile.restype=wintypes.BOOL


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
                self.nodes[row['pid']] = row
                handle = kernel.OpenProcess(0x1000 | 0x100000, False, row['pid'])
                if not handle:
                    raise ctypes.WinError(ctypes.get_last_error())
                self.handles[row['pid']] = handle

    def await_count(self, count):
        deadline = time.monotonic() + 8
        while len(self.nodes) < count:
            self.refresh()
            if time.monotonic() > deadline or self.process.poll() is not None:
                raise RuntimeError('owned tree did not become ready')
            time.sleep(.02)

    def command(self, pid, command):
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
            if not kernel.WriteFile(pipe,request,len(request.value),ctypes.byref(written),None) or written.value!=len(request.value):
                raise ctypes.WinError(ctypes.get_last_error())
            response = b''
            while b'\n' not in response:
                buffer=ctypes.create_string_buffer(4096);received=wintypes.DWORD()
                if not kernel.ReadFile(pipe,buffer,len(buffer),ctypes.byref(received),None) or not received.value:
                    raise ctypes.WinError(ctypes.get_last_error())
                response += buffer.raw[:received.value]
                if len(response) > 4096:
                    raise RuntimeError('owned fixture oversized reply')
        finally:
            kernel.CloseHandle(pipe)
        result = json.loads(response.decode('utf-8'))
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
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            rows = [json.loads(s) for s in (self.directory / f'{pid}.jsonl').read_text(encoding='utf-8').splitlines()]
            if rows[-1]['kind'] == 'naturalExit':
                assert rows[-1]['exitCode'] == 0
                assert kernel.WaitForSingleObject(self.handles[pid], 5000) == 0
                code = wintypes.DWORD()
                assert kernel.GetExitCodeProcess(self.handles[pid], ctypes.byref(code)) and code.value == 0
                return rows[-1]
            time.sleep(.02)
        raise RuntimeError('owned fixture failed natural exit')

    def finish(self):
        self.refresh()
        # Descendants first: never consume foreign references or force target termination.
        remaining = set(self.nodes)
        while remaining:
            leaves = [pid for pid in remaining if not any(self.nodes[q]['parentPid'] == pid for q in remaining)]
            if not leaves:
                raise RuntimeError('independent tree cycle')
            for pid in leaves:
                rows = [json.loads(s) for s in (self.directory / f'{pid}.jsonl').read_text(encoding='utf-8').splitlines()]
                if rows[-1]['kind'] != 'naturalExit':
                    self.command(pid, 'q')
                self.wait_exit(pid)
                remaining.remove(pid)
        assert self.process.wait(timeout=5) == 0
        for handle in self.handles.values():
            kernel.CloseHandle(handle)
        self.handles.clear()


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
