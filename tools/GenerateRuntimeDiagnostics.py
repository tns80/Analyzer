"""Generate only the TEST_ONLY diagnostic translation of unchanged runtime.cpp."""
from pathlib import Path
import argparse


def generate(source: Path, output: Path):
    original = source.read_bytes()
    anchor = b' for(unsigned attempt=0;attempt<3;++attempt){'
    if original.count(anchor) != 1:
        raise RuntimeError('Diagnostic retry anchor changed; review required')
    prefix = b'''#include "runtime_unit_diagnostics.h"
#define CreateToolhelp32Snapshot runtime_unit_diag::createSnapshot
#define Process32FirstW runtime_unit_diag::processFirst
#define Process32NextW runtime_unit_diag::processNext
#define Module32FirstW runtime_unit_diag::moduleFirst
#define Module32NextW runtime_unit_diag::moduleNext
'''
    generated = prefix + original.replace(
        anchor, anchor + b'\n  runtime_unit_diag::retry(p.pid,index,attempt);')
    if not output.exists() or output.read_bytes() != generated:
        output.write_bytes(generated)
    if source.read_bytes() != original:
        raise RuntimeError('Product runtime source changed during generation')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    generate(args.source, args.output)
