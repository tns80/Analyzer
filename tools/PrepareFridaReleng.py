"""Reproducible build-only corrections to the pinned Frida releng checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

REVISION = "963fe3826f861a7d844d235957f2f13738e3a73b"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    def git(*options):
        return subprocess.check_output(["git", "-C", str(args.source), *options])
    if git("rev-parse", "HEAD").decode().strip() != REVISION:
        raise ValueError("Wrong releng revision")
    changes = []
    for name in ["winenv.py", "devkit.py"]:
        original = git("show", "HEAD:" + name)
        text = original.decode()
        if name == "winenv.py":
            for variable, expression in {
                "cached_msvs_dir": 'Path(os.environ["ANALYZER_VS_DIR"])',
                "cached_msvc_dir": 'Path(os.environ["ANALYZER_MSVC_DIR"])',
                "cached_winsdk": '(Path(os.environ["ANALYZER_SDK_DIR"]), os.environ["ANALYZER_SDK_VERSION"])',
            }.items():
                anchor = variable + " = None"
                if text.count(anchor) != 1:
                    raise ValueError("Unexpected toolchain anchor")
                text = text.replace(anchor, variable + " = " + expression)
            comment = ('# Analyzer build-only lock: inherit these exact inputs into compat sub-builds.\n'
                       '# Refuse missing pins rather than silently choosing another installed toolchain.\n')
            text = text.replace('cached_msvs_dir = Path', comment + 'cached_msvs_dir = Path', 1)
        else:
            anchor = 'header_files = [Path(h) for h in header_files if bool(re.match("^" + frida_root_slashed, h, re.I))]'
            if text.count(anchor) != 1:
                raise ValueError("Unexpected devkit header filter")
            text = text.replace(anchor,
                '# The generated umbrella header may live in an external build directory.\n'
                '            header_files = [Path(h) for h in header_files\n'
                '                            if Path(h).resolve().is_relative_to(REPO_ROOT.resolve())\n'
                '                            or Path(h).resolve() == umbrella_header_path.resolve()]\n'
                '            if not header_files or header_files[0].resolve() != umbrella_header_path.resolve():\n'
                '                raise ValueError("Generated umbrella header missing from preprocessor output")')
        changed = text.encode()
        current = (args.source / name).read_bytes().replace(b"\r\n", b"\n")
        if current not in (original, changed):
            raise ValueError(f"Unexplained releng edit: {name}")
        changes.append((name, original, changed))
    for name, original, changed in changes:
        (args.source / name).write_bytes(changed)
    patch = git("diff", "--binary", "--", "winenv.py", "devkit.py")
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "releng-build.patch").write_bytes(patch)
    result = {"commit": REVISION, "patchSha256": hashlib.sha256(patch).hexdigest(),
              "files": [{"path": n, "upstreamSha256": hashlib.sha256(o).hexdigest(),
                         "patchedSha256": hashlib.sha256(c).hexdigest()} for n, o, c in changes]}
    (args.output / "releng-patch.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
