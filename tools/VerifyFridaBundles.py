"""Verify extracted build dependencies against locked archives, without extraction."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile


def hash_stream(stream):
    value = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        value.update(chunk)
    return value.hexdigest()


evidence = Path(sys.argv[1]).resolve()
records = []
for bundle in json.loads((evidence / "bundle-lock.json").read_text(encoding="utf-8-sig")):
    archive = Path(bundle["Path"])
    with archive.open("rb") as stream:
        if hash_stream(stream) != bundle["Sha256"]:
            raise ValueError(f"Archive drift: {archive}")
    extracted = archive.with_name(archive.name.removesuffix(".tar.xz"))
    count = 0
    with tarfile.open(archive, "r:xz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            template = member.name.endswith('.frida.in')
            relative = member.name.removesuffix('.frida.in') if template else member.name
            actual = (extracted / relative).resolve()
            if not actual.is_relative_to(extracted.resolve()):
                raise ValueError("Archive path outside dependency directory")
            if template:
                # Exact upstream releng/deps.py relocation step; universal
                # newlines account for read_text/write_text on Windows.
                with tar.extractfile(member) as stream:
                    text = stream.read().decode('utf-8').replace('\r\n', '\n').replace('\r', '\n')
                expected = text.replace('@FRIDA_TOOLROOT@', extracted.as_posix())
                current = actual.read_text(encoding='utf-8')
            else:
                with tar.extractfile(member) as stream:
                    expected = hash_stream(stream)
                with actual.open("rb") as stream:
                    current = hash_stream(stream)
            if current != expected:
                raise ValueError(f"Extracted dependency drift: {actual}")
            count += 1
    records.append({"archive": str(archive), "sha256": bundle["Sha256"],
                    "extracted": str(extracted), "verifiedRegularFiles": count, "status": "PASS"})
    print(f"{archive.name}: {count} files PASS", flush=True)
(evidence / "extracted-bundle-validation.json").write_text(json.dumps(records, indent=2) + "\n")
