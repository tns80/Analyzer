"""Collect upstream notice files at the exact releng dependency commits.

This is a notice inventory, not an assertion that redistribution review is complete.
Never executes downloaded files. Existing bytes must match; no silent overwrite.
"""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import tomllib
import urllib.request


def get(url):
    request = urllib.request.Request(url, headers={"User-Agent": "Analyzer-N3A-notice-audit"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() != data:
        raise RuntimeError(f"Existing notice differs: {path}")
    path.write_bytes(data)


def collect(item, output):
    name, dependency = item
    repo = dependency["url"].removesuffix(".git").removeprefix("https://github.com/")
    revision = dependency["version"]
    result = {"dependency": name, "repository": repo, "commit": revision, "files": []}
    try:
        tree = json.loads(get(f"https://api.github.com/repos/{repo}/git/trees/{revision}?recursive=1"))
        if tree.get("truncated"):
            raise RuntimeError("Truncated upstream tree")
        candidates = [entry for entry in tree["tree"] if entry["type"] == "blob"
                      and (re.match(r"^(COPYING|COPYRIGHT|LICENSE|LICENCE|NOTICE)([.\-_]|$)",
                                    Path(entry["path"]).name, re.I)
                           or any(part.lower() == "licenses" for part in Path(entry["path"]).parts))]
        # SQLite embeds its public-domain dedication at the head of sqlite3.h.
        if name == "sqlite":
            candidates += [entry for entry in tree["tree"] if entry["path"] in ("README.md", "sqlite3.h")]
        for entry in candidates:
            url = f"https://raw.githubusercontent.com/{repo}/{revision}/{entry['path']}"
            content = get(url)
            put(output / name / entry["path"], content)
            result["files"].append({"path": entry["path"], "url": url,
                                    "sha256": hashlib.sha256(content).hexdigest(),
                                    "upstreamBlob": entry["sha"]})
        result["status"] = "COLLECTED_REVIEW_PENDING" if candidates else "NO_NOTICE_FILE_FOUND"
    except Exception as error:
        result["status"] = "INCOMPLETE"
        result["error"] = str(error)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--only", nargs="+")
    args = parser.parse_args()
    dependencies = tomllib.loads((args.source / "releng/deps.toml").read_text())
    names = set()
    for manifest in (args.source / "deps").glob("*/manifest/*.pkg"):
        names.add(manifest.stem)
    selected = {name: dependencies[name] for name in sorted(names)}
    selected["frida-core"] = {"url": "https://github.com/frida/frida-core.git",
                              "version": "0602e5dca4c9d7be6098fc319edf978724dabeab"}
    selected["frida-gum"] = {"url": "https://github.com/frida/frida-gum.git",
                             "version": "22e077120358a49b26e32110a6e2b8e80f1ed7f1"}
    previous = []
    if args.only:
        selected = {name: selected[name] for name in args.only}
        previous = json.loads((args.output / "notice-inventory.json").read_text(encoding="utf-8"))
        previous = [item for item in previous if item["dependency"] not in selected]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda item: collect(item, args.output), selected.items()))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "notice-inventory.json").write_text(json.dumps(sorted(previous + results, key=lambda r: r["dependency"]), indent=2) + "\n", encoding="utf-8")
    for result in results:
        print(result["dependency"], result["status"], len(result["files"]), result.get("error", ""))
    raise SystemExit(0 if all(r["status"] == "COLLECTED_REVIEW_PENDING" for r in results) else 1)


if __name__ == "__main__":
    main()
