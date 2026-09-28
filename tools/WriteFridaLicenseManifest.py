"""Join pinned dependency provenance with reviewed notice classifications."""
import hashlib
import json
from pathlib import Path
import sys
import tomllib

root = Path(__file__).resolve().parent.parent
source = Path(sys.argv[1]).resolve()
folder = root / "third_party/frida-policy"
notices = json.loads((folder / "notices/notice-inventory.json").read_text())
deps = tomllib.loads((source / "releng/deps.toml").read_text())
# These labels describe upstream notice texts, not a relicense of bundled code.
classifications = {
    "brotli": ("MIT", "LICENSE"), "capstone": ("BSD-style; component notices", "LICENSE.TXT"),
    "frida-core": ("wxWindows Library Licence 3.1", "COPYING"),
    "frida-gum": ("wxWindows Library Licence 3.1", "COPYING"),
    "glib": ("LGPL-2.1-or-later; component notices", "LICENSES/LGPL-2.1-or-later.txt"),
    "glib-networking": ("LGPL-2.1", "COPYING"),
    "json-glib": ("LGPL-2.1-or-later", "LICENSES/LGPL-2.1-or-later.txt"),
    "libffi": ("MIT", "LICENSE"), "libgee": ("LGPL-2.1", "COPYING"),
    "libnice": ("MPL-1.1 OR LGPL-2.1", "COPYING"), "libpsl": ("MIT", "COPYING"),
    "libsoup": ("LGPL-2.0", "COPYING"), "libusb": ("LGPL-2.1", "COPYING"),
    "libxml2": ("MIT-style; file-specific notices", "Copyright"),
    "lwip": ("BSD-3-Clause", "COPYING"), "lzfse": ("BSD-3-Clause", "LICENSE"),
    "minizip-ng": ("Zlib", "LICENSE"), "nghttp2": ("MIT", "COPYING"),
    "ngtcp2": ("MIT", "COPYING"), "ninja": ("Apache-2.0", "COPYING"),
    "openssl": ("Apache-2.0; component notices", "LICENSE.txt"),
    "pcre2": ("BSD-style with binary redistribution exception", "LICENCE"),
    "pkg-config": ("GPL-2.0", "COPYING"), "quickjs": ("MIT", "LICENSE"),
    "sqlite": ("Public-domain dedication / copyright disclaimer in source", "sqlite3.h"),
    "tinycc": ("LGPL-2.1; runtime/component exceptions require file-level review", "COPYING"),
    "usrsctp": ("BSD-3-Clause", "LICENSE.md"), "v8": ("BSD-style; bundled component notices", "LICENSE"),
    "vala": ("LGPL-2.1", "COPYING"),
    "xz": ("liblzma public domain; tools/build files have separate GPL/LGPL terms", "COPYING"),
    "zlib": ("Zlib", "LICENSE"),
}
rows = []
for item in notices:
    name = item["dependency"]
    label, primary = classifications[name]
    base = folder / "notices" / name
    if not (base / primary).is_file():
        raise ValueError(f"Missing actual license text: {name}/{primary}")
    for entry in item["files"]:
        content = (base / entry["path"]).read_bytes()
        if hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError(f"Notice hash mismatch: {name}/{entry['path']}")
    requirement = "Preserve applicable copyright, permission, warranty and component notices in distribution."
    if "LGPL" in label or "GPL" in label:
        requirement += (" Preserve corresponding source/build modifications and meet the applicable source/relink requirements "
                        "before binary release; static linking does not erase these terms.")
    if name in ("frida-core", "frida-gum"):
        requirement += " Preserve wxWindows exception text; it does not relicense independent dependencies."
    if name == "sqlite":
        requirement = "Upstream sqlite3.h explicitly disclaims copyright and supplies a blessing; retain the original statement in the dependency record. Do not label as MIT/BSD."
    rows.append({"name": name, "revision": item["commit"], "repository": "https://github.com/" + item["repository"],
                 "version": "3.39.4" if name == "sqlite" else None,
                 "licenseClassification": label, "primaryNotice": str((base / primary).relative_to(root)),
                 "noticeFiles": item["files"], "redistributionWork": requirement,
                 "scope": "Build tool (not product runtime)" if deps.get(name, {}).get("scope") == "toolchain"
                          else "Source-built component" if name.startswith("frida-") else "SDK inventory; actual linked membership recorded separately"})
result = {"specification": "V03-S1.2", "dependencyBundle": deps["dependencies"]["version"],
          "dependencies": rows, "releaseStatus": "NOT_RUN",
          "microsoftComponents": {
              "names": ["dbghelp.dll", "symsrv.dll"], "version": "10.0.19041.1",
              "source": "Pinned frida-gum ext Git blobs; copied unchanged into embedded assets",
              "licenseClassification": "Microsoft Windows SDK license, not Frida wxWindows license",
              "redistRecord": "https://learn.microsoft.com/en-us/legal/windows-sdk/redist",
              "savedRedistRecord": "artifacts/v0.3/n3a-20260928/microsoft-524842.html",
              "condition": "SDK redist list names these Debugging Tools files, subject to valid SDK licensing and unmodified object-code distribution under its terms. Windows system-directory dbghelp is not substituted.",
              "hashRecord": "artifacts/v0.3/n3a-20260928/embedded-microsoft-binaries.json"},
          "limitations": "Notice collection/classification is a build-input record, not V0.3 release acceptance. Full source/relink material and final linked-distribution notices remain required at delivery; no binary release is being published by this record."}
(folder / "dependency-license-manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print(f"Validated {len(rows)} dependency notice sets and pinned source records; binary release NOT_RUN")
