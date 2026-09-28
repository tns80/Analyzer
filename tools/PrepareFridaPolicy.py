"""Create the reviewable N3A source patch from the exact approved upstream.

This modifies only the supplied dependency checkout. It never builds, loads,
attaches to a target, changes privileges, or changes any filesystem ACL.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

UPSTREAM = "0602e5dca4c9d7be6098fc319edf978724dabeab"


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args])


def between(text, start, end, replacement):
    if text.count(start) != 1 or text.count(end) != 1:
        raise ValueError(f"Unexpected upstream anchors: {start!r}, {end!r}")
    a, b = text.index(start), text.index(end)
    if b <= a:
        raise ValueError("Reversed upstream anchors")
    return text[:a] + replacement + text[b:]


def transform(name, text):
    if name == "src/windows/frida-helper-process.vala":
        for line in [
            "\t\tprivate HelperFactory _elevated_factory = new HelperFactory (PrivilegeLevel.ELEVATED);\n",
            "\t\t\t_elevated_factory.uninjected.connect (on_uninjected);\n",
            "\t\t\t_elevated_factory.uninjected.disconnect (on_uninjected);\n",
            "\t\t\tyield _elevated_factory.close (cancellable);\n",
        ]:
            if text.count(line) != 1:
                raise ValueError("Missing elevated factory source line")
            text = text.replace(line, "")
        text = between(text, "\t\tprivate HelperFactory get_elevated_factory ()", "\t\tprivate ResourceStore get_resource_store ()", "")
        return between(text, "\t\t\tbool permission_denied = false;", "\n\t\tprivate void on_uninjected (uint id) {\n\t\t\tuninjected (id);\n\t\t}\n\t}\n\n\tprivate sealed class HelperFactory", '''\t\t\t// analyzer-observe-only-1: select architecture once; propagate denial without retry.
\t\t\tif (cpu_type_from_pid (pid) == Gum.NATIVE_CPU) {
\t\t\t\tyield inprocess_backend.inject_library_file (pid, path_template, entrypoint, data, dependencies,
\t\t\t\t\tid, cancellable);
\t\t\t\treturn;
\t\t\t}
\t\t\tvar normal_factory = get_normal_factory ();
\t\t\tvar normal_helper = yield normal_factory.obtain (cancellable);
\t\t\tyield normal_helper.inject_library_file (pid, path_template, entrypoint, data, dependencies, id, cancellable);
\t\t}
''')
    if name == "src/windows/frida-helper-process-glue.c":
        text = text.replace("#include <objbase.h>\n", "").replace("#include <shellapi.h>\n", "")
        return between(text, "void *\nfrida_helper_factory_spawn", "gboolean\nfrida_helper_instance_is_process_still_running", '''void *
frida_helper_factory_spawn (const gchar * path, const gchar * parameters, FridaPrivilegeLevel level, GError ** error)
{
  STARTUPINFOW si = { 0, };
  PROCESS_INFORMATION pi = { 0, };
  WCHAR * application;
  WCHAR * command;
  gchar * command_utf8;
  DWORD failure;
  gboolean success;

  if (level != FRIDA_PRIVILEGE_LEVEL_NORMAL)
  {
    g_set_error (error, FRIDA_ERROR, FRIDA_ERROR_PERMISSION_DENIED,
        "analyzer-observe-only-1 rejects elevated helpers");
    return NULL;
  }

  application = (WCHAR *) g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  command_utf8 = g_strdup_printf ("\\"%s\\" %s", path, parameters);
  command = (WCHAR *) g_utf8_to_utf16 (command_utf8, -1, NULL, NULL, NULL);
  si.cb = sizeof (si);
  // Ordinary child creation preserves the worker's Job membership; no breakaway or shell verb.
  success = CreateProcessW (application, command, NULL, NULL, FALSE, CREATE_NO_WINDOW,
      NULL, NULL, &si, &pi);
  failure = GetLastError ();
  g_free (command);
  g_free (command_utf8);
  g_free (application);
  if (!success)
  {
    g_set_error (error, FRIDA_ERROR, FRIDA_ERROR_PERMISSION_DENIED,
        "Unable to spawn ordinary helper at '%s': 0x%08lx", path, failure);
    return NULL;
  }
  CloseHandle (pi.hThread);
  return pi.hProcess;
}

''')
    if name == "src/windows/frida-helper-backend-glue.c":
        text = text.replace("static gboolean frida_enable_debug_privilege (void);\n", "")
        text = text.replace("  frida_enable_debug_privilege ();\n", "  /* analyzer-observe-only-1: use existing token; never acquire privileges. */\n")
        return between(text, "static gboolean\nfrida_enable_debug_privilege (void)", "static gboolean\nfrida_remote_worker_context_init", "")
    if name == "src/windows/frida-helper-backend.vala":
        return between(text, "\t\t\tstring path = path_template.expand", "\t\t\tvoid * instance, waitable_thread_handle;", '''\t\t\tif (level != PrivilegeLevel.NORMAL)
\t\t\t\tthrow new Error.PERMISSION_DENIED ("analyzer-observe-only-1 requires the existing user token");
\t\t\tstring target_dependent_path = path_template.expand (arch_name_from_pid (pid));

''')
    if name == "src/windows/frida-helper-service.vala":
        text = text.replace('case "ELEVATED": level = PrivilegeLevel.ELEVATED; break;', 'case "ELEVATED": return 1; // Policy rejects this mode before backend construction.')
        anchor = "\t\tif (mode == HelperMode.MANAGER) {"
        if text.count(anchor) != 1:
            raise ValueError("Missing helper entry anchor")
        return text.replace(anchor, "\t\tif (mode == HelperMode.SERVICE)\n\t\t\treturn 1; // No system service mode in this build.\n\n" + anchor)
    if name == "src/windows/frida-helper-service-glue.c":
        return between(text, "  self = frida_service_context_new (service_basename);", "  return self;\n}\n\nvoid\nfrida_helper_manager_stop_services", '''  // Reject service/elevation selection independently of the Vala entry guard.
  if (level != FRIDA_PRIVILEGE_LEVEL_NORMAL)
    return NULL;
  self = frida_service_context_new (service_basename);
  self->scm = NULL;
  if (!frida_spawn_standalone_services (self, archs, archs_length))
  {
    frida_service_context_free (self);
    self = NULL;
  }

''')
    if name == "src/windows/winjector-glue.c":
        return '''#include "frida-core.h"

void
frida_winjector_set_acls_as_needed (const gchar * path, GError ** error)
{
  // analyzer-observe-only-1: newly created private files retain inherited security.
  // A denied target access is reported, never repaired by changing permissions.
  (void) path;
  (void) error;
}
'''
    if name == "src/windows/access-helpers.c":
        return '''#include "access-helpers.h"

LPCWSTR
frida_access_get_sddl_string_for_temp_directory (void)
{
  // analyzer-observe-only-1: no AppContainer/service ACL expansion.
  return NULL;
}
'''
    if name == "lib/pipe/pipe-sddl.c":
        return '''#include "pipe-sddl.h"
#include <sddl.h>
#include <strsafe.h>

static INIT_ONCE initialized = INIT_ONCE_STATIC_INIT;
static WCHAR private_pipe_sddl[256];

static BOOL CALLBACK
initialize_private_pipe_sddl (PINIT_ONCE once, PVOID parameter, PVOID * context)
{
  HANDLE token = NULL;
  TOKEN_USER * user = NULL;
  LPWSTR sid = NULL;
  DWORD bytes = 0, failure = ERROR_SUCCESS;
  BOOL success = FALSE;
  (void) once; (void) parameter; (void) context;

  // Query only our own token. This never adjusts privileges or an existing ACL.
  if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token))
    goto done;
  GetTokenInformation (token, TokenUser, NULL, 0, &bytes);
  if (bytes == 0)
    goto done;
  user = (TOKEN_USER *) LocalAlloc (LMEM_FIXED, bytes);
  if (user == NULL)
  {
    SetLastError (ERROR_OUTOFMEMORY);
    goto done;
  }
  if (!GetTokenInformation (token, TokenUser, user, bytes, &bytes) ||
      !ConvertSidToStringSidW (user->User.Sid, &sid))
    goto done;
  // New private pipe: current user only; no Everyone/AppContainer or low-integrity grant.
  if (FAILED (StringCchPrintfW (private_pipe_sddl, 256, L"D:P(A;;GRGW;;;%s)", sid)))
  {
    SetLastError (ERROR_INSUFFICIENT_BUFFER);
    goto done;
  }
  success = TRUE;
done:
  failure = GetLastError ();
  if (sid != NULL) LocalFree (sid);
  if (user != NULL) LocalFree (user);
  if (token != NULL) CloseHandle (token);
  if (!success) SetLastError (failure);
  return success;
}

LPCWSTR
frida_pipe_get_sddl_string_for_pipe (void)
{
  if (!InitOnceExecuteOnce (&initialized, initialize_private_pipe_sddl, NULL, NULL))
    return NULL; // Caller fails; it must never fall back to a permissive descriptor.
  return private_pipe_sddl;
}
'''
    if name == "lib/pipe/pipe-windows.c":
        anchor = "  sddl = frida_pipe_get_sddl_string_for_pipe ();\n"
        if text.count(anchor) != 1:
            raise ValueError("Missing pipe security anchor")
        return text.replace(anchor, anchor + '  CHECK_WINAPI_RESULT (sddl, !=, NULL, "CurrentUserPipeSecurity");\n')
    raise ValueError(name)


FILES = [
    "src/windows/frida-helper-process.vala", "src/windows/frida-helper-process-glue.c",
    "src/windows/frida-helper-backend-glue.c", "src/windows/frida-helper-backend.vala",
    "src/windows/frida-helper-service.vala", "src/windows/frida-helper-service-glue.c",
    "src/windows/winjector-glue.c", "src/windows/access-helpers.c",
    "lib/pipe/pipe-sddl.c", "lib/pipe/pipe-windows.c",
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.source.resolve()
    if git(source, "rev-parse", "HEAD").decode().strip() != UPSTREAM:
        raise ValueError("Refusing unapproved source revision")
    changes = []
    for name in FILES:
        original = git(source, "show", f"HEAD:{name}")
        changed = transform(name, original.decode("utf-8")).encode("utf-8")
        current = (source / name).read_bytes().replace(b"\r\n", b"\n")
        if current not in (original, changed):
            raise ValueError(f"Unexplained source change: {name}; nothing overwritten")
        changes.append((name, original, changed))
    # Validate all inputs before changing any source file. Idempotent reruns preserve other work.
    for name, original, changed in changes:
        (source / name).write_bytes(changed)
    args.output.mkdir(parents=True, exist_ok=True)
    patch = git(source, "diff", "--no-ext-diff", "--binary", "--", *FILES)
    (args.output / "analyzer-observe-only-1.patch").write_bytes(patch)
    manifest = {"upstreamCommit": UPSTREAM, "policyId": "analyzer-observe-only-1",
        "patchSha256": hashlib.sha256(patch).hexdigest(), "buildStatus": "NOT_RUN",
        "files": [{"path": name, "upstreamSha256": hashlib.sha256(original).hexdigest(),
                   "patchedSha256": hashlib.sha256(changed).hexdigest()} for name, original, changed in changes]}
    (args.output / "policy-patch.json").write_text(json.dumps(manifest, indent=2)+"\n", encoding="utf-8")
    print(json.dumps({"patchedFiles": len(changes), "patchSha256": manifest["patchSha256"], "buildStatus": "NOT_RUN"}))


if __name__ == "__main__":
    main()
