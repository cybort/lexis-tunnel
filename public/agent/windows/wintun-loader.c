#include "wintun-loader.h"

#include "wintun-sha256.h"
#include "wintun-verify.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <stdlib.h>
#include <sddl.h>

#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100u
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif

static int need_symbol(const char *name) {
  for (int i = 0; i < LEXIS_WINTUN_REQUIRED_COUNT; i++) {
    if (strcmp(name, lexis_wintun_required_names[i]) == 0) return 1;
  }
  return 0;
}

static int hash_handle(HANDLE handle, uint8_t digest[32]) {
  LARGE_INTEGER size;
  if (!GetFileSizeEx(handle, &size) || size.QuadPart < 0 || size.QuadPart > 64 * 1024 * 1024) return -1;
  if (SetFilePointer(handle, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) return -1;
  if (size.QuadPart == 0) {
    lexis_sha256(0, 0, digest);
    return 0;
  }
  uint8_t *buf = (uint8_t *)malloc((size_t)size.QuadPart);
  if (!buf) return -1;
  DWORD got = 0;
  size_t off = 0;
  while (off < (size_t)size.QuadPart) {
    DWORD chunk = 0;
    DWORD want = (DWORD)(((size_t)size.QuadPart - off) > 0x100000u ? 0x100000u : ((size_t)size.QuadPart - off));
    if (!ReadFile(handle, buf + off, want, &chunk, NULL) || chunk == 0) {
      free(buf);
      return -1;
    }
    off += chunk;
    (void)got;
  }
  lexis_sha256(buf, (size_t)size.QuadPart, digest);
  free(buf);
  return 0;
}


/* Restrictive DACL for the staging directory/file: owner, SYSTEM, and
 * Administrators only, protected (no inherited ACE). This is a compile-time
 * Windows contract. It has not been executed or ACL-verified on this host.
 * A successful Linux test of a different path is not a Windows security close.
 */
static int owner_admin_sa(SECURITY_ATTRIBUTES *sa, PSECURITY_DESCRIPTOR *sd) {
  *sd = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, sd, NULL))
    return 0;
  sa->nLength = (DWORD)sizeof(*sa);
  sa->bInheritHandle = FALSE;
  sa->lpSecurityDescriptor = *sd;
  return 1;
}

static void staging_drop(HANDLE staged, HANDLE dirh, const wchar_t *stage_dll, const wchar_t *stage_dir, HANDLE locked,
                         char *upath, PSECURITY_DESCRIPTOR sd) {
  if (staged && staged != INVALID_HANDLE_VALUE) CloseHandle(staged);
  if (stage_dll) DeleteFileW(stage_dll);
  if (dirh && dirh != INVALID_HANDLE_VALUE) CloseHandle(dirh);
  if (stage_dir) RemoveDirectoryW(stage_dir);
  if (locked && locked != INVALID_HANDLE_VALUE) CloseHandle(locked);
  if (sd) LocalFree(sd);
  free(upath);
}

int lexis_wintun_bind(const char *dll_path, const char *arch, int allow_native, struct lexis_wintun_api *api,
                      char *err, size_t errlen) {
  if (!api) return LEXIS_WINTUN_ERR_STATE;
  memset(api, 0, sizeof(*api));
  if (!lexis_wintun_path_is_safe(dll_path)) {
    if (err && errlen) snprintf(err, errlen, "unsafe or non-absolute DLL path (relative names are rejected)");
    return LEXIS_WINTUN_ERR_PATH;
  }
  const char *pin = lexis_wintun_dll_pin_for_arch(arch);
  if (!pin) {
    if (err && errlen) snprintf(err, errlen, "unknown arch (use amd64, arm64, arm, or x86)");
    return LEXIS_WINTUN_ERR_ARCH;
  }
  if (!allow_native) {
    /* Default path: hash only, never LoadLibrary. Identity lock is used only if native is enabled. */
    char hex[65] = {0};
    int vr = lexis_wintun_verify_dll(dll_path, arch, hex, err, errlen);
    if (vr != LEXIS_WINTUN_OK) return vr;
    if (err && errlen) snprintf(err, errlen, "DLL hash verified (%s); native LoadLibrary not enabled", hex);
    return LEXIS_WINTUN_VERIFIED_NOT_LOADED;
  }

  char chain_err[256] = {0};
  int cr = lexis_wintun_path_chain_is_safe(dll_path, chain_err, sizeof(chain_err));
  if (cr != LEXIS_WINTUN_OK) {
    if (err && errlen) snprintf(err, errlen, "%s", chain_err[0] ? chain_err : "DLL path chain is not safe");
    return cr;
  }

  int wlen = MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, NULL, 0);
  if (wlen <= 1) {
    if (err && errlen) snprintf(err, errlen, "DLL path is not valid UTF-8");
    return LEXIS_WINTUN_ERR_PATH;
  }
  wchar_t *wpath = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
  if (!wpath) return LEXIS_WINTUN_ERR_IO;
  MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, wpath, wlen);
  wchar_t canon[32768];
  DWORD clen = GetFullPathNameW(wpath, 32768, canon, NULL);
  free(wpath);
  if (clen == 0 || clen >= 32768) {
    if (err && errlen) snprintf(err, errlen, "cannot canonicalize DLL path");
    return LEXIS_WINTUN_ERR_PATH;
  }
  int ulen = WideCharToMultiByte(CP_UTF8, 0, canon, -1, NULL, 0, NULL, NULL);
  char *upath = (char *)malloc((size_t)ulen);
  if (!upath) return LEXIS_WINTUN_ERR_IO;
  WideCharToMultiByte(CP_UTF8, 0, canon, -1, upath, ulen, NULL, NULL);
  cr = lexis_wintun_path_chain_is_safe(upath, chain_err, sizeof(chain_err));
  if (cr != LEXIS_WINTUN_OK) {
    if (err && errlen) snprintf(err, errlen, "%s", chain_err[0] ? chain_err : "canonical path chain is not safe");
    free(upath);
    return cr;
  }

  /* Open the leaf without following a reparse. Reject if it is one. The handle
   * is hashed; we never LoadLibrary this original path, because a parent
   * reparse could make a later path lookup name a different image, and a
   * post-LoadLibrary identity check cannot retract DllMain. */
  HANDLE locked = CreateFileW(canon, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (locked == INVALID_HANDLE_VALUE) {
    if (err && errlen) snprintf(err, errlen, "cannot open DLL for no-reparse hash, GetLastError=%lu", GetLastError());
    free(upath);
    return LEXIS_WINTUN_ERR_IO;
  }
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle(locked, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
    CloseHandle(locked);
    free(upath);
    if (err && errlen) snprintf(err, errlen, "refusing to hash a reparse point as wintun.dll");
    return LEXIS_WINTUN_ERR_REPARSE;
  }
  uint8_t digest[32];
  if (hash_handle(locked, digest) != 0) {
    CloseHandle(locked);
    free(upath);
    if (err && errlen) snprintf(err, errlen, "cannot hash identity-locked DLL handle");
    return LEXIS_WINTUN_ERR_IO;
  }
  char hex[65];
  lexis_sha256_hex(digest, hex);
  if (strcmp(hex, pin) != 0) {
    CloseHandle(locked);
    free(upath);
    if (err && errlen) snprintf(err, errlen, "DLL hash %s does not match official %s %s", hex, arch, pin);
    return LEXIS_WINTUN_ERR_HASH;
  }

  wchar_t tmp[32768];
  DWORD tn = GetTempPathW(32768, tmp);
  if (tn == 0 || tn >= 32768) {
    CloseHandle(locked);
    free(upath);
    return LEXIS_WINTUN_ERR_IO;
  }
  SECURITY_ATTRIBUTES sa;
  PSECURITY_DESCRIPTOR sd = NULL;
  if (!owner_admin_sa(&sa, &sd)) {
    CloseHandle(locked);
    free(upath);
    if (err && errlen) snprintf(err, errlen, "cannot build a restrictive staging ACL, GetLastError=%lu", GetLastError());
    return LEXIS_WINTUN_ERR_IO;
  }
  wchar_t stage_dir[32768];
  if (_snwprintf(stage_dir, 32768, L"%slexis-wintun-stage-%lu-%lu", tmp, GetCurrentProcessId(), GetTickCount()) <= 0) {
    staging_drop(NULL, NULL, NULL, NULL, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  /* Fail closed: do not fall back to a NULL DACL / inherited TEMP ACL. */
  if (!CreateDirectoryW(stage_dir, &sa)) {
    if (err && errlen) snprintf(err, errlen, "cannot create ACL-restricted staging directory, GetLastError=%lu", GetLastError());
    staging_drop(NULL, NULL, NULL, NULL, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  int slen = WideCharToMultiByte(CP_UTF8, 0, stage_dir, -1, NULL, 0, NULL, NULL);
  char *stage_utf8 = slen > 1 ? (char *)malloc((size_t)slen) : NULL;
  if (!stage_utf8) {
    staging_drop(NULL, NULL, NULL, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  WideCharToMultiByte(CP_UTF8, 0, stage_dir, -1, stage_utf8, slen, NULL, NULL);
  cr = lexis_wintun_path_chain_is_safe(stage_utf8, chain_err, sizeof(chain_err));
  free(stage_utf8);
  if (cr != LEXIS_WINTUN_OK) {
    if (err && errlen) snprintf(err, errlen, "%s", chain_err[0] ? chain_err : "staging path chain is not safe");
    staging_drop(NULL, NULL, NULL, stage_dir, locked, upath, sd);
    return cr;
  }
  HANDLE dirh = CreateFileW(stage_dir, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (dirh == INVALID_HANDLE_VALUE) {
    if (err && errlen) snprintf(err, errlen, "cannot hold a handle to the staging directory, GetLastError=%lu", GetLastError());
    staging_drop(NULL, NULL, NULL, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  BY_HANDLE_FILE_INFORMATION dinfo;
  if (!GetFileInformationByHandle(dirh, &dinfo) || (dinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
    if (err && errlen) snprintf(err, errlen, "refusing a staging directory that is a reparse point");
    staging_drop(NULL, dirh, NULL, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_REPARSE;
  }
  wchar_t stage_dll[32768];
  if (_snwprintf(stage_dll, 32768, L"%s\\wintun.dll", stage_dir) <= 0) {
    staging_drop(NULL, dirh, NULL, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  /* FILE_SHARE_READ only: LoadLibraryExW can open for read, but a writer/deleter
   * should be blocked while this handle is held through the load. share=0 would
   * also block LoadLibrary's own open. The handle stays open until unbind. */
  HANDLE staged = CreateFileW(stage_dll, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
  if (staged == INVALID_HANDLE_VALUE) {
    if (err && errlen) snprintf(err, errlen, "cannot create exclusive staging file, GetLastError=%lu", GetLastError());
    staging_drop(NULL, dirh, stage_dll, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  if (SetFilePointer(locked, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) {
    staging_drop(staged, dirh, stage_dll, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IO;
  }
  uint8_t copybuf[8192];
  for (;;) {
    DWORD got = 0, put = 0;
    if (!ReadFile(locked, copybuf, sizeof(copybuf), &got, NULL)) {
      staging_drop(staged, dirh, stage_dll, stage_dir, locked, upath, sd);
      return LEXIS_WINTUN_ERR_IO;
    }
    if (got == 0) break;
    if (!WriteFile(staged, copybuf, got, &put, NULL) || put != got) {
      staging_drop(staged, dirh, stage_dll, stage_dir, locked, upath, sd);
      return LEXIS_WINTUN_ERR_IO;
    }
  }
  FlushFileBuffers(staged);
  uint8_t staged_digest[32];
  if (hash_handle(staged, staged_digest) != 0 || memcmp(digest, staged_digest, 32) != 0) {
    if (err && errlen) snprintf(err, errlen, "staged image hash does not match the no-reparse source handle");
    staging_drop(staged, dirh, stage_dll, stage_dir, locked, upath, sd);
    return LEXIS_WINTUN_ERR_IDENTITY;
  }
  CloseHandle(locked);
  locked = NULL;
  /* Keep the staged handle open (FILE_SHARE_READ only) across LoadLibraryExW so
   * the hashed bytes cannot be replaced through this name while we load. This
   * is not a post-load identity retraction, and it has not been executed here. */
  HMODULE mod = LoadLibraryExW(stage_dll, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!mod) {
    if (err && errlen)
      snprintf(err, errlen, "LoadLibraryExW of the staged verified image failed, GetLastError=%lu", GetLastError());
    staging_drop(staged, dirh, stage_dll, stage_dir, NULL, upath, sd);
    return LEXIS_WINTUN_ERR_LOAD;
  }

  void **slots[] = {
      (void **)&api->CreateAdapter,          (void **)&api->OpenAdapter,
      (void **)&api->CloseAdapter,           (void **)&api->DeleteDriver,
      (void **)&api->GetAdapterLUID,         (void **)&api->GetRunningDriverVersion,
      (void **)&api->SetLogger,              (void **)&api->StartSession,
      (void **)&api->EndSession,             (void **)&api->GetReadWaitEvent,
      (void **)&api->ReceivePacket,          (void **)&api->ReleaseReceivePacket,
      (void **)&api->AllocateSendPacket,     (void **)&api->SendPacket,
  };
  for (int i = 0; i < LEXIS_WINTUN_API_COUNT; i++) {
    *slots[i] = (void *)GetProcAddress(mod, lexis_wintun_api_names[i]);
    if (!*slots[i] && need_symbol(lexis_wintun_api_names[i])) {
      FreeLibrary(mod);
      staging_drop(staged, dirh, stage_dll, stage_dir, NULL, upath, sd);
      memset(api, 0, sizeof(*api));
      if (err && errlen) snprintf(err, errlen, "missing required export %s", lexis_wintun_api_names[i]);
      return LEXIS_WINTUN_ERR_SYMBOL;
    }
  }
  api->module = mod;
  api->native_loaded = 1;
  api->staging_dir = _wcsdup(stage_dir);
  api->staging_dll = _wcsdup(stage_dll);
  api->staging_file = staged;
  api->staging_dir_handle = dirh;
  if (sd) LocalFree(sd);
  if (err && errlen)
    snprintf(err, errlen, "bound official Wintun API from a privately staged verified image held open with a restrictive ACL (compiled, not executed on this host)");
  free(upath);
  return LEXIS_WINTUN_OK;
}


void lexis_wintun_unbind(struct lexis_wintun_api *api) {
  if (!api) return;
  if (api->module) FreeLibrary(api->module);
  if (api->staging_file && api->staging_file != INVALID_HANDLE_VALUE) CloseHandle(api->staging_file);
  if (api->staging_dll) {
    DeleteFileW(api->staging_dll);
    free(api->staging_dll);
  }
  if (api->staging_dir_handle && api->staging_dir_handle != INVALID_HANDLE_VALUE) CloseHandle(api->staging_dir_handle);
  if (api->staging_dir) {
    RemoveDirectoryW(api->staging_dir);
    free(api->staging_dir);
  }
  memset(api, 0, sizeof(*api));
}
#endif
