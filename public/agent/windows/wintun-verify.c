#if !defined(_WIN32)
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700
#endif
#include "wintun-verify.h"

#include "wintun-sha256.h"
#include <stdint.h>

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static int ends_with_ci(const char *path, const char *suffix) {
  size_t n = strlen(path), m = strlen(suffix);
  if (n < m) return 0;
  for (size_t i = 0; i < m; i++) {
    unsigned char a = (unsigned char)path[n - m + i];
    unsigned char b = (unsigned char)suffix[i];
    if (tolower(a) != tolower(b)) return 0;
  }
  return 1;
}

int lexis_wintun_path_is_absolute(const char *path) {
  if (!path || !path[0]) return 0;
  if (path[0] == '/') return 1;
  if (path[0] == '\\' && path[1] == '\\') return 1;
  if (((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) && path[1] == ':' &&
      (path[2] == '\\' || path[2] == '/'))
    return 1;
  return 0;
}

int lexis_wintun_path_is_safe(const char *path) {
  if (!path || !path[0]) return 0;
  if (!lexis_wintun_path_is_absolute(path)) return 0;
  if (strstr(path, "..")) return 0;
  if (!ends_with_ci(path, "wintun.dll")) return 0;
  size_t n = strlen(path);
  if (path[n - 1] == '/' || path[n - 1] == '\\') return 0;
  return 1;
}

const char *lexis_wintun_dll_pin_for_arch(const char *arch) {
  if (!arch) return 0;
  if (strcmp(arch, "amd64") == 0 || strcmp(arch, "x86_64") == 0 || strcmp(arch, "x64") == 0) return LEXIS_WINTUN_DLL_SHA256_AMD64;
  if (strcmp(arch, "arm64") == 0 || strcmp(arch, "aarch64") == 0) return LEXIS_WINTUN_DLL_SHA256_ARM64;
  if (strcmp(arch, "arm") == 0 || strcmp(arch, "arm32") == 0) return LEXIS_WINTUN_DLL_SHA256_ARM;
  if (strcmp(arch, "x86") == 0 || strcmp(arch, "i386") == 0) return LEXIS_WINTUN_DLL_SHA256_X86;
  return 0;
}

#ifdef _WIN32
static int win_is_reparse(const wchar_t *wpath) {
  DWORD attr = GetFileAttributesW(wpath);
  if (attr == INVALID_FILE_ATTRIBUTES) return -1;
  return (attr & FILE_ATTRIBUTE_REPARSE_POINT) ? 1 : 0;
}
#endif

int lexis_wintun_path_chain_is_safe(const char *path, char *err, size_t errlen) {
  if (!lexis_wintun_path_is_safe(path)) {
    if (err && errlen) snprintf(err, errlen, "unsafe or non-absolute DLL path (relative names are rejected)");
    return LEXIS_WINTUN_ERR_PATH;
  }
#ifdef _WIN32
  int wlen = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
  if (wlen <= 1) {
    if (err && errlen) snprintf(err, errlen, "DLL path is not valid UTF-8");
    return LEXIS_WINTUN_ERR_PATH;
  }
  wchar_t *wpath = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)wlen * sizeof(wchar_t));
  if (!wpath) return LEXIS_WINTUN_ERR_IO;
  MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wlen);
  /* Walk every prefix ending at a separator, then the leaf. */
  for (wchar_t *p = wpath; *p; p++) {
    if (*p == L'\\' || *p == L'/') {
      if (p == wpath) continue;
      if (p == wpath + 2 && wpath[1] == L':') continue;
      wchar_t saved = *p;
      *p = 0;
      int st = win_is_reparse(wpath);
      *p = saved;
      if (st < 0) {
        HeapFree(GetProcessHeap(), 0, wpath);
        if (err && errlen) snprintf(err, errlen, "cannot inspect an ancestor of the DLL path");
        return LEXIS_WINTUN_ERR_IO;
      }
      if (st > 0) {
        HeapFree(GetProcessHeap(), 0, wpath);
        if (err && errlen) snprintf(err, errlen, "refusing DLL path: an ancestor is a reparse point");
        return LEXIS_WINTUN_ERR_REPARSE;
      }
    }
  }
  int leaf = win_is_reparse(wpath);
  HeapFree(GetProcessHeap(), 0, wpath);
  if (leaf < 0) {
    if (err && errlen) snprintf(err, errlen, "cannot inspect the DLL path");
    return LEXIS_WINTUN_ERR_IO;
  }
  if (leaf > 0) {
    if (err && errlen) snprintf(err, errlen, "refusing DLL path: the file is a reparse point");
    return LEXIS_WINTUN_ERR_REPARSE;
  }
  return LEXIS_WINTUN_OK;
#else
  char buf[4096];
  size_t n = strlen(path);
  if (n >= sizeof(buf)) {
    if (err && errlen) snprintf(err, errlen, "DLL path is too long");
    return LEXIS_WINTUN_ERR_PATH;
  }
  memcpy(buf, path, n + 1);
  for (size_t i = 1; i <= n; i++) {
    if (buf[i] != '/' && buf[i] != 0) continue;
    char saved = buf[i];
    buf[i] = 0;
    struct stat st;
    if (lstat(buf[0] ? buf : "/", &st) != 0) {
      buf[i] = saved;
      if (err && errlen) snprintf(err, errlen, "cannot inspect %s", buf[0] ? buf : "/");
      return LEXIS_WINTUN_ERR_IO;
    }
    if (S_ISLNK(st.st_mode)) {
      if (err && errlen) {
        snprintf(err, errlen, "refusing DLL path: %s is a symlink or reparse-style link (chain is not followed)",
                 buf[0] ? buf : "/");
      }
      return LEXIS_WINTUN_ERR_REPARSE;
    }
    buf[i] = saved;
  }
  return LEXIS_WINTUN_OK;
#endif
}

int lexis_wintun_verify_dll(const char *path, const char *arch, char *hex_out, char *err, size_t errlen) {
  if (hex_out) hex_out[0] = 0;
  int cr = lexis_wintun_path_chain_is_safe(path, err, errlen);
  if (cr != LEXIS_WINTUN_OK) return cr;
  const char *pin = lexis_wintun_dll_pin_for_arch(arch);
  if (!pin) {
    if (err && errlen) snprintf(err, errlen, "unknown arch (use amd64, arm64, arm, or x86)");
    return LEXIS_WINTUN_ERR_ARCH;
  }
  uint8_t digest[32];
  if (lexis_sha256_file_nofollow(path, digest) != 0) {
    if (err && errlen) snprintf(err, errlen, "cannot read %s without following links", path);
    return LEXIS_WINTUN_ERR_IO;
  }
  char hex[65];
  lexis_sha256_hex(digest, hex);
  if (hex_out) memcpy(hex_out, hex, 65);
  if (strcmp(hex, pin) != 0) {
    if (err && errlen) snprintf(err, errlen, "DLL hash %s does not match official %s %s", hex, arch, pin);
    return LEXIS_WINTUN_ERR_HASH;
  }
  if (err && errlen) snprintf(err, errlen, "official %s wintun.dll hash verified", arch);
  return LEXIS_WINTUN_OK;
}

#ifndef _WIN32
int lexis_wintun_stage_verified_copy(const char *src, const char *dest, const char *arch, char *hex_out, char *err,
                                     size_t errlen) {
  if (hex_out) hex_out[0] = 0;
  int cr = lexis_wintun_path_chain_is_safe(src, err, errlen);
  if (cr != LEXIS_WINTUN_OK) return cr;
  /* dest need not be named wintun.dll in tests; require absolute and no .. only. */
  if (!dest || !dest[0] || !lexis_wintun_path_is_absolute(dest) || strstr(dest, "..")) {
    if (err && errlen) snprintf(err, errlen, "staging destination must be an absolute path without ..");
    return LEXIS_WINTUN_ERR_PATH;
  }
  uint8_t digest[32];
  if (lexis_sha256_file_nofollow(src, digest) != 0) {
    if (err && errlen) snprintf(err, errlen, "cannot hash source without following links");
    return LEXIS_WINTUN_ERR_IO;
  }
  char hex[65];
  lexis_sha256_hex(digest, hex);
  if (arch) {
    const char *pin = lexis_wintun_dll_pin_for_arch(arch);
    if (!pin) return LEXIS_WINTUN_ERR_ARCH;
    if (strcmp(hex, pin) != 0) {
      if (err && errlen) snprintf(err, errlen, "source hash %s does not match official pin", hex);
      return LEXIS_WINTUN_ERR_HASH;
    }
  }
  int fd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return LEXIS_WINTUN_ERR_IO;
  int out = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (out < 0) {
    close(fd);
    if (err && errlen) snprintf(err, errlen, "cannot create exclusive staging file");
    return LEXIS_WINTUN_ERR_IO;
  }
  char buf[8192];
  for (;;) {
    ssize_t r = read(fd, buf, sizeof(buf));
    if (r < 0) {
      close(fd);
      close(out);
      unlink(dest);
      return LEXIS_WINTUN_ERR_IO;
    }
    if (r == 0) break;
    ssize_t off = 0;
    while (off < r) {
      ssize_t w = write(out, buf + off, (size_t)(r - off));
      if (w <= 0) {
        close(fd);
        close(out);
        unlink(dest);
        return LEXIS_WINTUN_ERR_IO;
      }
      off += w;
    }
  }
  close(fd);
  if (fsync(out) != 0) {
    close(out);
    unlink(dest);
    return LEXIS_WINTUN_ERR_IO;
  }
  close(out);
  uint8_t again[32];
  if (lexis_sha256_file_nofollow(dest, again) != 0) {
    unlink(dest);
    return LEXIS_WINTUN_ERR_IO;
  }
  char hex2[65];
  lexis_sha256_hex(again, hex2);
  if (strcmp(hex, hex2) != 0) {
    unlink(dest);
    if (err && errlen) snprintf(err, errlen, "staged copy hash does not match the no-follow source hash");
    return LEXIS_WINTUN_ERR_IDENTITY;
  }
  if (hex_out) memcpy(hex_out, hex2, 65);
  if (err && errlen) snprintf(err, errlen, "staged verified copy at %s", dest);
  return LEXIS_WINTUN_OK;
}
#else
int lexis_wintun_stage_verified_copy(const char *src, const char *dest, const char *arch, char *hex_out, char *err,
                                     size_t errlen) {
  /* Windows staging used by the loader uses handles; this UTF-8 helper still verifies the chain. */
  if (hex_out) hex_out[0] = 0;
  int vr = lexis_wintun_verify_dll(src, arch ? arch : "amd64", hex_out, err, errlen);
  (void)dest;
  return vr;
}
#endif
