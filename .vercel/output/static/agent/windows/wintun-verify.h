#pragma once
#include <stddef.h>
#include "wintun-api.h"

int lexis_wintun_path_is_absolute(const char *path);
int lexis_wintun_path_is_safe(const char *path);
/* Rejects a path if the leaf or any ancestor is a symlink/reparse point. Does not follow the chain. */
int lexis_wintun_path_chain_is_safe(const char *path, char *err, size_t errlen);
const char *lexis_wintun_dll_pin_for_arch(const char *arch);
int lexis_wintun_verify_dll(const char *path, const char *arch, char *hex_out, char *err, size_t errlen);
/* Copy src bytes to dest after a no-follow hash. dest must be a new exclusive file.
 * Verifies dest hash matches the source hash (and official pin when arch is given).
 * Never LoadLibrary. Used to bind the verified image before any module entry could run. */
int lexis_wintun_stage_verified_copy(const char *src, const char *dest, const char *arch, char *hex_out, char *err,
                                     size_t errlen);
