/*
 * Userspace probe. Does not install or load a driver.
 *
 * Linux / simulate:
 *   gcc -std=c11 -Wall -Werror -DLEXIS_WINTUN_SIMULATE -o lexis-wintun-probe wintun-probe.c
 *   gcc -std=c11 -Wall -Werror -o lexis-wintun-verify \
 *       wintun-probe.c wintun-verify.c wintun-sha256.c
 *
 * Windows (cross, official header):
 *   zig cc -target x86_64-windows-gnu -std=c11 -Wno-unknown-pragmas \
 *     -I wintun/include -o lexis-wintun-bind.exe \
 *     lexis-wintun-bind.c wintun-loader.c wintun-verify.c wintun-sha256.c
 */
#include <stdio.h>

#ifdef LEXIS_WINTUN_SIMULATE
int main(void) {
  puts("lexis-wintun-probe: simulate only; will not load a driver");
  return 0;
}
#else
#include "wintun-api.h"
#include "wintun-verify.h"
#include "wintun-sha256.h"
int main(int argc, char **argv) {
  printf("lexis-wintun-probe: official API table %s, %d symbols, zip %s\n", LEXIS_WINTUN_VERSION, LEXIS_WINTUN_API_COUNT,
         LEXIS_WINTUN_ZIP_SHA256);
  for (int i = 0; i < LEXIS_WINTUN_REQUIRED_COUNT; i++) printf("required %s\n", lexis_wintun_required_names[i]);
  if (argc > 2) {
    char hex[65] = {0};
    char err[256] = {0};
    int rc = lexis_wintun_verify_dll(argv[1], argv[2], hex, err, sizeof(err));
    printf("verify %d %s %s\n", rc, hex, err);
    return rc == 0 ? 0 : 1;
  }
  puts("pass a directory-qualified wintun.dll and arch to verify a hash; this probe does not load it");
  return 0;
}
#endif
