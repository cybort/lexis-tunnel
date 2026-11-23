/* Windows-target bind tool. Default is verify-only (hash + path + API names).
 * Pass --allow-native to call LoadLibrary after verification. This program
 * never calls WintunCreateAdapter, WintunStartSession, or WintunDeleteDriver.
 */
#include "wintun-api.h"
#include "wintun-verify.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include "wintun-loader.h"
#endif

int main(int argc, char **argv) {
  const char *path = 0;
  const char *arch = "amd64";
  int allow_native = 0;
  int names_only = 0;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--allow-native") == 0) allow_native = 1;
    else if (strcmp(argv[i], "--names-only") == 0) names_only = 1;
    else if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) arch = argv[++i];
    else if (argv[i][0] != '-') path = argv[i];
    else {
      fprintf(stderr, "usage: lexis-wintun-bind [--names-only] [--arch amd64] [--allow-native] <dir/wintun.dll>\n");
      return 2;
    }
  }
  printf("wintun %s zip %s\n", LEXIS_WINTUN_VERSION, LEXIS_WINTUN_ZIP_SHA256);
  printf("api-count %d required %d\n", LEXIS_WINTUN_API_COUNT, LEXIS_WINTUN_REQUIRED_COUNT);
  for (int i = 0; i < LEXIS_WINTUN_API_COUNT; i++) printf("api %s\n", lexis_wintun_api_names[i]);
  if (names_only) return 0;
  if (!path) {
    fprintf(stderr, "missing dll path (use --names-only to print the official API list)\n");
    return 2;
  }
  char hex[65] = {0};
  char err[512] = {0};
  int rc = lexis_wintun_verify_dll(path, arch, hex, err, sizeof(err));
  printf("verify %d %s %s\n", rc, hex, err);
  if (rc != LEXIS_WINTUN_OK) return rc;
#ifdef _WIN32
  struct lexis_wintun_api api;
  rc = lexis_wintun_bind(path, arch, allow_native, &api, err, sizeof(err));
  printf("bind %d loaded %d %s\n", rc, api.native_loaded, err);
  if (api.native_loaded) {
    printf("native-bound; not creating an adapter or starting a session\n");
    lexis_wintun_unbind(&api);
  }
  return rc == LEXIS_WINTUN_OK || rc == LEXIS_WINTUN_VERIFIED_NOT_LOADED ? 0 : rc;
#else
  (void)allow_native;
  printf("verified on this host; native LoadLibrary is a Windows build path\n");
  return 0;
#endif
}
