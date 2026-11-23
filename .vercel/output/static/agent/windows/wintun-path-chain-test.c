#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#include "wintun-verify.h"
#include "wintun-sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

static char dir[512];
static int fail = 0;
static void expect(int cond, const char *msg) {
  if (!cond) {
    fprintf(stderr, "FAIL %s\n", msg);
    fail = 1;
  }
}

int main(void) {
  snprintf(dir, sizeof(dir), "/tmp/lexis-wintun-chain-%d", (int)getpid());
  char realdir[600], faildir[600], leaf[700], linkdir[700], linkleaf[700], staged[700], swapped[700];
  snprintf(realdir, sizeof(realdir), "%s/real", dir);
  snprintf(faildir, sizeof(faildir), "%s/via", dir);
  snprintf(leaf, sizeof(leaf), "%s/wintun.dll", realdir);
  snprintf(linkdir, sizeof(linkdir), "%s/via/wintun.dll", dir);
  snprintf(linkleaf, sizeof(linkleaf), "%s/link-wintun.dll", realdir);
  snprintf(staged, sizeof(staged), "%s/staged-wintun.dll", realdir);
  snprintf(swapped, sizeof(swapped), "%s/swapped-wintun.dll", realdir);
  if (mkdir(dir, 0700) != 0 || mkdir(realdir, 0700) != 0) {
    perror("mkdir");
    return 2;
  }
  FILE *f = fopen(leaf, "wb");
  if (!f) return 2;
  fwrite("not-official-bytes", 1, 18, f);
  fclose(f);

  char err[256] = {0};
  char hex[65] = {0};
  expect(lexis_wintun_path_chain_is_safe(leaf, err, sizeof(err)) == LEXIS_WINTUN_OK, "real chain ok");
  int vr = lexis_wintun_verify_dll(leaf, "amd64", hex, err, sizeof(err));
  expect(vr == LEXIS_WINTUN_ERR_HASH, "fake bytes are not official");

  if (symlink(realdir, faildir) != 0) {
    perror("symlink dir");
    return 2;
  }
  memset(err, 0, sizeof(err));
  int lr = lexis_wintun_path_chain_is_safe(linkdir, err, sizeof(err));
  expect(lr == LEXIS_WINTUN_ERR_REPARSE, "symlink ancestor is rejected");
  expect(strstr(err, "symlink") != NULL, "error names the symlink");
  vr = lexis_wintun_verify_dll(linkdir, "amd64", hex, err, sizeof(err));
  expect(vr == LEXIS_WINTUN_ERR_REPARSE, "verify refuses rather than following the ancestor");

  if (symlink(leaf, linkleaf) != 0) {
    perror("symlink file");
    return 2;
  }
  expect(lexis_wintun_path_chain_is_safe(linkleaf, err, sizeof(err)) == LEXIS_WINTUN_ERR_REPARSE, "symlink leaf rejected");

  memset(hex, 0, sizeof(hex));
  int sr = lexis_wintun_stage_verified_copy(leaf, staged, NULL, hex, err, sizeof(err));
  expect(sr == 0, "stage copy of a no-follow regular file");
  uint8_t a[32], b[32];
  expect(lexis_sha256_file_nofollow(leaf, a) == 0 && lexis_sha256_file_nofollow(staged, b) == 0, "both hashed");
  expect(memcmp(a, b, 32) == 0, "staged image matches source hash");

  FILE *g = fopen(leaf, "wb");
  fwrite("REPLACED-SOURCE-BYTES!!!!", 1, 25, g);
  fclose(g);
  uint8_t c[32];
  expect(lexis_sha256_file_nofollow(staged, c) == 0 && memcmp(a, c, 32) == 0, "replacing the source does not change the staged image");
  expect(lexis_sha256_file_nofollow(leaf, c) == 0 && memcmp(a, c, 32) != 0, "source actually changed");

  /* Staging from a symlink path must fail, even if the target would hash. */
  expect(lexis_wintun_stage_verified_copy(linkleaf, swapped, NULL, hex, err, sizeof(err)) == LEXIS_WINTUN_ERR_REPARSE,
         "will not stage through a symlink");

  if (fail) return 1;
  puts("wintun-path-chain-test ok");
  return 0;
}
