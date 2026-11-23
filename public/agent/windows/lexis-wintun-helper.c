/* Wintun helper: verify, optional native lifecycle, IPC to the existing
 * agent packet bridge (127.0.0.1:17891, 2-byte length prefix).
 *
 * Default: do not LoadLibrary, CreateAdapter, or change routes.
 * --host-test runs the lifecycle orchestrator against the recorded backend
 * and may speak a continuous bidirectional packet-bridge protocol. That is
 * not official Wintun and must not be described as a running Wintun.sys path.
 * --allow-native --create-adapter is compiled for Windows only and is not
 * used by default agent startup in this phase.
 */
#include "wintun-api.h"
#include "wintun-host-ops.h"
#include "wintun-ipc.h"
#include "wintun-session.h"
#include "wintun-signature.h"
#include "wintun-verify.h"
#ifdef _WIN32
#include "wintun-loader.h"
#include "wintun-native-ops.h"
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <errno.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define MAX_INJECT 8

static int parse_bridge(const char *spec, char *host, size_t hostcap, uint16_t *port);
static void announce_ready(int session_up, int bridge_up);
#ifdef _WIN32
static int lexis_wintun_helper_native_run(const char *dll, const char *arch, const char *adapter, const char *bridge, int require_sig);
static int pump_bridge_win(struct lexis_wintun_life *life, const char *bridge);
#endif
#ifndef _WIN32
static int pump_bridge_posix(struct lexis_wintun_life *life, const char *bridge);
#endif

static void announce_ready(int session_up, int bridge_up) {
  printf("lexis-wintun-helper ready session=%d bridge=%d\n", session_up ? 1 : 0, bridge_up ? 1 : 0);
  fflush(stdout);
}

#ifdef _WIN32
/* Official CreateAdapter/OpenAdapter/session I/O + continuous IPC, compiled for Windows.
 * Not invoked by default agent startup. Tests on this project must not execute it.
 * A successful compile is not evidence that Wintun.sys ran.
 */
static int pump_bridge_win(struct lexis_wintun_life *life, const char *bridge) {
  WSADATA wsa;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
  char hostaddr[128];
  uint16_t port = 0;
  if (parse_bridge(bridge, hostaddr, sizeof(hostaddr), &port) != 0) {
    WSACleanup();
    return -1;
  }
  SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (fd == INVALID_SOCKET || inet_pton(AF_INET, hostaddr, &addr.sin_addr) != 1 ||
      connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    if (fd != INVALID_SOCKET) closesocket(fd);
    WSACleanup();
    return -1;
  }
  announce_ready(1, 1);
  int fwd = 0, ret = 0;
  int rc = lexis_wintun_bridge_pump(life, (lexis_wintun_sock)fd, &fwd, &ret);
  printf("bridge-pump forwarded=%d returned=%d rc=%d\n", fwd, ret, rc);
  fflush(stdout);
  closesocket(fd);
  WSACleanup();
  return rc;
}

static int lexis_wintun_helper_native_run(const char *dll, const char *arch, const char *adapter, const char *bridge,
                                          int require_sig) {
  char err[512] = {0};
  if (require_sig) {
    int sr = lexis_wintun_verify_authenticode(dll, err, sizeof(err));
    if (sr != LEXIS_WINTUN_OK) {
      fprintf(stderr, "authenticode %d %s\n", sr, err);
      return sr;
    }
  }
  struct lexis_wintun_api api;
  int br = lexis_wintun_bind(dll, arch, 1, &api, err, sizeof(err));
  if (br != LEXIS_WINTUN_OK) {
    fprintf(stderr, "bind %d %s\n", br, err);
    return br;
  }
  struct lexis_wintun_native_ctx nctx;
  struct lexis_wintun_ops ops;
  struct lexis_wintun_life life;
  lexis_wintun_native_ops_install(&nctx, &api, &ops);
  lexis_wintun_life_init(&life, &ops);
  int rc = 1;
  if (lexis_wintun_life_create(&life, adapter, "Lexis", err, sizeof(err)) != 0) {
    fprintf(stderr, "create: %s\n", err);
    goto done;
  }
  if (lexis_wintun_life_start(&life, LEXIS_WINTUN_MIN_RING, err, sizeof(err)) != 0) {
    fprintf(stderr, "start: %s\n", err);
    goto done;
  }
  if (bridge) {
    if (pump_bridge_win(&life, bridge) != 0) goto done;
  } else {
    announce_ready(1, 0);
  }
  rc = 0;
done:
  lexis_wintun_life_cleanup(&life);
  lexis_wintun_unbind(&api);
  printf("native cleanup_ran=%d\n", life.cleanup_ran);
  fflush(stdout);
  return rc;
}
#endif

static int parse_bridge(const char *spec, char *host, size_t hostcap, uint16_t *port) {
  if (!spec || !host || !port) return -1;
  const char *colon = strrchr(spec, ':');
  if (!colon) return -1;
  size_t n = (size_t)(colon - spec);
  if (n == 0 || n >= hostcap) return -1;
  memcpy(host, spec, n);
  host[n] = 0;
  int p = atoi(colon + 1);
  if (p < 1 || p > 65535) return -1;
  *port = (uint16_t)p;
  return 0;
}

#ifndef _WIN32
static int connect_bridge(const char *host, uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
    close(fd);
    return -1;
  }
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int pump_bridge_posix(struct lexis_wintun_life *life, const char *bridge) {
  char hostaddr[128];
  uint16_t port = 0;
  if (parse_bridge(bridge, hostaddr, sizeof(hostaddr), &port) != 0) {
    fprintf(stderr, "bad --bridge\n");
    return -1;
  }
  int fd = connect_bridge(hostaddr, port);
  if (fd < 0) {
    fprintf(stderr, "bridge connect failed: %s\n", strerror(errno));
    return -1;
  }
  announce_ready(1, 1);
  int fwd = 0, ret = 0;
  int rc = lexis_wintun_bridge_pump(life, (lexis_wintun_sock)fd, &fwd, &ret);
  printf("bridge-pump forwarded=%d returned=%d rc=%d\n", fwd, ret, rc);
  fflush(stdout);
  close(fd);
  return rc;
}
#endif

int main(int argc, char **argv) {
  const char *dll = 0;
  const char *arch = "amd64";
  const char *bridge = 0;
  const char *adapter = "lexis";
  const char *injects[MAX_INJECT];
  int ninject = 0;
  int allow_native = 0;
  int create_adapter = 0;
  int host_test = 0;
  int require_sig = 0;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--allow-native") == 0) allow_native = 1;
    else if (strcmp(argv[i], "--create-adapter") == 0) create_adapter = 1;
    else if (strcmp(argv[i], "--host-test") == 0) host_test = 1;
    else if (strcmp(argv[i], "--require-authenticode") == 0) require_sig = 1;
    else if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) arch = argv[++i];
    else if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc) dll = argv[++i];
    else if (strcmp(argv[i], "--bridge") == 0 && i + 1 < argc) bridge = argv[++i];
    else if (strcmp(argv[i], "--adapter-name") == 0 && i + 1 < argc) adapter = argv[++i];
    else if (strcmp(argv[i], "--inject") == 0 && i + 1 < argc) {
      if (ninject >= MAX_INJECT) {
        fprintf(stderr, "too many --inject files\n");
        return 2;
      }
      injects[ninject++] = argv[++i];
    } else if (argv[i][0] != '-') dll = argv[i];
    else {
      fprintf(stderr, "usage: lexis-wintun-helper [--dll path] [--host-test] [--bridge 127.0.0.1:17891] [--inject file]...\n");
      return 2;
    }
  }
  printf("helper %s host-test %d allow-native %d create-adapter %d\n", LEXIS_WINTUN_VERSION, host_test, allow_native,
         create_adapter);
  fflush(stdout);
  if (dll) {
    char hex[65] = {0};
    char err[256] = {0};
    int vr = lexis_wintun_verify_dll(dll, arch, hex, err, sizeof(err));
    printf("verify %d %s\n", vr, err);
    fflush(stdout);
    if (vr != LEXIS_WINTUN_OK && !host_test) return vr;
    int sr = lexis_wintun_verify_authenticode(dll, err, sizeof(err));
    printf("authenticode %d %s\n", sr, err);
    fflush(stdout);
    if (require_sig && sr != LEXIS_WINTUN_OK) return sr;
  }
  if (!host_test) {
#ifdef _WIN32
    if (allow_native && create_adapter) {
      if (!dll) {
        fprintf(stderr, "native lifecycle requires --dll\n");
        return 2;
      }
      return lexis_wintun_helper_native_run(dll, arch, adapter, bridge, require_sig);
    }
#endif
    if (allow_native || create_adapter) {
      printf("native lifecycle is compiled into this binary but is not started unless both --allow-native and --create-adapter are set; this default path stops after verify\n");
    }
    printf("not loading a driver, not creating an adapter, not changing routes\n");
    fflush(stdout);
    return 0;
  }

  struct lexis_wintun_host_ops host;
  struct lexis_wintun_ops ops;
  struct lexis_wintun_life life;
  lexis_wintun_host_ops_init(&host);
  for (int i = 0; i < ninject; i++) {
    FILE *f = fopen(injects[i], "rb");
    if (!f) {
      fprintf(stderr, "cannot read inject file\n");
      return 2;
    }
    uint8_t buf[2048];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n < 1 || lexis_wintun_host_ops_inject(&host, buf, (uint32_t)n) != 0) return 2;
  }
  lexis_wintun_host_ops_install(&host, &ops);
  char err[256] = {0};
  lexis_wintun_life_init(&life, &ops);
  if (lexis_wintun_life_create(&life, adapter, "Lexis", err, sizeof(err)) != 0) {
    fprintf(stderr, "create: %s\n", err);
    lexis_wintun_life_cleanup(&life);
    return 1;
  }
  if (lexis_wintun_life_start(&life, LEXIS_WINTUN_MIN_RING, err, sizeof(err)) != 0) {
    fprintf(stderr, "start: %s\n", err);
    lexis_wintun_life_cleanup(&life);
    return 1;
  }
  printf("host-test lifecycle session_up created=%d\n", life.created_adapter);
  fflush(stdout);

#ifndef _WIN32
  if (bridge) {
    int pr = pump_bridge_posix(&life, bridge);
    lexis_wintun_life_cleanup(&life);
    printf("host-test cleanup_ran=%d adapter_alive=%d session_alive=%d log=%d\n", life.cleanup_ran, host.adapter_alive,
           host.session_alive, host.nlog);
    fflush(stdout);
    return (pr == 0 && life.cleanup_ran && !host.adapter_alive && !host.session_alive) ? 0 : 1;
  }
  announce_ready(1, 0);
#else
  if (bridge) {
    int pr = pump_bridge_win(&life, bridge);
    lexis_wintun_life_cleanup(&life);
    printf("host-test cleanup_ran=%d adapter_alive=%d session_alive=%d log=%d\n", life.cleanup_ran, host.adapter_alive,
           host.session_alive, host.nlog);
    fflush(stdout);
    return (pr == 0 && life.cleanup_ran && !host.adapter_alive && !host.session_alive) ? 0 : 1;
  }
  announce_ready(1, 0);
  (void)parse_bridge;
#endif
  lexis_wintun_life_cleanup(&life);
  printf("host-test cleanup_ran=%d adapter_alive=%d session_alive=%d log=%d\n", life.cleanup_ran, host.adapter_alive,
         host.session_alive, host.nlog);
  fflush(stdout);
  return (life.cleanup_ran && !host.adapter_alive && !host.session_alive) ? 0 : 1;
}
