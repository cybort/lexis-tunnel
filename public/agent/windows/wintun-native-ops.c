/* Windows backend that calls the official bound API. Not compiled into Linux
 * tests. Never invoked by default agent startup in this phase.
 */
#include "wintun-native-ops.h"
#include "wintun-session.h"

#ifdef _WIN32
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static wchar_t *to_wide(const char *s) {
  if (!s) return 0;
  int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
  if (n <= 1) return 0;
  wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
  if (!w) return 0;
  MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
  return w;
}

static void *nat_create(void *ctx, const char *name, const char *tunnel_type, char *err, size_t errlen) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (!n || !n->api || !n->api->CreateAdapter) return 0;
  wchar_t *wname = to_wide(name);
  wchar_t *wtype = to_wide(tunnel_type ? tunnel_type : "Lexis");
  if (!wname || !wtype) {
    free(wname);
    free(wtype);
    if (err && errlen) snprintf(err, errlen, "adapter name conversion failed");
    return 0;
  }
  WINTUN_ADAPTER_HANDLE h = n->api->CreateAdapter(wname, wtype, NULL);
  free(wname);
  free(wtype);
  if (!h && err && errlen) snprintf(err, errlen, "WintunCreateAdapter failed, GetLastError=%lu", GetLastError());
  return (void *)h;
}
static void *nat_open(void *ctx, const char *name, char *err, size_t errlen) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (!n || !n->api || !n->api->OpenAdapter) return 0;
  wchar_t *wname = to_wide(name);
  if (!wname) return 0;
  WINTUN_ADAPTER_HANDLE h = n->api->OpenAdapter(wname);
  free(wname);
  if (!h && err && errlen) snprintf(err, errlen, "WintunOpenAdapter failed, GetLastError=%lu", GetLastError());
  return (void *)h;
}
static void nat_close(void *ctx, void *adapter) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (n && n->api && n->api->CloseAdapter) n->api->CloseAdapter((WINTUN_ADAPTER_HANDLE)adapter);
}
static void *nat_start(void *ctx, void *adapter, uint32_t capacity, char *err, size_t errlen) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (!n || !n->api || !n->api->StartSession) return 0;
  WINTUN_SESSION_HANDLE s = n->api->StartSession((WINTUN_ADAPTER_HANDLE)adapter, capacity);
  if (!s && err && errlen) snprintf(err, errlen, "WintunStartSession failed, GetLastError=%lu", GetLastError());
  return (void *)s;
}
static void nat_end(void *ctx, void *session) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (n && n->api && n->api->EndSession) n->api->EndSession((WINTUN_SESSION_HANDLE)session);
}
static const uint8_t *nat_recv(void *ctx, void *session, uint32_t *size) {
  struct lexis_wintun_native_ctx *n = ctx;
  DWORD nread = 0;
  if (size) *size = 0;
  if (!n || !n->api || !n->api->ReceivePacket) return 0;
  BYTE *p = n->api->ReceivePacket((WINTUN_SESSION_HANDLE)session, &nread);
  if (!p) return 0;
  if (size) *size = (uint32_t)nread;
  return (const uint8_t *)p;
}
static void nat_release(void *ctx, void *session, const uint8_t *pkt) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (n && n->api && n->api->ReleaseReceivePacket) n->api->ReleaseReceivePacket((WINTUN_SESSION_HANDLE)session, pkt);
}
static uint8_t *nat_alloc(void *ctx, void *session, uint32_t size) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (!n || !n->api || !n->api->AllocateSendPacket) return 0;
  return (uint8_t *)n->api->AllocateSendPacket((WINTUN_SESSION_HANDLE)session, size);
}
static void nat_send(void *ctx, void *session, uint8_t *pkt) {
  struct lexis_wintun_native_ctx *n = ctx;
  if (n && n->api && n->api->SendPacket) n->api->SendPacket((WINTUN_SESSION_HANDLE)session, pkt);
}

void lexis_wintun_native_ops_install(struct lexis_wintun_native_ctx *ctx, struct lexis_wintun_api *api,
                                     struct lexis_wintun_ops *ops) {
  if (!ctx || !api || !ops) return;
  ctx->api = api;
  memset(ops, 0, sizeof(*ops));
  ops->ctx = ctx;
  ops->create_adapter = nat_create;
  ops->open_adapter = nat_open;
  ops->close_adapter = nat_close;
  ops->start_session = nat_start;
  ops->end_session = nat_end;
  ops->receive = nat_recv;
  ops->release = nat_release;
  ops->alloc_send = nat_alloc;
  ops->send = nat_send;
}
#endif
