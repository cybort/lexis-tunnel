#include "wintun-host-ops.h"

#include <stdio.h>
#include <string.h>

static void rec(struct lexis_wintun_host_ops *h, const char *msg) {
  if (!h || h->nlog >= 32) return;
  snprintf(h->log[h->nlog], sizeof(h->log[0]), "%s", msg);
  h->nlog += 1;
}

static void *host_create(void *ctx, const char *name, const char *tunnel_type, char *err, size_t errlen) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)name;
  (void)tunnel_type;
  (void)err;
  (void)errlen;
  if (h->adapter_alive) return 0;
  h->adapter_alive = 1;
  h->created = 1;
  rec(h, "CreateAdapter");
  return h;
}
static void *host_open(void *ctx, const char *name, char *err, size_t errlen) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)name;
  (void)err;
  (void)errlen;
  if (h->adapter_alive) return 0;
  h->adapter_alive = 1;
  h->created = 0;
  rec(h, "OpenAdapter");
  return h;
}
static void host_close(void *ctx, void *adapter) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)adapter;
  h->adapter_alive = 0;
  rec(h, "CloseAdapter");
}
static void *host_start(void *ctx, void *adapter, uint32_t capacity, char *err, size_t errlen) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)adapter;
  (void)err;
  (void)errlen;
  if (!h->adapter_alive || h->session_alive) return 0;
  (void)capacity;
  h->session_alive = 1;
  rec(h, "StartSession");
  return h;
}
static void host_end(void *ctx, void *session) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)session;
  h->session_alive = 0;
  rec(h, "EndSession");
}
static const uint8_t *host_recv(void *ctx, void *session, uint32_t *size) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)session;
  if (size) *size = 0;
  if (!h->session_alive || h->inbound_r >= h->inbound_n) return 0;
  int i = h->inbound_r++;
  if (size) *size = h->inbound_len[i];
  rec(h, "ReceivePacket");
  return h->inbound[i];
}
static void host_release(void *ctx, void *session, const uint8_t *pkt) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)session;
  (void)pkt;
  rec(h, "ReleaseReceivePacket");
}
static uint8_t *host_alloc(void *ctx, void *session, uint32_t size) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)session;
  if (!h->session_alive || size > 2048 || h->sendslot >= 8) return 0;
  int i = h->sendslot++;
  h->sendlen[i] = size;
  rec(h, "AllocateSendPacket");
  return h->sendbuf[i];
}
static void host_send(void *ctx, void *session, uint8_t *pkt) {
  struct lexis_wintun_host_ops *h = ctx;
  (void)session;
  if (h->outbound_n >= 8) return;
  int slot = -1;
  for (int i = 0; i < h->sendslot; i++) {
    if (h->sendbuf[i] == pkt) slot = i;
  }
  if (slot < 0) return;
  memcpy(h->outbound[h->outbound_n], pkt, h->sendlen[slot]);
  h->outbound_len[h->outbound_n] = h->sendlen[slot];
  h->outbound_n += 1;
  rec(h, "SendPacket");
}

void lexis_wintun_host_ops_init(struct lexis_wintun_host_ops *h) {
  if (!h) return;
  memset(h, 0, sizeof(*h));
}

int lexis_wintun_host_ops_inject(struct lexis_wintun_host_ops *h, const uint8_t *pkt, uint32_t size) {
  if (!h || !pkt || size < 1 || size > 2048 || h->inbound_n >= 8) return -1;
  memcpy(h->inbound[h->inbound_n], pkt, size);
  h->inbound_len[h->inbound_n] = size;
  h->inbound_n += 1;
  return 0;
}

void lexis_wintun_host_ops_install(struct lexis_wintun_host_ops *h, struct lexis_wintun_ops *ops) {
  if (!h || !ops) return;
  memset(ops, 0, sizeof(*ops));
  ops->ctx = h;
  ops->create_adapter = host_create;
  ops->open_adapter = host_open;
  ops->close_adapter = host_close;
  ops->start_session = host_start;
  ops->end_session = host_end;
  ops->receive = host_recv;
  ops->release = host_release;
  ops->alloc_send = host_alloc;
  ops->send = host_send;
}
