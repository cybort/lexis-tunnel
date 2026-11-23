#pragma once
#include "wintun-session.h"
/* In-process recorded backend for host tests and Linux builds.
 * It is not official Wintun and must not be described as a running Wintun path.
 */
struct lexis_wintun_host_ops {
  struct lexis_wintun_ops ops;
  char log[32][80];
  int nlog;
  int adapter_alive;
  int session_alive;
  int created;
  uint8_t inbound[8][2048];
  uint32_t inbound_len[8];
  int inbound_n;
  int inbound_r;
  uint8_t outbound[8][2048];
  uint32_t outbound_len[8];
  int outbound_n;
  uint8_t sendbuf[8][2048];
  uint32_t sendlen[8];
  int sendslot;
};
void lexis_wintun_host_ops_init(struct lexis_wintun_host_ops *h);
int lexis_wintun_host_ops_inject(struct lexis_wintun_host_ops *h, const uint8_t *pkt, uint32_t size);
void lexis_wintun_host_ops_install(struct lexis_wintun_host_ops *h, struct lexis_wintun_ops *ops);
