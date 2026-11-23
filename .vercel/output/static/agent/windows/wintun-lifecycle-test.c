#include "wintun-host-ops.h"
#include "wintun-ipc.h"
#include "wintun-session.h"
#include "wintun-signature.h"

#include <stdio.h>
#include <string.h>

static int fail = 0;
static void expect(int cond, const char *msg) {
  if (!cond) {
    fprintf(stderr, "FAIL %s\n", msg);
    fail = 1;
  }
}

int main(void) {
  char err[128] = {0};
  int ar = lexis_wintun_verify_authenticode("/tmp/x/wintun.dll", err, sizeof(err));
  expect(ar == LEXIS_WINTUN_ERR_AUTHENTICODE_UNAVAILABLE, "authenticode unavailable on this host");

  expect(lexis_wintun_capacity_ok(LEXIS_WINTUN_MIN_RING), "min cap");
  expect(!lexis_wintun_capacity_ok(LEXIS_WINTUN_MIN_RING + 1), "non power of two");
  expect(!lexis_wintun_capacity_ok(32), "too small");

  struct lexis_wintun_host_ops host;
  struct lexis_wintun_ops ops;
  struct lexis_wintun_life life;
  lexis_wintun_host_ops_init(&host);
  uint8_t pkt[20];
  memset(pkt, 0, sizeof(pkt));
  pkt[0] = 0x45;
  lexis_wintun_host_ops_inject(&host, pkt, 20);
  lexis_wintun_host_ops_install(&host, &ops);
  lexis_wintun_life_init(&life, &ops);
  expect(lexis_wintun_life_create(&life, "lexis", "Lexis", err, sizeof(err)) == 0, "create");
  expect(life.created_adapter == 1, "created flag");
  expect(lexis_wintun_life_start(&life, LEXIS_WINTUN_MIN_RING, err, sizeof(err)) == 0, "start");
  uint32_t sz = 0;
  const uint8_t *got = lexis_wintun_life_receive(&life, &sz);
  expect(got && sz == 20 && got[0] == 0x45, "receive");
  lexis_wintun_life_release(&life, got);
  uint8_t reply[20];
  memset(reply, 7, sizeof(reply));
  expect(lexis_wintun_life_send(&life, reply, 20, err, sizeof(err)) == 0, "send");
  expect(host.outbound_n == 1 && host.outbound[0][0] == 7, "outbound recorded");
  lexis_wintun_life_cleanup(&life);
  expect(life.cleanup_ran == 1, "cleanup");
  expect(host.adapter_alive == 0 && host.session_alive == 0, "resources released");
  expect(lexis_wintun_life_receive(&life, &sz) == 0, "receive after cleanup");

  /* Mid-failure: create then cleanup without start still closes the adapter. */
  struct lexis_wintun_host_ops host2;
  struct lexis_wintun_ops ops2;
  struct lexis_wintun_life life2;
  lexis_wintun_host_ops_init(&host2);
  lexis_wintun_host_ops_install(&host2, &ops2);
  lexis_wintun_life_init(&life2, &ops2);
  expect(lexis_wintun_life_open(&life2, "lexis", err, sizeof(err)) == 0, "open");
  expect(life2.created_adapter == 0, "opened not created");
  expect(lexis_wintun_life_start(&life2, 12345, err, sizeof(err)) == LEXIS_WINTUN_ERR_CAPACITY, "bad cap");
  lexis_wintun_life_cleanup(&life2);
  expect(host2.adapter_alive == 0, "open+failed start still closes adapter");
  lexis_wintun_life_cleanup(&life2);
  expect(life2.cleanup_ran == 1, "idempotent cleanup");

  uint8_t frame[64];
  size_t wn = 0;
  uint8_t body[4] = {1, 2, 3, 4};
  expect(lexis_wintun_ipc_frame(body, 4, frame, sizeof(frame), &wn) == 0 && wn == 6, "frame");
  expect(frame[0] == 0 && frame[1] == 4, "be length");
  struct lexis_wintun_ipc_dec dec;
  lexis_wintun_ipc_dec_init(&dec);
  const uint8_t *outp = 0;
  uint32_t outn = 0;
  expect(lexis_wintun_ipc_push(&dec, frame, 3, &outp, &outn) == 0, "partial");
  expect(lexis_wintun_ipc_push(&dec, frame + 3, wn - 3, &outp, &outn) == 1 && outn == 4 && outp[3] == 4, "complete");
  lexis_wintun_ipc_consume(&dec);
  expect(dec.len == 0, "consumed");
  uint8_t bad[2] = {0, 0};
  lexis_wintun_ipc_dec_init(&dec);
  expect(lexis_wintun_ipc_push(&dec, bad, 2, &outp, &outn) == -1, "zero length rejected");

  int open_create = 0, start = 0, end = 0, close = 0, recv = 0, sendp = 0;
  for (int i = 0; i < host.nlog; i++) {
    if (strcmp(host.log[i], "CreateAdapter") == 0) open_create = 1;
    if (strcmp(host.log[i], "StartSession") == 0) start = 1;
    if (strcmp(host.log[i], "EndSession") == 0) end = 1;
    if (strcmp(host.log[i], "CloseAdapter") == 0) close = 1;
    if (strcmp(host.log[i], "ReceivePacket") == 0) recv = 1;
    if (strcmp(host.log[i], "SendPacket") == 0) sendp = 1;
  }
  expect(open_create && start && recv && sendp && end && close, "official API sequence recorded");
  if (fail) return 1;
  puts("wintun-lifecycle-test ok");
  return 0;
}
