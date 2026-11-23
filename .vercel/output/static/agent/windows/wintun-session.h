#pragma once
#include "wintun-api.h"
#include <stddef.h>
#include <stdint.h>

/* Backend operations used by the lifecycle orchestrator. Official Wintun
 * function pointers are one backend; tests may install a recorded vtable.
 * This is the real Create/Open/Start/Recv/Send/End/Close sequence, not a
 * keyword stub. Default agent startup must not run a native backend.
 */
struct lexis_wintun_ops {
  void *ctx;
  void *(*create_adapter)(void *ctx, const char *name, const char *tunnel_type, char *err, size_t errlen);
  void *(*open_adapter)(void *ctx, const char *name, char *err, size_t errlen);
  void (*close_adapter)(void *ctx, void *adapter);
  void *(*start_session)(void *ctx, void *adapter, uint32_t capacity, char *err, size_t errlen);
  void (*end_session)(void *ctx, void *session);
  const uint8_t *(*receive)(void *ctx, void *session, uint32_t *size);
  void (*release)(void *ctx, void *session, const uint8_t *pkt);
  uint8_t *(*alloc_send)(void *ctx, void *session, uint32_t size);
  void (*send)(void *ctx, void *session, uint8_t *pkt);
};

enum lexis_wintun_life_state {
  LEXIS_WINTUN_LIFE_IDLE = 0,
  LEXIS_WINTUN_LIFE_ADAPTER = 1,
  LEXIS_WINTUN_LIFE_SESSION = 2,
  LEXIS_WINTUN_LIFE_CLEANED = 3
};

struct lexis_wintun_life {
  enum lexis_wintun_life_state state;
  struct lexis_wintun_ops ops;
  void *adapter;
  void *session;
  int created_adapter; /* 1 = CreateAdapter, 0 = OpenAdapter */
  int cleanup_ran;
};

void lexis_wintun_life_init(struct lexis_wintun_life *life, const struct lexis_wintun_ops *ops);
int lexis_wintun_life_create(struct lexis_wintun_life *life, const char *name, const char *tunnel_type, char *err,
                             size_t errlen);
int lexis_wintun_life_open(struct lexis_wintun_life *life, const char *name, char *err, size_t errlen);
int lexis_wintun_life_start(struct lexis_wintun_life *life, uint32_t capacity, char *err, size_t errlen);
const uint8_t *lexis_wintun_life_receive(struct lexis_wintun_life *life, uint32_t *size);
void lexis_wintun_life_release(struct lexis_wintun_life *life, const uint8_t *pkt);
int lexis_wintun_life_send(struct lexis_wintun_life *life, const uint8_t *pkt, uint32_t size, char *err, size_t errlen);
/* Idempotent. Ends the session if started, closes the adapter if opened, always
 * leaves the object cleaned. Does not call WintunDeleteDriver. */
void lexis_wintun_life_cleanup(struct lexis_wintun_life *life);
int lexis_wintun_capacity_ok(uint32_t capacity);
