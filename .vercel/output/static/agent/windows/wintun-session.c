#include "wintun-session.h"

#include <stdio.h>
#include <string.h>

int lexis_wintun_capacity_ok(uint32_t capacity) {
  if (capacity < LEXIS_WINTUN_MIN_RING || capacity > LEXIS_WINTUN_MAX_RING) return 0;
  return (capacity & (capacity - 1u)) == 0;
}

void lexis_wintun_life_init(struct lexis_wintun_life *life, const struct lexis_wintun_ops *ops) {
  if (!life) return;
  memset(life, 0, sizeof(*life));
  if (ops) life->ops = *ops;
  life->state = LEXIS_WINTUN_LIFE_IDLE;
}

static int need_ops(struct lexis_wintun_life *life, char *err, size_t errlen) {
  if (!life || !life->ops.create_adapter || !life->ops.open_adapter || !life->ops.close_adapter ||
      !life->ops.start_session || !life->ops.end_session || !life->ops.receive || !life->ops.release ||
      !life->ops.alloc_send || !life->ops.send) {
    if (err && errlen) snprintf(err, errlen, "incomplete Wintun ops table");
    return 0;
  }
  return 1;
}

int lexis_wintun_life_create(struct lexis_wintun_life *life, const char *name, const char *tunnel_type, char *err,
                             size_t errlen) {
  if (!need_ops(life, err, errlen)) return LEXIS_WINTUN_ERR_STATE;
  if (life->state != LEXIS_WINTUN_LIFE_IDLE) {
    if (err && errlen) snprintf(err, errlen, "lifecycle is not idle");
    return LEXIS_WINTUN_ERR_STATE;
  }
  void *adapter = life->ops.create_adapter(life->ops.ctx, name, tunnel_type ? tunnel_type : "Lexis", err, errlen);
  if (!adapter) return LEXIS_WINTUN_ERR_STATE;
  life->adapter = adapter;
  life->created_adapter = 1;
  life->state = LEXIS_WINTUN_LIFE_ADAPTER;
  return LEXIS_WINTUN_OK;
}

int lexis_wintun_life_open(struct lexis_wintun_life *life, const char *name, char *err, size_t errlen) {
  if (!need_ops(life, err, errlen)) return LEXIS_WINTUN_ERR_STATE;
  if (life->state != LEXIS_WINTUN_LIFE_IDLE) {
    if (err && errlen) snprintf(err, errlen, "lifecycle is not idle");
    return LEXIS_WINTUN_ERR_STATE;
  }
  void *adapter = life->ops.open_adapter(life->ops.ctx, name, err, errlen);
  if (!adapter) return LEXIS_WINTUN_ERR_STATE;
  life->adapter = adapter;
  life->created_adapter = 0;
  life->state = LEXIS_WINTUN_LIFE_ADAPTER;
  return LEXIS_WINTUN_OK;
}

int lexis_wintun_life_start(struct lexis_wintun_life *life, uint32_t capacity, char *err, size_t errlen) {
  if (!need_ops(life, err, errlen)) return LEXIS_WINTUN_ERR_STATE;
  if (life->state != LEXIS_WINTUN_LIFE_ADAPTER) {
    if (err && errlen) snprintf(err, errlen, "adapter is not open");
    return LEXIS_WINTUN_ERR_STATE;
  }
  if (!lexis_wintun_capacity_ok(capacity)) {
    if (err && errlen) snprintf(err, errlen, "ring capacity %u is not a valid power of two", capacity);
    return LEXIS_WINTUN_ERR_CAPACITY;
  }
  void *session = life->ops.start_session(life->ops.ctx, life->adapter, capacity, err, errlen);
  if (!session) return LEXIS_WINTUN_ERR_STATE;
  life->session = session;
  life->state = LEXIS_WINTUN_LIFE_SESSION;
  return LEXIS_WINTUN_OK;
}

const uint8_t *lexis_wintun_life_receive(struct lexis_wintun_life *life, uint32_t *size) {
  if (!life || life->state != LEXIS_WINTUN_LIFE_SESSION || !life->ops.receive) {
    if (size) *size = 0;
    return 0;
  }
  return life->ops.receive(life->ops.ctx, life->session, size);
}

void lexis_wintun_life_release(struct lexis_wintun_life *life, const uint8_t *pkt) {
  if (!life || life->state != LEXIS_WINTUN_LIFE_SESSION || !life->ops.release || !pkt) return;
  life->ops.release(life->ops.ctx, life->session, pkt);
}

int lexis_wintun_life_send(struct lexis_wintun_life *life, const uint8_t *pkt, uint32_t size, char *err, size_t errlen) {
  if (!life || life->state != LEXIS_WINTUN_LIFE_SESSION) {
    if (err && errlen) snprintf(err, errlen, "session is not up");
    return LEXIS_WINTUN_ERR_STATE;
  }
  if (!pkt || size < 1 || size > 0xFFFFu) {
    if (err && errlen) snprintf(err, errlen, "invalid send size");
    return LEXIS_WINTUN_ERR_IPC;
  }
  uint8_t *slot = life->ops.alloc_send(life->ops.ctx, life->session, size);
  if (!slot) {
    if (err && errlen) snprintf(err, errlen, "AllocateSendPacket failed");
    return LEXIS_WINTUN_ERR_STATE;
  }
  memcpy(slot, pkt, size);
  life->ops.send(life->ops.ctx, life->session, slot);
  return LEXIS_WINTUN_OK;
}

void lexis_wintun_life_cleanup(struct lexis_wintun_life *life) {
  if (!life) return;
  if (life->session && life->ops.end_session) {
    life->ops.end_session(life->ops.ctx, life->session);
  }
  life->session = 0;
  if (life->adapter && life->ops.close_adapter) {
    /* Official CloseAdapter also removes an adapter created with CreateAdapter. */
    life->ops.close_adapter(life->ops.ctx, life->adapter);
  }
  life->adapter = 0;
  life->created_adapter = 0;
  life->cleanup_ran = 1;
  life->state = LEXIS_WINTUN_LIFE_CLEANED;
}
