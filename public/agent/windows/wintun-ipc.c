#include "wintun-ipc.h"
#include "wintun-api.h"

#include <string.h>

void lexis_wintun_ipc_dec_init(struct lexis_wintun_ipc_dec *dec) {
  if (dec) dec->len = 0;
}

int lexis_wintun_ipc_frame(const uint8_t *pkt, uint32_t size, uint8_t *out, size_t outcap, size_t *written) {
  if (written) *written = 0;
  if (!pkt || size < 1 || size > LEXIS_WINTUN_IPC_MAX || !out) return LEXIS_WINTUN_ERR_IPC;
  if (outcap < (size_t)size + 2) return LEXIS_WINTUN_ERR_IPC;
  out[0] = (uint8_t)((size >> 8) & 0xff);
  out[1] = (uint8_t)(size & 0xff);
  memcpy(out + 2, pkt, size);
  if (written) *written = (size_t)size + 2;
  return LEXIS_WINTUN_OK;
}

int lexis_wintun_ipc_push(struct lexis_wintun_ipc_dec *dec, const uint8_t *data, size_t n, const uint8_t **pkt,
                          uint32_t *size) {
  if (!dec || !pkt || !size) return -1;
  *pkt = 0;
  *size = 0;
  if (n && data) {
    if (dec->len + n > sizeof(dec->buf)) return -1;
    memcpy(dec->buf + dec->len, data, n);
    dec->len += n;
  }
  if (dec->len < 2) return 0;
  uint32_t need = ((uint32_t)dec->buf[0] << 8) | (uint32_t)dec->buf[1];
  if (need < 1 || need > LEXIS_WINTUN_IPC_MAX) return -1;
  if (dec->len < 2 + need) return 0;
  *pkt = dec->buf + 2;
  *size = need;
  return 1;
}

/* Consume the packet previously returned by push (must be called before the next push). */
void lexis_wintun_ipc_consume(struct lexis_wintun_ipc_dec *dec) {
  if (!dec || dec->len < 2) return;
  uint32_t need = ((uint32_t)dec->buf[0] << 8) | (uint32_t)dec->buf[1];
  size_t used = 2 + (size_t)need;
  if (dec->len < used) return;
  memmove(dec->buf, dec->buf + used, dec->len - used);
  dec->len -= used;
}

#include "wintun-session.h"
#include <stdlib.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <errno.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#endif

#ifdef _WIN32
#define LEXIS_BR_SEND(fd, buf, n) send((SOCKET)(fd), (const char *)(buf), (int)(n), 0)
#define LEXIS_BR_RECV(fd, buf, n) recv((SOCKET)(fd), (char *)(buf), (int)(n), 0)
#else
#define LEXIS_BR_SEND(fd, buf, n) write((int)(fd), (buf), (size_t)(n))
#define LEXIS_BR_RECV(fd, buf, n) read((int)(fd), (buf), (size_t)(n))
#endif

static int br_set_nonblock(lexis_wintun_sock fd) {
#ifdef _WIN32
  u_long n = 1;
  return ioctlsocket((SOCKET)fd, FIONBIO, &n) == 0 ? 0 : -1;
#else
  int fl = fcntl((int)fd, F_GETFL, 0);
  if (fl < 0) return -1;
  return fcntl((int)fd, F_SETFL, fl | O_NONBLOCK);
#endif
}

static int br_wouldblock(int n) {
  if (n >= 0) return 0;
#ifdef _WIN32
  return WSAGetLastError() == WSAEWOULDBLOCK;
#else
  return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static int br_wait_rw(lexis_wintun_sock fd, int want_read, int want_write, int timeout_ms, int *can_read, int *can_write) {
  if (can_read) *can_read = 0;
  if (can_write) *can_write = 0;
  fd_set rfds, wfds;
  struct timeval tv;
  FD_ZERO(&rfds);
  FD_ZERO(&wfds);
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
  if (want_read) FD_SET((SOCKET)fd, &rfds);
  if (want_write) FD_SET((SOCKET)fd, &wfds);
  int ev = select(0, want_read ? &rfds : NULL, want_write ? &wfds : NULL, NULL, &tv);
  if (ev > 0) {
    if (can_read && want_read && FD_ISSET((SOCKET)fd, &rfds)) *can_read = 1;
    if (can_write && want_write && FD_ISSET((SOCKET)fd, &wfds)) *can_write = 1;
  }
  return ev;
#else
  if (want_read) FD_SET(fd, &rfds);
  if (want_write) FD_SET(fd, &wfds);
  int ev = select((int)fd + 1, want_read ? &rfds : NULL, want_write ? &wfds : NULL, NULL, &tv);
  if (ev > 0) {
    if (can_read && want_read && FD_ISSET(fd, &rfds)) *can_read = 1;
    if (can_write && want_write && FD_ISSET(fd, &wfds)) *can_write = 1;
  }
  return ev;
#endif
}

/* Non-blocking send of the remaining suffix. Returns 1 if complete, 0 if would block, -1 on error. */
static int br_send_some(lexis_wintun_sock fd, const uint8_t *buf, size_t n, size_t *off) {
  while (*off < n) {
    int w = (int)LEXIS_BR_SEND(fd, buf + *off, n - *off);
    if (w > 0) {
      *off += (size_t)w;
      continue;
    }
    if (br_wouldblock(w)) return 0;
    return -1;
  }
  return 1;
}

static int br_drain_ipc(struct lexis_wintun_life *life, struct lexis_wintun_ipc_dec *dec, lexis_wintun_sock fd,
                        int *returned, char *err, size_t errlen) {
  uint8_t in[4096];
  int rn = (int)LEXIS_BR_RECV(fd, in, sizeof(in));
  if (rn == 0) return -2;
  if (rn < 0) return br_wouldblock(rn) ? 0 : -1;
  const uint8_t *outp = 0;
  uint32_t outn = 0;
  int st = lexis_wintun_ipc_push(dec, in, (size_t)rn, &outp, &outn);
  while (st == 1) {
    if (lexis_wintun_life_send(life, outp, outn, err, errlen) != 0) return -1;
    if (returned) (*returned)++;
    lexis_wintun_ipc_consume(dec);
    st = lexis_wintun_ipc_push(dec, 0, 0, &outp, &outn);
  }
  return st < 0 ? -1 : 0;
}

int lexis_wintun_bridge_pump(struct lexis_wintun_life *life, lexis_wintun_sock fd, int *forwarded, int *returned) {
  if (!life) return -1;
  if (forwarded) *forwarded = 0;
  if (returned) *returned = 0;
  if (br_set_nonblock(fd) != 0) return -1;
  struct lexis_wintun_ipc_dec dec;
  lexis_wintun_ipc_dec_init(&dec);
  uint8_t *frame = (uint8_t *)malloc(2 + LEXIS_WINTUN_IPC_MAX);
  if (!frame) return -1;
  size_t pending_len = 0;
  size_t pending_off = 0;
  int have_pending = 0;
  char err[256];
  for (;;) {
    /* Poll IPC every iteration, including when the session queue is still non-empty. */
    int can_read = 0, can_write = 0;
    int ev = br_wait_rw(fd, 1, 0, 0, &can_read, &can_write);
    if (ev < 0) {
#ifdef _WIN32
      free(frame);
      return -1;
#else
      if (errno == EINTR) continue;
      free(frame);
      return -1;
#endif
    }
    if (can_read) {
      int d = br_drain_ipc(life, &dec, fd, returned, err, sizeof(err));
      if (d == -2) { free(frame); return 0; }
      if (d < 0) { free(frame); return -1; }
    }

    if (!have_pending) {
      uint32_t sz = 0;
      const uint8_t *pkt = lexis_wintun_life_receive(life, &sz);
      if (pkt) {
        if (sz > 0 && sz <= LEXIS_WINTUN_IPC_MAX) {
          uint8_t *owned = (uint8_t *)malloc(sz);
          if (!owned) {
            lexis_wintun_life_release(life, pkt);
            free(frame);
            return -1;
          }
          memcpy(owned, pkt, sz);
          lexis_wintun_life_release(life, pkt);
          if (lexis_wintun_ipc_frame(owned, sz, frame, 2 + LEXIS_WINTUN_IPC_MAX, &pending_len) != 0) {
            free(owned);
            free(frame);
            return -1;
          }
          free(owned);
          pending_off = 0;
          have_pending = 1;
        } else {
          lexis_wintun_life_release(life, pkt);
        }
      }
    }

    if (have_pending) {
      int s = br_send_some(fd, frame, pending_len, &pending_off);
      if (s < 0) { free(frame); return -1; }
      if (s == 1) {
        have_pending = 0;
        pending_len = pending_off = 0;
        if (forwarded) (*forwarded)++;
        continue;
      }
      ev = br_wait_rw(fd, 1, 1, 50, &can_read, &can_write);
      if (ev < 0) {
#ifdef _WIN32
        free(frame);
        return -1;
#else
        if (errno == EINTR) continue;
        free(frame);
        return -1;
#endif
      }
      if (can_read) {
        int d = br_drain_ipc(life, &dec, fd, returned, err, sizeof(err));
        if (d == -2) { free(frame); return 0; }
        if (d < 0) { free(frame); return -1; }
      }
      continue;
    }

    ev = br_wait_rw(fd, 1, 0, 50, &can_read, &can_write);
    if (ev < 0) {
#ifdef _WIN32
      free(frame);
      return -1;
#else
      if (errno == EINTR) continue;
      free(frame);
      return -1;
#endif
    }
    if (ev == 0) continue;
    if (can_read) {
      int d = br_drain_ipc(life, &dec, fd, returned, err, sizeof(err));
      if (d == -2) { free(frame); return 0; }
      if (d < 0) { free(frame); return -1; }
    }
  }
}
