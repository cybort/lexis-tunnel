/* Host-test: a never-empty session queue must not starve IPC replies.
 * Not evidence that Wintun.sys ran. */
#define _GNU_SOURCE
#include "wintun-ipc.h"
#include "wintun-host-ops.h"
#include "wintun-session.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>

#define NPKT 40
#define PSZ 200
#define QCAP 64

struct qops {
  uint8_t inbound[QCAP][2048];
  uint32_t inbound_len[QCAP];
  int inbound_n;
  int inbound_r;
  uint8_t outbound[QCAP][2048];
  uint32_t outbound_len[QCAP];
  int outbound_n;
  uint8_t sendbuf[QCAP][2048];
  uint32_t sendlen[QCAP];
  int sendslot;
  int adapter_alive;
  int session_alive;
};

static void *q_create(void *ctx, const char *name, const char *tunnel_type, char *err, size_t errlen) {
  struct qops *h = ctx;
  (void)name;
  (void)tunnel_type;
  (void)err;
  (void)errlen;
  h->adapter_alive = 1;
  return h;
}
static void *q_open(void *ctx, const char *name, char *err, size_t errlen) {
  struct qops *h = ctx;
  (void)name;
  (void)err;
  (void)errlen;
  h->adapter_alive = 1;
  return h;
}
static void q_close(void *ctx, void *adapter) {
  (void)adapter;
  ((struct qops *)ctx)->adapter_alive = 0;
}
static void *q_start(void *ctx, void *adapter, uint32_t capacity, char *err, size_t errlen) {
  struct qops *h = ctx;
  (void)adapter;
  (void)capacity;
  (void)err;
  (void)errlen;
  h->session_alive = 1;
  return h;
}
static void q_end(void *ctx, void *session) {
  (void)session;
  ((struct qops *)ctx)->session_alive = 0;
}
static const uint8_t *q_recv(void *ctx, void *session, uint32_t *size) {
  struct qops *h = ctx;
  (void)session;
  if (size) *size = 0;
  if (!h->session_alive || h->inbound_r >= h->inbound_n) return 0;
  int i = h->inbound_r++;
  if (size) *size = h->inbound_len[i];
  return h->inbound[i];
}
static void q_release(void *ctx, void *session, const uint8_t *pkt) {
  (void)ctx;
  (void)session;
  (void)pkt;
}
static uint8_t *q_alloc(void *ctx, void *session, uint32_t size) {
  struct qops *h = ctx;
  (void)session;
  if (!h->session_alive || size > 2048 || h->sendslot >= QCAP) return 0;
  int i = h->sendslot++;
  h->sendlen[i] = size;
  return h->sendbuf[i];
}
static void q_send(void *ctx, void *session, uint8_t *pkt) {
  struct qops *h = ctx;
  (void)session;
  if (h->outbound_n >= QCAP) return;
  int slot = -1;
  for (int i = 0; i < h->sendslot; i++) {
    if (h->sendbuf[i] == pkt) slot = i;
  }
  if (slot < 0) return;
  memcpy(h->outbound[h->outbound_n], pkt, h->sendlen[slot]);
  h->outbound_len[h->outbound_n] = h->sendlen[slot];
  h->outbound_n += 1;
}

static void die(const char *m) {
  fprintf(stderr, "FAIL %s errno=%d\n", m, errno);
  exit(1);
}

int main(void) {
  alarm(8);
  struct qops q;
  memset(&q, 0, sizeof(q));
  uint8_t pkt[PSZ];
  memset(pkt, 0x5a, sizeof(pkt));
  for (int i = 0; i < NPKT; i++) {
    pkt[0] = (uint8_t)i;
    memcpy(q.inbound[q.inbound_n], pkt, PSZ);
    q.inbound_len[q.inbound_n] = PSZ;
    q.inbound_n += 1;
  }
  struct lexis_wintun_ops ops;
  memset(&ops, 0, sizeof(ops));
  ops.ctx = &q;
  ops.create_adapter = q_create;
  ops.open_adapter = q_open;
  ops.close_adapter = q_close;
  ops.start_session = q_start;
  ops.end_session = q_end;
  ops.receive = q_recv;
  ops.release = q_release;
  ops.alloc_send = q_alloc;
  ops.send = q_send;
  struct lexis_wintun_life life;
  char err[128];
  lexis_wintun_life_init(&life, &ops);
  if (lexis_wintun_life_create(&life, "lexis", "Lexis", err, sizeof(err)) != 0) die("create");
  if (lexis_wintun_life_start(&life, LEXIS_WINTUN_MIN_RING, err, sizeof(err)) != 0) die("start");

  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) die("socketpair");
  int bufsz = 2048;
  setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
  setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
  setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
  setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));

  uint8_t frame[2 + PSZ];
  frame[0] = (uint8_t)((PSZ >> 8) & 0xff);
  frame[1] = (uint8_t)(PSZ & 0xff);
  memset(frame + 2, 0xa5, PSZ);

  pid_t child = fork();
  if (child < 0) die("fork");
  if (child == 0) {
    alarm(8);
    close(sv[0]);
    int fl = fcntl(sv[1], F_GETFL, 0);
    if (fl < 0 || fcntl(sv[1], F_SETFL, fl | O_NONBLOCK) != 0) _exit(5);
    /* Write a continuous queue of replies while also reading the pump's
     * outbound frames so a fair pump can make progress under backpressure. */
    int written = 0;
    int readn = 0;
    uint8_t rbuf[8192];
    size_t rlen = 0;
    size_t woff = 0;
    while (written < NPKT || readn < NPKT) {
      struct pollfd pfd = { .fd = sv[1], .events = POLLIN };
      if (written < NPKT) pfd.events |= POLLOUT;
      if (poll(&pfd, 1, 1000) < 0) {
        if (errno == EINTR) continue;
        _exit(2);
      }
      if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        if (readn == NPKT && written == NPKT) break;
        /* still try a last read below */
      }
      if ((pfd.revents & POLLOUT) && written < NPKT) {
        ssize_t w = write(sv[1], frame + woff, sizeof(frame) - woff);
        if (w > 0) {
          woff += (size_t)w;
          if (woff == sizeof(frame)) {
            written += 1;
            woff = 0;
          }
        } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
          _exit(2);
        }
      }
      if (pfd.revents & (POLLIN | POLLHUP)) {
        ssize_t r = read(sv[1], rbuf + rlen, sizeof(rbuf) - rlen);
        if (r > 0) {
          rlen += (size_t)r;
          while (rlen >= 2) {
            uint32_t sz = ((uint32_t)rbuf[0] << 8) | rbuf[1];
            if (rlen < 2 + sz) break;
            readn += 1;
            memmove(rbuf, rbuf + 2 + sz, rlen - (2 + sz));
            rlen -= (2 + sz);
          }
        } else if (r == 0) {
          break;
        } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
          _exit(3);
        }
      }
    }
    close(sv[1]);
    _exit(written == NPKT && readn == NPKT ? 0 : 4);
  }
  close(sv[1]);
  int forwarded = 0, returned = 0;
  int rc = lexis_wintun_bridge_pump(&life, sv[0], &forwarded, &returned);
  close(sv[0]);
  int st = 0;
  waitpid(child, &st, 0);
  lexis_wintun_life_cleanup(&life);
  if (rc != 0) {
    fprintf(stderr, "FAIL pump rc=%d forwarded=%d returned=%d\n", rc, forwarded, returned);
    return 1;
  }
  if (forwarded != NPKT || returned != NPKT || q.outbound_n != NPKT) {
    fprintf(stderr, "FAIL counts forwarded=%d returned=%d outbound=%d expected=%d\n", forwarded, returned,
            q.outbound_n, NPKT);
    return 1;
  }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
    fprintf(stderr, "FAIL peer exit status=%d\n", st);
    return 1;
  }
  printf("fair-pump ok forwarded=%d returned=%d (not Wintun.sys)\n", forwarded, returned);
  return 0;
}
