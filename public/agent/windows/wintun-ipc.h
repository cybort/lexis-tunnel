#pragma once
#include <stddef.h>
#include <stdint.h>
#define LEXIS_WINTUN_IPC_MAX 65535
struct lexis_wintun_ipc_dec {
  uint8_t buf[2 + LEXIS_WINTUN_IPC_MAX];
  size_t len;
};
/* Existing agent packet-bridge framing: 2-byte big-endian length, then the L3 packet. */
int lexis_wintun_ipc_frame(const uint8_t *pkt, uint32_t size, uint8_t *out, size_t outcap, size_t *written);
/* Push bytes into a decoder; returns 1 if a complete packet was produced, 0 if more data
 * is needed, -1 on error. After a 1, call again with n=0 to drain already-buffered frames. */
int lexis_wintun_ipc_push(struct lexis_wintun_ipc_dec *dec, const uint8_t *data, size_t n, const uint8_t **pkt,
                          uint32_t *size);
void lexis_wintun_ipc_dec_init(struct lexis_wintun_ipc_dec *dec);
void lexis_wintun_ipc_consume(struct lexis_wintun_ipc_dec *dec);

struct lexis_wintun_life;
#ifdef _WIN32
typedef uintptr_t lexis_wintun_sock;
#else
typedef int lexis_wintun_sock;
#endif
/* Bidirectional 2-byte-length pump: session receive -> socket, socket -> session send.
 * Copies a received packet and releases the borrow before writing the socket (same
 * ownership contract as the JS pump). Each loop drains IPC even when the session
 * queue is non-empty and sends at most one pending frame, so a busy receive queue
 * cannot starve return packets. This is the packet-bridge protocol, not evidence
 * that Wintun.sys ran. Returns 0 on peer close, -1 on error.
 * Call only after the session is up and the socket is connected.
 */
int lexis_wintun_bridge_pump(struct lexis_wintun_life *life, lexis_wintun_sock fd, int *forwarded, int *returned);
