#pragma once
#include "wintun-api.h"
#include <stddef.h>
#include <stdint.h>
/* Owner-PID lookup from a 5-tuple + direction. A packet is not a PID.
 * Unknown, ambiguous, raced, permission-denied, or unsupported results
 * must not invent a PID. This is compiled, not executed, on this host.
 */
enum lexis_wintun_flow_dir { LEXIS_WINTUN_DIR_OUTBOUND = 1, LEXIS_WINTUN_DIR_INBOUND = 2 };
enum lexis_wintun_pid_status {
  LEXIS_WINTUN_PID_MATCHED = 0,
  LEXIS_WINTUN_PID_UNKNOWN = 1,
  LEXIS_WINTUN_PID_AMBIGUOUS = 2,
  LEXIS_WINTUN_PID_RACED = 3,
  LEXIS_WINTUN_PID_PERMISSION = 4,
  LEXIS_WINTUN_PID_UNSUPPORTED = 5,
  LEXIS_WINTUN_PID_INCOMPLETE = 6
};
struct lexis_wintun_flow {
  int af; /* 4 or 6 */
  int proto; /* 6 = TCP, 17 = UDP */
  enum lexis_wintun_flow_dir direction;
  /* Addresses as presentation strings; ports in host byte order. */
  char local_addr[64];
  char remote_addr[64];
  uint16_t local_port;
  uint16_t remote_port;
};
int lexis_wintun_lookup_owner_pid(const struct lexis_wintun_flow *flow, uint32_t *pid, int *status, char *err,
                                  size_t errlen);
