#include "wintun-pid.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

static int parse_v4(const char *s, DWORD *out) {
  struct in_addr a;
  if (!s || inet_pton(AF_INET, s, &a) != 1) return -1;
  *out = a.s_addr;
  return 0;
}

static int parse_v6(const char *s, struct in6_addr *out) {
  if (!s || inet_pton(AF_INET6, s, out) != 1) return -1;
  return 0;
}

int lexis_wintun_lookup_owner_pid(const struct lexis_wintun_flow *flow, uint32_t *pid, int *status, char *err,
                                  size_t errlen) {
  if (pid) *pid = 0;
  if (status) *status = LEXIS_WINTUN_PID_INCOMPLETE;
  if (!flow || !flow->local_addr[0] || !flow->remote_addr[0] || flow->local_port == 0 ||
      (flow->direction != LEXIS_WINTUN_DIR_OUTBOUND && flow->direction != LEXIS_WINTUN_DIR_INBOUND)) {
    if (err && errlen) snprintf(err, errlen, "flow key is incomplete; refusing to guess a PID");
    return LEXIS_WINTUN_ERR_PID;
  }
  if (flow->af != 4 && flow->af != 6) {
    if (status) *status = LEXIS_WINTUN_PID_UNSUPPORTED;
    if (err && errlen) snprintf(err, errlen, "address family is unsupported; refusing to guess a PID");
    return LEXIS_WINTUN_ERR_UNSUPPORTED;
  }
  if (flow->proto != 6 && flow->proto != 17) {
    if (status) *status = LEXIS_WINTUN_PID_UNSUPPORTED;
    if (err && errlen) snprintf(err, errlen, "protocol is unsupported; refusing to guess a PID");
    return LEXIS_WINTUN_ERR_UNSUPPORTED;
  }
  /* UDP owner tables have no remote endpoint. A unique local-socket owner may
   * be reported; otherwise fail closed. Do not invent a remote or a PID. */
  ULONG af = flow->af == 6 ? AF_INET6 : AF_INET;
  DWORD found = 0;
  uint32_t first = 0;
  int distinct = 0;
  if (flow->proto == 6) {
    DWORD size = 0;
    DWORD got = GetExtendedTcpTable(NULL, &size, TRUE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (got == ERROR_ACCESS_DENIED) {
      if (status) *status = LEXIS_WINTUN_PID_PERMISSION;
      if (err && errlen) snprintf(err, errlen, "GetExtendedTcpTable permission denied");
      return LEXIS_WINTUN_ERR_PID;
    }
    if (got != ERROR_INSUFFICIENT_BUFFER) {
      if (status) *status = LEXIS_WINTUN_PID_UNKNOWN;
      if (err && errlen) snprintf(err, errlen, "GetExtendedTcpTable failed, winerr=%lu", (unsigned long)got);
      return LEXIS_WINTUN_ERR_IO;
    }
    void *buf = HeapAlloc(GetProcessHeap(), 0, size);
    if (!buf) return LEXIS_WINTUN_ERR_IO;
    got = GetExtendedTcpTable(buf, &size, TRUE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (got == ERROR_ACCESS_DENIED) {
      HeapFree(GetProcessHeap(), 0, buf);
      if (status) *status = LEXIS_WINTUN_PID_PERMISSION;
      if (err && errlen) snprintf(err, errlen, "GetExtendedTcpTable permission denied");
      return LEXIS_WINTUN_ERR_PID;
    }
    if (got != NO_ERROR) {
      HeapFree(GetProcessHeap(), 0, buf);
      if (status) *status = LEXIS_WINTUN_PID_UNKNOWN;
      if (err && errlen) snprintf(err, errlen, "GetExtendedTcpTable failed, winerr=%lu", (unsigned long)got);
      return LEXIS_WINTUN_ERR_IO;
    }
    if (af == AF_INET) {
      MIB_TCPTABLE_OWNER_PID *table = (MIB_TCPTABLE_OWNER_PID *)buf;
      DWORD lip, rip;
      if (parse_v4(flow->local_addr, &lip) != 0 || parse_v4(flow->remote_addr, &rip) != 0) {
        HeapFree(GetProcessHeap(), 0, buf);
        if (status) *status = LEXIS_WINTUN_PID_INCOMPLETE;
        if (err && errlen) snprintf(err, errlen, "IPv4 address is not parseable");
        return LEXIS_WINTUN_ERR_PID;
      }
      UINT16 lp = htons(flow->local_port);
      UINT16 rp = htons(flow->remote_port);
      for (DWORD i = 0; i < table->dwNumEntries; i++) {
        MIB_TCPROW_OWNER_PID *row = &table->table[i];
        if (row->dwLocalAddr == lip && (UINT16)row->dwLocalPort == lp && row->dwRemoteAddr == rip &&
            (UINT16)row->dwRemotePort == rp) {
          found++;
          if (first == 0) first = row->dwOwningPid;
          else if (first != row->dwOwningPid) distinct = 1;
        }
      }
    } else {
      MIB_TCP6TABLE_OWNER_PID *table = (MIB_TCP6TABLE_OWNER_PID *)buf;
      struct in6_addr lip, rip;
      if (parse_v6(flow->local_addr, &lip) != 0 || parse_v6(flow->remote_addr, &rip) != 0) {
        HeapFree(GetProcessHeap(), 0, buf);
        if (status) *status = LEXIS_WINTUN_PID_INCOMPLETE;
        if (err && errlen) snprintf(err, errlen, "IPv6 address is not parseable");
        return LEXIS_WINTUN_ERR_PID;
      }
      UINT16 lp = htons(flow->local_port);
      UINT16 rp = htons(flow->remote_port);
      for (DWORD i = 0; i < table->dwNumEntries; i++) {
        MIB_TCP6ROW_OWNER_PID *row = &table->table[i];
        if (memcmp(row->ucLocalAddr, &lip, 16) == 0 && (UINT16)row->dwLocalPort == lp &&
            memcmp(row->ucRemoteAddr, &rip, 16) == 0 && (UINT16)row->dwRemotePort == rp) {
          found++;
          if (first == 0) first = row->dwOwningPid;
          else if (first != row->dwOwningPid) distinct = 1;
        }
      }
    }
    HeapFree(GetProcessHeap(), 0, buf);
  } else {
    DWORD size = 0;
    DWORD got = GetExtendedUdpTable(NULL, &size, TRUE, af, UDP_TABLE_OWNER_PID, 0);
    if (got == ERROR_ACCESS_DENIED) {
      if (status) *status = LEXIS_WINTUN_PID_PERMISSION;
      if (err && errlen) snprintf(err, errlen, "GetExtendedUdpTable permission denied");
      return LEXIS_WINTUN_ERR_PID;
    }
    if (got != ERROR_INSUFFICIENT_BUFFER) {
      if (status) *status = LEXIS_WINTUN_PID_UNKNOWN;
      if (err && errlen) snprintf(err, errlen, "GetExtendedUdpTable failed, winerr=%lu", (unsigned long)got);
      return LEXIS_WINTUN_ERR_IO;
    }
    void *buf = HeapAlloc(GetProcessHeap(), 0, size);
    if (!buf) return LEXIS_WINTUN_ERR_IO;
    got = GetExtendedUdpTable(buf, &size, TRUE, af, UDP_TABLE_OWNER_PID, 0);
    if (got == ERROR_ACCESS_DENIED) {
      HeapFree(GetProcessHeap(), 0, buf);
      if (status) *status = LEXIS_WINTUN_PID_PERMISSION;
      if (err && errlen) snprintf(err, errlen, "GetExtendedUdpTable permission denied");
      return LEXIS_WINTUN_ERR_PID;
    }
    if (got != NO_ERROR) {
      HeapFree(GetProcessHeap(), 0, buf);
      if (status) *status = LEXIS_WINTUN_PID_UNKNOWN;
      if (err && errlen) snprintf(err, errlen, "GetExtendedUdpTable failed, winerr=%lu", (unsigned long)got);
      return LEXIS_WINTUN_ERR_IO;
    }
    if (af == AF_INET) {
      MIB_UDPTABLE_OWNER_PID *table = (MIB_UDPTABLE_OWNER_PID *)buf;
      DWORD lip;
      if (parse_v4(flow->local_addr, &lip) != 0) {
        HeapFree(GetProcessHeap(), 0, buf);
        if (status) *status = LEXIS_WINTUN_PID_INCOMPLETE;
        return LEXIS_WINTUN_ERR_PID;
      }
      UINT16 lp = htons(flow->local_port);
      for (DWORD i = 0; i < table->dwNumEntries; i++) {
        MIB_UDPROW_OWNER_PID *row = &table->table[i];
        if (row->dwLocalAddr == lip && (UINT16)row->dwLocalPort == lp) {
          found++;
          if (first == 0) first = row->dwOwningPid;
          else if (first != row->dwOwningPid) distinct = 1;
        }
      }
    } else {
      MIB_UDP6TABLE_OWNER_PID *table = (MIB_UDP6TABLE_OWNER_PID *)buf;
      struct in6_addr lip;
      if (parse_v6(flow->local_addr, &lip) != 0) {
        HeapFree(GetProcessHeap(), 0, buf);
        if (status) *status = LEXIS_WINTUN_PID_INCOMPLETE;
        return LEXIS_WINTUN_ERR_PID;
      }
      UINT16 lp = htons(flow->local_port);
      for (DWORD i = 0; i < table->dwNumEntries; i++) {
        MIB_UDP6ROW_OWNER_PID *row = &table->table[i];
        if (memcmp(row->ucLocalAddr, &lip, 16) == 0 && (UINT16)row->dwLocalPort == lp) {
          found++;
          if (first == 0) first = row->dwOwningPid;
          else if (first != row->dwOwningPid) distinct = 1;
        }
      }
    }
    HeapFree(GetProcessHeap(), 0, buf);
  }
  if (found == 0 || first == 0) {
    if (status) *status = LEXIS_WINTUN_PID_UNKNOWN;
    if (err && errlen) snprintf(err, errlen, "no unique owner PID for this 5-tuple; refusing to guess");
    return LEXIS_WINTUN_ERR_PID;
  }
  if (distinct) {
    if (status) *status = LEXIS_WINTUN_PID_AMBIGUOUS;
    if (err && errlen) snprintf(err, errlen, "multiple owner PIDs match; refusing to guess");
    return LEXIS_WINTUN_ERR_PID;
  }
  if (pid) *pid = first;
  if (status) *status = LEXIS_WINTUN_PID_MATCHED;
  if (err && errlen) snprintf(err, errlen, "unique owner PID matched from the table snapshot");
  return LEXIS_WINTUN_OK;
}
#else
int lexis_wintun_lookup_owner_pid(const struct lexis_wintun_flow *flow, uint32_t *pid, int *status, char *err,
                                  size_t errlen) {
  (void)flow;
  if (pid) *pid = 0;
  if (status) *status = LEXIS_WINTUN_PID_UNSUPPORTED;
  if (err && errlen) {
    snprintf(err, errlen, "owner-PID table lookup is Windows-only; this host will not guess a PID");
  }
  return LEXIS_WINTUN_ERR_UNSUPPORTED;
}
#endif
