/** PID attribution contract. A packet is not a PID; claimed packetMeta.pid is ignored.
 * Unknown, ambiguous, raced, permission-denied, incomplete, or unsupported
 * results never invent a PID and never grant traffic allow.
 */
export const PID_ATTRIBUTION_STATUS = Object.freeze({
  contract: "IMPLEMENTED",
  windowsTableLookup: "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN",
});

function normAddr(value) {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase();
}

function normPort(value) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return null;
  return n;
}

function normProto(value) {
  if (value === "tcp" || value === 6 || value === "6") return 6;
  if (value === "udp" || value === 17 || value === "17") return 17;
  return null;
}

function normDir(value) {
  if (value === "inbound" || value === "in") return "inbound";
  if (value === "outbound" || value === "out") return "outbound";
  return "";
}

export function flowKeyFromPacket(packet = {}, direction = "") {
  const dir = normDir(direction);
  const proto = normProto(packet.proto ?? packet.protocol);
  const src = normAddr(packet.src ?? packet.srcAddr ?? packet.source);
  const dst = normAddr(packet.dst ?? packet.dstAddr ?? packet.destination);
  const sport = normPort(packet.srcPort ?? packet.sport);
  const dport = normPort(packet.dstPort ?? packet.dport);
  if (!dir) return { ok: false, reason: "direction must be inbound or outbound" };
  if (dir === "outbound") {
    return { ok: true, proto, localAddr: src, localPort: sport, remoteAddr: dst, remotePort: dport, direction: dir };
  }
  return { ok: true, proto, localAddr: dst, localPort: dport, remoteAddr: src, remotePort: sport, direction: dir };
}

export function normalizeFlowKey(flow = {}) {
  const proto = normProto(flow.proto ?? flow.protocol);
  const direction = normDir(flow.direction);
  const localAddr = normAddr(flow.localAddr);
  const remoteAddr = normAddr(flow.remoteAddr);
  const localPort = normPort(flow.localPort);
  const remotePort = normPort(flow.remotePort);
  const complete = Boolean(proto && direction && localAddr && remoteAddr && localPort && remotePort);
  return { proto, direction, localAddr, remoteAddr, localPort, remotePort, complete };
}

function refuse(status, reason, extra = {}) {
  return { attributed: false, allow: false, pid: null, status, reason, guessed: false, ...extra };
}

function rowMatches(key, row, { udpLocalOnly = false } = {}) {
  const r = normalizeFlowKey({ ...row, direction: row.direction || key.direction });
  if (r.proto !== key.proto || r.direction !== key.direction) return false;
  if (r.localAddr !== key.localAddr || r.localPort !== key.localPort) return false;
  if (udpLocalOnly && key.proto === 17 && (r.remoteAddr === "" || r.remotePort == null)) return true;
  return r.remoteAddr === key.remoteAddr && r.remotePort === key.remotePort;
}

/** Attribute an owner PID from an exact 5-tuple + direction table snapshot.
 * Never uses packetMeta.pid. A matched PID identifies the flow only; it does
 * not by itself allow traffic.
 */
export function attributeFlowPid({
  flow = {},
  packet = null,
  direction = "",
  table = null,
  packetMeta = null,
  platform = process.platform,
} = {}) {
  void packetMeta?.pid;
  const raw = packet ? flowKeyFromPacket(packet, direction || flow.direction) : { ok: true, ...flow };
  if (packet && !raw.ok) return refuse("incomplete-key", raw.reason);
  const key = normalizeFlowKey(raw);
  if (!key.complete) return refuse("incomplete-key", "flow key is incomplete (need proto, direction, 5-tuple); refusing to guess a PID");
  if (!table) {
    if (platform !== "win32") {
      return refuse("unsupported-platform", "owner-PID table lookup is Windows-only; this host will not guess a PID");
    }
    return refuse("not-run", "Windows owner-PID table lookup has not been run; refusing to guess a PID");
  }
  if (table.error === "permission" || table.error === "access-denied" || table.status === "permission-denied") {
    return refuse("permission-denied", "owner-PID table lookup permission failed; refusing to guess a PID");
  }
  if (table.error === "raced" || table.status === "raced" || table.raced === true) {
    return refuse("raced", "owner-PID table snapshot raced or is stale; refusing to guess a PID");
  }
  if (table.error === "unsupported" || table.status === "unsupported") {
    return refuse("unsupported-platform", table.reason || "owner-PID lookup is unsupported; refusing to guess a PID");
  }
  const rows = Array.isArray(table.rows) ? table.rows : [];
  const udpLocalOnly = key.proto === 17 && rows.some((row) => !row.remoteAddr && !row.remotePort);
  const matches = rows.filter((row) => rowMatches(key, row, { udpLocalOnly }));
  if (matches.length === 0) return refuse("unknown", "no owner PID for this 5-tuple; refusing to guess");
  const pids = [...new Set(matches.map((row) => Number(row.pid)).filter((n) => Number.isInteger(n) && n > 0))];
  if (pids.length !== 1) return refuse("ambiguous", "multiple owner PIDs match; refusing to guess");
  return {
    attributed: true,
    allow: false,
    pid: pids[0],
    status: "matched",
    reason: "unique owner PID matched from the table snapshot; attribution does not grant traffic allow",
    guessed: false,
    key,
  };
}
