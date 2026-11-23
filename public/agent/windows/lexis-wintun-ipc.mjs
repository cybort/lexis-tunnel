/** Packet-bridge framing used by the existing agent listener on 127.0.0.1:17891.
 * This module does not start a Wintun adapter. A helper may speak this protocol
 * to lexiconEngine / createEngine; host-test use is not a running Wintun path.
 */
import { classifyWintunPacket } from "./lexis-wintun.mjs";

export const IPC_MAX = 65535;

export function framePacket(packet) {
  const body = Buffer.from(packet || []);
  if (body.length < 1 || body.length > IPC_MAX) throw new Error("invalid packet size for IPC frame");
  const head = Buffer.alloc(2);
  head.writeUInt16BE(body.length);
  return Buffer.concat([head, body]);
}

export function createIpcDecoder() {
  let buf = Buffer.alloc(0);
  return {
    push(chunk) {
      if (chunk && chunk.length) buf = Buffer.concat([buf, Buffer.from(chunk)]);
      if (buf.length > 2 + IPC_MAX + 65536) throw new Error("IPC buffer overflow");
      const out = [];
      while (buf.length >= 2) {
        const size = buf.readUInt16BE(0);
        if (size < 1 || size > IPC_MAX) throw new Error("invalid IPC length");
        if (buf.length < 2 + size) break;
        out.push(Buffer.from(buf.subarray(2, 2 + size)));
        buf = buf.subarray(2 + size);
      }
      return out;
    },
    pending() {
      return buf.length;
    },
    reset() {
      buf = Buffer.alloc(0);
    },
  };
}

/** Copy-then-forward over a TCP socket that already speaks the packet-bridge protocol. */
export async function pumpOwnedPacketsToSocket({ packets, socket, context = {}, onSkip = () => undefined }) {
  let pushed = 0;
  let skipped = 0;
  for (const packet of packets || []) {
    const owned = Buffer.from(packet);
    const got = classifyWintunPacket(owned, context);
    if (got.disposition === "capture" && got.failClosed !== true) {
      await new Promise((resolve, reject) => socket.write(framePacket(owned), (err) => (err ? reject(err) : resolve())));
      pushed += 1;
    } else {
      skipped += 1;
      onSkip(got, owned);
    }
  }
  return { pushed, skipped };
}

export function describeIpcRecovery(kind, error) {
  return {
    kind,
    recovered: true,
    action: "reconnect-or-fail-close",
    reason: error?.message || String(error || "ipc error"),
  };
}
