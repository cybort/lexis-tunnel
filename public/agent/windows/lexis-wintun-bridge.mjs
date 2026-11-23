/** Bridge a Wintun-like session's L3 packets to the existing userspace engine.
 * This is the real receive/send contract used with createEngine (dialTcp/dialUdp/DNS).
 * A parse-only classifier is not a forwarder; packets marked capture are pushed into the engine.
 */
import { classifyWintunPacket } from "./lexis-wintun.mjs";

export function createMemoryWintunSession() {
  const inbound = [];
  const outbound = [];
  let state = "idle";
  const session = {
    start() {
      if (state === "ended") throw new Error("session already ended");
      state = "ready";
      return state;
    },
    inject(packet) {
      if (state !== "ready") throw new Error("session is not ready");
      inbound.push(Buffer.from(packet));
    },
    receive() {
      if (state !== "ready") return null;
      return inbound.length ? inbound.shift() : null;
    },
    release() {},
    send(packet) {
      if (state !== "ready") return false;
      outbound.push(Buffer.from(packet));
      return true;
    },
    takeOutbound() {
      return outbound.splice(0);
    },
    end() {
      inbound.length = 0;
      state = "ended";
      return state;
    },
    get state() {
      return state;
    },
    outstandingInbound() {
      return inbound.length;
    },
  };
  return session;
}

/** A session backend that overwrites its ring slot on release, like official ReceivePacket borrowing.
 * Tests use this to prove the pump copies before release. It is not a running Wintun path.
 */
export function createBorrowingWintunSession() {
  const inbound = [];
  const outbound = [];
  let state = "idle";
  let lastBorrow = null;
  const session = {
    start() {
      if (state === "ended") throw new Error("session already ended");
      state = "ready";
      return state;
    },
    inject(packet) {
      if (state !== "ready") throw new Error("session is not ready");
      inbound.push(Buffer.from(packet));
    },
    receive() {
      if (state !== "ready" || !inbound.length) return null;
      lastBorrow = inbound.shift();
      return lastBorrow;
    },
    release(packet) {
      if (packet && lastBorrow && packet === lastBorrow) lastBorrow.fill(0);
      lastBorrow = null;
    },
    send(packet) {
      if (state !== "ready") return false;
      outbound.push(Buffer.from(packet));
      return true;
    },
    takeOutbound() {
      return outbound.splice(0);
    },
    end() {
      inbound.length = 0;
      state = "ended";
      return state;
    },
    get state() {
      return state;
    },
    outstandingInbound() {
      return inbound.length;
    },
  };
  return session;
}

/** Drain currently queued inbound packets into the engine, honoring classify/fail-close/bypass.
 * Official Wintun receive buffers are borrowed until ReleaseReceivePacket. This pump always
 * copies into an owned buffer and releases the borrow before classify / engine.push / onSkip,
 * including when those calls throw.
 */
export async function pumpWintunSessionToEngine({ session, engine, context = {}, onSkip = () => undefined }) {
  if (!session || !engine) throw new Error("session and engine are required");
  let pushed = 0;
  let skipped = 0;
  for (;;) {
    const borrowed = session.receive();
    if (!borrowed) break;
    let owned;
    try {
      owned = Buffer.from(borrowed);
    } finally {
      session.release(borrowed);
    }
    const got = classifyWintunPacket(owned, context);
    if (got.disposition === "capture" && got.failClosed !== true) {
      await engine.push(owned);
      pushed += 1;
    } else {
      skipped += 1;
      onSkip(got, owned);
    }
  }
  return { pushed, skipped };
}

export function bindEngineEmitToSession(session) {
  return (packet) => {
    if (!session.send(packet)) throw new Error("session refused send");
  };
}
