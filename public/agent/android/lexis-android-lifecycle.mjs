/** Host-testable VPN prepare / foreground / bridge readiness contract.
 * Does not pop a system VPN consent or start a real VpnService.
 */
export const ANDROID_VPN_STATES = Object.freeze([
  "idle",
  "need-prepare",
  "prepare-cancelled",
  "establishing",
  "foreground-starting",
  "bridging",
  "ready",
  "failed",
  "stopped",
]);

export function createAndroidVpnLifecycle() {
  const state = {
    phase: "idle",
    ready: false,
    reason: "",
    tunOpen: false,
    foreground: false,
    bridgeConnected: false,
    sockets: new Set(),
    threads: new Set(),
  };
  const fail = (reason, extra = {}) => {
    const sockets = [...state.sockets];
    const threads = [...state.threads];
    for (const sock of sockets) {
      try { sock.close?.(); } catch { /* already closed */ }
    }
    state.sockets.clear();
    state.threads.clear();
    state.tunOpen = false;
    state.foreground = false;
    state.bridgeConnected = false;
    state.ready = false;
    state.phase = extra.phase || "failed";
    state.reason = reason;
    return { ok: false, ready: false, phase: state.phase, reason, closedSockets: sockets.length, closedThreads: threads.length };
  };
  const api = {
    state,
    reset() {
      fail("reset", { phase: "idle" });
      state.reason = "";
      return { ok: true, ready: false, phase: "idle" };
    },
    onPrepareResult(result) {
      if (state.phase === "ready" || state.phase === "establishing") {
        return { ok: false, ready: state.ready, phase: state.phase, reason: "prepare cannot restart a live session" };
      }
      if (result === "cancelled" || result === false || result == null) {
        return fail("VPN prepare was cancelled or not granted", { phase: "prepare-cancelled" });
      }
      if (result !== true && result !== "ok") {
        return fail(`VPN prepare failed: ${result}`, { phase: "prepare-cancelled" });
      }
      state.phase = "establishing";
      state.reason = "";
      return { ok: true, ready: false, phase: state.phase };
    },
    onEstablish(ok, reason = "Builder.establish failed") {
      if (state.phase !== "establishing") return fail("establish called out of order");
      if (!ok) return fail(reason);
      state.tunOpen = true;
      state.phase = "foreground-starting";
      return { ok: true, ready: false, phase: state.phase };
    },
    onForeground(ok, reason = "foreground service failed") {
      if (state.phase !== "foreground-starting") return fail("foreground called out of order");
      if (!ok) return fail(reason);
      state.foreground = true;
      state.phase = "bridging";
      return { ok: true, ready: false, phase: state.phase };
    },
    registerSocket(sock) {
      if (sock) state.sockets.add(sock);
    },
    registerThread(thread) {
      if (thread) state.threads.add(thread);
    },
    onBridge(ok, reason = "packet-bridge connect failed") {
      if (state.phase !== "bridging") return fail("bridge called out of order");
      if (!ok) return fail(reason);
      state.bridgeConnected = true;
      state.phase = "ready";
      state.ready = true;
      state.reason = "";
      return { ok: true, ready: true, phase: state.phase };
    },
    onRevoke() { return fail("VPN revoked", { phase: "stopped" }); },
    onBridgeClosed() { return fail("packet bridge disconnected", { phase: "stopped" }); },
    // Reverse-bridge EOF, read error, or illegal frame must use the same
    // cleanup as a forward-pump exit: ready is cleared and sockets close
    // without waiting for the other pump to return.
    onReverseBridgeExit(reason = "packet-bridge reverse disconnected") {
      return fail(reason, { phase: "stopped" });
    },
    onDestroy() { return fail("service destroyed", { phase: "stopped" }); },
    stop() { return fail("stop", { phase: "stopped" }); },
    // Mirrors LexisVpnService.onStartCommand: ACTION_STOP is handled even
    // when a session is already running. A running-prefix early return is not
    // allowed to swallow the stop.
    onStartCommand(action) {
      if (action === "lexis.action.STOP") {
        return fail("stop", { phase: "stopped" });
      }
      const live = state.ready || state.phase === "ready" || state.phase === "establishing"
        || state.phase === "foreground-starting" || state.phase === "bridging";
      if (live) {
        return { ok: true, ready: state.ready, phase: state.phase, ignored: true, reason: "already running" };
      }
      return { ok: true, ready: state.ready, phase: state.phase };
    },
  };
  return api;
}

/** protect() must succeed before connect. Failure closes the fd and forbids ready. */
export function protectBeforeConnect({ protect, fd, connect, label = "socket" } = {}) {
  const log = { protected: false, connected: false, closed: false, ready: false, reason: "", label };
  if (typeof protect !== "function") {
    log.reason = "protect implementation is missing";
    try { fd?.close?.(); } catch { /* ignore */ }
    log.closed = true;
    return log;
  }
  let ok = false;
  try { ok = protect(fd) === true; } catch (err) {
    log.reason = `protect threw: ${err?.message || err}`;
    try { fd?.close?.(); } catch { /* ignore */ }
    log.closed = true;
    return log;
  }
  if (!ok) {
    log.reason = `protect failed for ${label}`;
    try { fd?.close?.(); } catch { /* ignore */ }
    log.closed = true;
    return log;
  }
  log.protected = true;
  if (typeof connect !== "function") {
    log.reason = "connect implementation is missing after a successful protect";
    try { fd?.close?.(); } catch { /* ignore */ }
    log.closed = true;
    return log;
  }
  try {
    const c = connect(fd);
    if (c === false) {
      log.reason = `connect failed for ${label}`;
      try { fd?.close?.(); } catch { /* ignore */ }
      log.closed = true;
      return log;
    }
  } catch (err) {
    log.reason = `connect threw: ${err?.message || err}`;
    try { fd?.close?.(); } catch { /* ignore */ }
    log.closed = true;
    return log;
  }
  log.connected = true;
  log.ready = false;
  log.reason = `protected ${label} connected; session ready is decided by the full lifecycle`;
  return log;
}
