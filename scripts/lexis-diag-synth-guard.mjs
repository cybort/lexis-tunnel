/**
 * PR-011 test-only runtime guard. Must not send traffic.
 * Used as a module.register hook (resolve) and as in-process global traps.
 * The synth module must not import this file.
 */

const BLOCKED_BASES = Object.freeze([
  "net",
  "dgram",
  "dns",
  "http",
  "https",
  "http2",
  "tls",
  "child_process",
  "undici",
]);

function baseOf(specifier) {
  const raw = String(specifier || "");
  const stripped = raw.replace(/^node:/, "");
  return stripped.split("/")[0];
}

export function isBlockedSpecifier(specifier) {
  const raw = String(specifier || "");
  const base = baseOf(raw);
  return BLOCKED_BASES.includes(base) || BLOCKED_BASES.includes(raw);
}

function stubSource(specifier) {
  const msg = JSON.stringify("GUARD_BLOCKED:" + specifier);
  return `
    const hit = (op) => {
      const err = new Error(${msg} + ":" + op);
      err.name = "GuardBlockedError";
      throw err;
    };
    const proxy = new Proxy(function () { hit("apply"); }, {
      get(_t, prop) { hit("get:" + String(prop)); },
      set() { hit("set"); return false; },
      apply() { hit("apply"); },
      construct() { hit("construct"); },
    });
    export default proxy;
    export const createConnection = proxy;
    export const connect = proxy;
    export const lookup = proxy;
    export const Socket = proxy;
    export const Server = proxy;
    export const request = proxy;
    export const get = proxy;
    export const Agent = proxy;
    export const spawn = proxy;
    export const exec = proxy;
    export const execFile = proxy;
    export const fork = proxy;
  `;
}

export async function resolve(specifier, context, nextResolve) {
  if (isBlockedSpecifier(specifier)) {
    if (typeof globalThis.__lexisDiagGuardHit === "function") {
      globalThis.__lexisDiagGuardHit({ kind: "resolve", specifier: String(specifier) });
    }
    return {
      shortCircuit: true,
      url: "data:text/javascript;charset=utf-8," + encodeURIComponent(stubSource(specifier)),
    };
  }
  return nextResolve(specifier, context);
}

export async function initialize(data) {
  const port = data && data.port;
  if (port) {
    globalThis.__lexisDiagGuardHit = (ev) => {
      try { port.postMessage(ev); } catch { /* hook thread must not throw into user code */ }
    };
  }
}

const TRAPPED = Object.freeze(["fetch", "WebSocket", "EventSource", "XMLHttpRequest"]);

export function installGlobalNetworkTraps(sink) {
  const list = Array.isArray(sink) ? sink : [];
  const blockedFn = (name) => {
    const fn = function lexisGuardBlocked() {
      list.push({ kind: "call", name });
      const err = new Error("GUARD_BLOCKED:" + name + ":call");
      err.name = "GuardBlockedError";
      throw err;
    };
    return fn;
  };
  for (const name of TRAPPED) {
    let stored = blockedFn(name);
    try {
      Object.defineProperty(globalThis, name, {
        configurable: true,
        enumerable: false,
        get() {
          list.push({ kind: "access", name });
          return stored;
        },
        set(v) {
          list.push({ kind: "access", name });
          stored = v;
        },
      });
    } catch {
      list.push({ kind: "trap_install_failed", name });
    }
  }
  return list;
}

export { BLOCKED_BASES };
