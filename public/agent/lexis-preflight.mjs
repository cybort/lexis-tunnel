#!/usr/bin/env node
/**
 * PR-007 batch2 (r33): side-effect-free actual-config preflight.
 * Independent entry only. Does not import lexis-agent.mjs, does not
 * change --check or runtime loadConfig/normalizeProfile.
 * host-batch2 (r37): occupancy address compare also canonicalizes
 * IPv6 compress/expand/mapped forms. Runtime defaults unchanged.
 */
import { readFileSync, statSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { UDP_LIMIT_BOUNDS, clampUdpLimit, clampRebuildWaitMs } from "./lexis-udp-flow.mjs";
import { resolveAndroidCapture } from "./android/lexis-android-capture.mjs";

export const PREFLIGHT_VERSION = "pr007-host-batch3-r38";

export const ROLES = Object.freeze(["edge", "gate"]);
export const MODES = Object.freeze(["fixed-port", "system-forward"]);
export const LOG_LEVELS = Object.freeze(["info", "debug"]);
export const ACTIONS = Object.freeze(["proxy", "direct", "bypass", "reject"]);
export const ACTION_ALIAS = Object.freeze({
  proxy: "proxy",
  PROXY: "proxy",
  接入: "proxy",
  词隙: "proxy",
  direct: "direct",
  DIRECT: "direct",
  直连: "direct",
  bypass: "bypass",
  BYPASS: "bypass",
  绕行: "bypass",
  reject: "reject",
  REJECT: "reject",
  拒绝: "reject",
});
export const RULE_TYPES = Object.freeze([
  "DOMAIN",
  "DOMAIN-SUFFIX",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "GEOIP",
  "GEOSITE",
  "PROCESS-NAME",
  "PORT",
  "NETWORK",
  "MATCH",
]);
export const INBOUND_PROTOCOLS = Object.freeze(["socks", "tcp", "tunnel", "http", "transparent"]);
export const LINUX_METHODS = Object.freeze(["tproxy", "redirect", "tun"]);
export const WINDOWS_METHODS = Object.freeze(["windivert", "portproxy", "wintun"]);
export const FRAME_DTES = Object.freeze([
  "rans-v3",
  "bb-v4",
  "bb-k-v4",
  "bb-k-v4s",
  "bb-c8-v4",
  "bb-ou-v4",
  "bb-ouc8-v4",
  "bb-ouc8r-v4",
  "dfa-v4",
]);
export const OUTER_TRANSPORTS = Object.freeze(["tcp", "tls", "ws", "wss"]);

/** Documented defaults when a known key is omitted (not written back). */
export const DOCUMENTED_DEFAULTS = Object.freeze({
  mode: "fixed-port",
  logLevel: "info",
  processDefault: "proxy",
  statusHost: "127.0.0.1",
  statusPort: 17890,
  heartbeatSec: 15,
  "link.idleMs": 120000,
  "link.maxConns": 1024,
  "link.headerBytes": 8192,
  "link.allowLan": false,
  "link.handshakeMs": 10000,
  "link.dialMs": 10000,
  "link.maxHandshakes": 2,
  "link.udpIdleMs": 60000,
  "link.udpAssociateIdleMs": 120000,
  "link.udpMax": 64,
  "link.udpOpenQueuePackets": 32,
  "link.udpOpenQueueBytes": 65536,
  "link.udpQueueTtlMs": 1000,
  "link.udpRebuildWaitMs": 3000,
  "link.maxHalfOpen": 512,
  "link.maxHalfOpenPerIp": 8,
  "link.halfOpenPrefixV4": 24,
  "link.halfOpenPrefixV6": 64,
  "link.maxSilent": 1024,
  "link.firstByteMs": 2000,
  "linux.method": "redirect",
  "linux.mark": 255,
  "linux.table": 100,
  "linux.dnsRedirect": true,
  "linux.dnsPort": 0,
  "linux.ipv6": "block",
  "windows.method": "portproxy",
  "tun.mtu": 1500,
  "tun.ip6ExtMaxHeaders": 8,
  "tun.ip6ExtMaxBytes": 512,
  "tun.ip6FragMaxDatagrams": 32,
  "tun.ip6FragTotalBytes": 1048576,
  "tun.ip6FragTimeoutMs": 5000,
  "tun.icmp6RatePerSec": 50,
  "frame.dte": "bb-k-v4s",
  "frame.dteCheck": true,
  "outer.transport": "tcp",
  "outer.tlsVerify": true,
});

const NUM = (min, max, fallback) => ({ kind: "int", min, max, fallback });

export const NUMERIC_BOUNDS = Object.freeze({
  statusPort: NUM(1, 65535, 17890),
  heartbeatSec: NUM(5, 120, 15),
  "link.idleMs": NUM(1000, 600000, 120000),
  "link.maxConns": NUM(1, 10000, 1024),
  "link.headerBytes": NUM(256, 65536, 8192),
  "link.handshakeMs": NUM(1000, 60000, 10000),
  "link.dialMs": NUM(1000, 60000, 10000),
  "link.maxHandshakes": NUM(1, 8, 2),
  "link.udpIdleMs": UDP_LIMIT_BOUNDS.udpIdleMs,
  "link.udpAssociateIdleMs": UDP_LIMIT_BOUNDS.udpAssociateIdleMs,
  "link.udpMax": UDP_LIMIT_BOUNDS.max,
  "link.udpOpenQueuePackets": UDP_LIMIT_BOUNDS.queuePackets,
  "link.udpOpenQueueBytes": UDP_LIMIT_BOUNDS.queueBytes,
  "link.udpQueueTtlMs": UDP_LIMIT_BOUNDS.queueTtlMs,
  "link.udpRebuildWaitMs": UDP_LIMIT_BOUNDS.rebuildWaitMs,
  "link.maxHalfOpen": NUM(1, 10000, 512),
  "link.maxHalfOpenPerIp": NUM(1, 1024, 8),
  "link.halfOpenPrefixV4": NUM(0, 32, 24),
  "link.halfOpenPrefixV6": NUM(0, 128, 64),
  "link.maxSilent": NUM(0, 100000, 1024),
  "link.firstByteMs": NUM(0, 60000, 2000),
  "linux.mark": NUM(1, 255, 255),
  "linux.table": NUM(1, 65535, 100),
  "linux.dnsPort": NUM(0, 65535, 0),
  "tun.mtu": NUM(576, 65535, 1500),
  "tun.oooMaxBytes": NUM(0, 65535, 65535),
  "tun.oooMaxSegs": NUM(0, 4096, 64),
  "tun.oooTotalBytes": NUM(0, 1 << 30, 8 << 20),
  "tun.ip6ExtMaxHeaders": NUM(0, 8, 8),
  "tun.ip6ExtMaxBytes": NUM(0, 512, 512),
  "tun.ip6FragMaxDatagrams": NUM(1, 32, 32),
  "tun.ip6FragTotalBytes": NUM(1, 1048576, 1048576),
  "tun.ip6FragTimeoutMs": NUM(1, 5000, 5000),
  "tun.icmp6RatePerSec": NUM(1, 50, 50),
  "frame.maxExpansion": NUM(1, 16, 5),
  "frame.coalesceTarget": NUM(64, 4096, 1024),
  "zstd.level": NUM(1, 19, 3),
});

/** Known keys under version=1 first-batch coverage. Extra keys → WARN UNVALIDATED. */
export const KNOWN_KEYS = Object.freeze({
  "": Object.freeze([
    "version", "name", "role", "mode", "logLevel", "peerEndpoint", "inbounds", "processDefault",
    "processes", "rules", "extras", "geositeUrl", "geoipUrl", "statusHost", "statusPort",
    "statusToken", "heartbeatSec", "linux", "windows", "android", "tun", "kdf", "honey",
    "honeyProgram", "seal", "zstd", "frame", "link", "egress", "outer", "socksAuth",
    "identity", "peers", "exposes", "reverses",
  ]),
  link: Object.freeze([
    "token", "idleMs", "maxConns", "headerBytes", "allowLan", "handshakeMs", "dialMs",
    "maxHandshakes", "udpIdleMs", "udpAssociateIdleMs", "udpMax", "udpOpenQueuePackets",
    "udpOpenQueueBytes", "udpQueueTtlMs", "udpRebuildWaitMs", "maxHalfOpen", "maxHalfOpenPerIp",
    "halfOpenPrefixV4", "halfOpenPrefixV6", "maxSilent", "firstByteMs",
  ]),
  linux: Object.freeze(["method", "mark", "table", "dnsRedirect", "dnsPort", "ipv6"]),
  windows: Object.freeze(["method", "gateway", "allowNative", "allowCreateAdapter", "allowRouteApply", "requireAuthenticode"]),
  android: Object.freeze(["method", "mtu", "address", "dns", "capture", "capturePackages", "packages", "agentInVpnProcess", "agentPackage"]),
  tun: Object.freeze([
    "mtu", "mss", "oooMaxBytes", "oooMaxSegs", "oooTotalBytes", "ip6ExtMaxHeaders", "ip6ExtMaxBytes",
    "ip6FragMaxDatagrams", "ip6FragTotalBytes", "ip6FragTimeoutMs", "icmp6RatePerSec",
  ]),
  frame: Object.freeze(["maxExpansion", "smallFramePolicy", "coalesceTarget", "dte", "dteCheck"]),
  outer: Object.freeze(["transport", "wsPath", "tlsVerify"]),
  egress: Object.freeze(["blockPrivate", "allow"]),
  socksAuth: Object.freeze(["user", "pass"]),
  zstd: Object.freeze(["enabled", "level"]),
  kdf: Object.freeze(["memoryKiB", "iterations", "parallelism"]),
  identity: Object.freeze(["id", "name", "publicJwk", "privateJwk", "publicRawB64", "fingerprint"]),
  inbound: Object.freeze(["id", "tag", "protocol", "listen", "port", "targetHost", "targetPort"]),
  process: Object.freeze(["id", "name", "action"]),
  rule: Object.freeze(["id", "type", "value", "action"]),
  peer: Object.freeze(["id", "name", "endpoint", "transport", "publicRawB64", "wsPath", "wsHost", "relay", "exit", "targets"]),
  expose: Object.freeze(["id", "name", "host", "port", "allow"]),
  reverse: Object.freeze(["id", "listen", "port", "peer", "service"]),
});

/**
 * First-batch path coverage and known runtime differences.
 * severity is preflight class. Unlisted paths are not claimed covered.
 */
export const FIRST_BATCH_RULES = Object.freeze([
  { path: "role", raw: "required edge|gate", agent: "requireRole throws otherwise", profile: "normalize typo/missing → \"\"; profileIssues INVALID", severity: "INVALID", diff: "aligned: missing is INVALID (not UI defaultProfile edge)" },
  { path: "mode", raw: "omit → fixed-port; typo INVALID", agent: "!== system-forward treated as fixed-port", profile: "normalize typo/missing → fixed-port", severity: "omit OK / typo INVALID", diff: "preflight does not silently accept typo (stricter than normalize/agent)" },
  { path: "link.udpMax", raw: "omit → 64; explicit out of 4–4096 or non-safe-int INVALID", agent: "clampUdpLimit fallback 64", profile: "clamp 4–4096 fallback 64", severity: "omit default / explicit INVALID", diff: "preflight refuses explicit OOR; agent/profile clamp" },
  { path: "link.firstByteMs", raw: "omit → 2000; explicit outside 0–60000 INVALID", agent: "integer >= 0, no documented max, else 2000", profile: "clamp 0–60000 fallback 2000", severity: "explicit OOR INVALID", diff: "agent may accept >60000; preflight/profile do not. fixture-locked" },
  { path: "link.maxHandshakes", raw: "omit → 2; explicit outside 1–8 INVALID", agent: "integer >= 1, no max 8, else 2", profile: "clamp 1–8 fallback 2", severity: "explicit OOR INVALID", diff: "agent may accept >8; preflight/profile do not" },
  { path: "inbounds[].protocol", raw: "must be known enum", agent: "uses given protocol string in serve paths", profile: "unknown → socks", severity: "typo INVALID", diff: "preflight stricter than normalizeInbound" },
  { path: "linux.method", raw: "omit → redirect; typo INVALID", agent: "non tproxy/tun treated as redirect in refuse path", profile: "unknown → base redirect", severity: "typo INVALID", diff: "preflight stricter than linuxOf" },
  { path: "windows.method", raw: "omit → portproxy; typo INVALID", agent: "windowsMethodForwardKind refuse", profile: "explicit unknown → invalid + profileIssues", severity: "INVALID", diff: "aligned" },
  { path: "rules[].type", raw: "must be RULE_TYPES", agent: "decide uses type", profile: "unknown → DOMAIN-SUFFIX", severity: "typo INVALID", diff: "preflight stricter than normalizeRule" },
  { path: "frame.dte", raw: "omit → bb-k-v4s; typo INVALID", agent: "passed through setFrameOptions", profile: "unknown throws at normalize", severity: "typo INVALID", diff: "aligned with profile throw; agent may not throw at loadConfig" },
  { path: "peer.endpoint", raw: "ipv4|[v6]:port|hostname:port, port 1–65535, no DNS", agent: "uses string", profile: "profileIssues /^.+:\\d+$/ (looser, ambiguous v6)", severity: "INVALID if not explicit grammar", diff: "preflight may reject strings profileIssues accepts" },
  { path: "peer.publicRawB64", raw: "strict base64, 32 bytes", agent: "used as handshake key", profile: "profileIssues only length < 16", severity: "INVALID if bad format", diff: "preflight stricter than length-only" },
  { path: "identity (required)", raw: "gate/joined/peerEndpoint require identity consistency; public format is not a substitute; no unlock", agent: "unlockIdentity on main only", profile: "profileIssues if !identity", severity: "missing+no seal INVALID; required match unverified or seal-only UNKNOWN 3", diff: "preflight does not unlock; required consistency stays UNKNOWN 3 even when public format is OK; does not grant static 0" },
  { path: "link.token", raw: "joined requires >=128 bit heuristic, never printed", agent: "requireToken on main", profile: "profileIssues", severity: "INVALID if weak/missing when joined", diff: "aligned heuristic; not used on --check" },
  { path: "statusHost/statusToken", raw: "non-loopback requires token present (value redacted)", agent: "metricsAllowed", profile: "profileIssues", severity: "INVALID", diff: "aligned" },
  { path: "profileIssues WARN set", raw: "wintun note, maxConns<maxHalfOpen, tlsVerify false, reverse non-loopback rebound", agent: "logs hints / rebinds", profile: "same strings in one list", severity: "WARN", diff: "preflight does not treat those strings as INVALID" },
  { path: "tun.ip6Frag* / icmp6RatePerSec", raw: "S4 keys; omit uses documented defaults", agent: "tunOf clamps 1–32 / 1–1048576 / 1–5000 / 1–50", profile: "same clamps", severity: "omit OK / explicit OOR INVALID", diff: "aligned bounds" },
  { path: "unknown keys", raw: "WARN UNVALIDATED, no typo-guess", agent: "ignored", profile: "spread/ignored", severity: "WARN", diff: "aligned: not hard errors" },
]);

export const SECRET_KEYS = Object.freeze([
  "link.token", "statusToken", "socksAuth.pass", "identity.privateJwk", "seal", "passphrase", "LEXIS_PASSPHRASE",
]);

function finding(cls, code, layer, path, message) {
  return { class: cls, code, layer, path, message: String(message) };
}

function isPlainObject(value) {
  return value != null && typeof value === "object" && !Array.isArray(value);
}


export function estimateTokenBits(token) {
  if (!token) return 0;
  const seen = new Set(token);
  let alphabet = 0;
  if (/[a-z]/.test(token)) alphabet += 26;
  if (/[A-Z]/.test(token)) alphabet += 26;
  if (/[0-9]/.test(token)) alphabet += 10;
  if (/[^a-zA-Z0-9]/.test(token)) alphabet += 20;
  if (alphabet < 10) alphabet = Math.max(seen.size, 2);
  return Math.floor(token.length * Math.log2(alphabet));
}

export function requireRoleOf(role) {
  if (role !== "edge" && role !== "gate") {
    throw new Error("role-invalid");
  }
  return role;
}

export function strictBase64(text, variant) {
  if (typeof text !== "string") return null;
  const t0 = text.trim();
  if (!t0) return null;
  const re = variant === "url" ? /^[A-Za-z0-9_-]+={0,2}$/ : /^[A-Za-z0-9+/]+={0,2}$/;
  if (!re.test(t0)) return null;
  if (/=[^=]/.test(t0) || /={3,}$/.test(t0)) return null;
  let t = t0;
  if (t.length % 4 !== 0) {
    if (variant !== "url") return null;
    t = t + "=".repeat((4 - (t.length % 4)) % 4);
  }
  const enc = variant === "url" ? "base64url" : "base64";
  let buf;
  try {
    buf = Buffer.from(t, enc);
  } catch {
    return null;
  }
  const back = buf.toString(enc);
  const norm = (s) => String(s).replace(/=+$/g, "");
  if (norm(back) !== norm(t)) return null;
  return buf;
}

function isIpv4Literal(host) {
  const p = String(host).split(".");
  if (p.length !== 4) return false;
  return p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255);
}

function isIpv6Literal(host) {
  const t = String(host).trim();
  if (!t || t.includes("%")) return false;
  if (t.split("::").length > 2) return false;
  const parts = t.split(":");
  if (parts.length < 3 || parts.length > 8) {
    /* compressed forms can be shorter */
    if (!t.includes("::")) return false;
  }
  if (!/^[0-9a-fA-F:]+$/.test(t)) return false;
  const segs = t.split("::").map((side) => (side ? side.split(":") : []));
  const flat = segs.length === 1 ? segs[0] : [...segs[0], ...segs[1]];
  if (flat.some((s) => s.length > 4 || (s && !/^[0-9a-fA-F]{1,4}$/.test(s)))) return false;
  const count = segs.length === 1 ? segs[0].length : segs[0].length + segs[1].length;
  if (segs.length === 1 && count !== 8) return false;
  if (segs.length === 2 && count >= 8) return false;
  return true;
}

export function parseHostPort(value) {
  const t = String(value || "").trim();
  if (!t) return null;
  const v6 = t.match(/^\[([0-9a-fA-F:]+)\]:(\d+)$/);
  if (v6) {
    const port = Number(v6[2]);
    if (!isIpv6Literal(v6[1]) || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { family: "ipv6", host: v6[1], port };
  }
  const v4 = t.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/);
  if (v4) {
    const port = Number(v4[2]);
    if (!isIpv4Literal(v4[1]) || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { family: "ipv4", host: v4[1], port };
  }
  const hn = t.match(/^([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(?:\.)?):(\d+)$/);
  if (hn) {
    const port = Number(hn[2]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { family: "hostname", host: hn[1], port };
  }
  return null;
}

function actionOf(value) {
  if (typeof value !== "string") return null;
  if (ACTION_ALIAS[value]) return ACTION_ALIAS[value];
  if (ACTION_ALIAS[value.toUpperCase?.()] ) return ACTION_ALIAS[value.toUpperCase()];
  return null;
}

function familyOf(address) {
  const c = canonicalizeListenAddress(address);
  if (c.ok) return c.family;
  const a = String(address || "").replace(/^\[|\]$/g, "");
  if (isIpv4Literal(a) || a === "0.0.0.0") return "ipv4";
  if (a === "localhost") return "ipv4";
  if (isIpv6Literal(a) || a === "::" || a === "::1") return "ipv6";
  return "";
}

function isWildcard(address) {
  const c = canonicalizeListenAddress(address);
  if (c.ok) return Boolean(c.wildcard);
  const a = String(address || "").replace(/^\[|\]$/g, "").toLowerCase();
  return a === "0.0.0.0" || a === "::" || a === "::0" || a === "*";
}

function addrEqual(a, b) {
  return addressesEquivalent(a, b);
}

function bytesEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Expand IPv6 text (including dotted IPv4-mapped tails) to 16 bytes, or null. */
export function parseIpv6Bytes(text) {
  let s = String(text || "").trim().toLowerCase();
  if (!s || s.includes("%")) return null;
  const lastColon = s.lastIndexOf(":");
  const lastDot = s.lastIndexOf(".");
  if (lastDot > lastColon && lastColon >= 0) {
    const v4 = s.slice(lastColon + 1);
    if (!isIpv4Literal(v4)) return null;
    const d = v4.split(".").map(Number);
    const hi = ((d[0] << 8) | d[1]).toString(16);
    const lo = ((d[2] << 8) | d[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  if (s.split("::").length > 2) return null;
  if (/[^0-9a-f:]/.test(s)) return null;
  const sides = s.split("::");
  const parseSide = (side) => (side === "" ? [] : side.split(":"));
  let groups;
  if (sides.length === 1) {
    groups = parseSide(sides[0]);
    if (groups.length !== 8) return null;
  } else {
    const left = parseSide(sides[0]);
    const right = parseSide(sides[1]);
    if (left.length + right.length >= 8) return null;
    const mid = 8 - left.length - right.length;
    groups = [...left, ...Array(mid).fill("0"), ...right];
  }
  if (groups.length !== 8) return null;
  const bytes = [];
  for (const g of groups) {
    if (g === "" || !/^[0-9a-f]{1,4}$/.test(g)) return null;
    const n = Number.parseInt(g, 16);
    if (!Number.isInteger(n) || n < 0 || n > 0xffff) return null;
    bytes.push((n >> 8) & 255, n & 255);
  }
  return bytes;
}

function ipv4MappedTail(bytes) {
  if (!bytes || bytes.length !== 16) return null;
  for (let i = 0; i < 10; i++) if (bytes[i] !== 0) return null;
  if (bytes[10] !== 0xff || bytes[11] !== 0xff) return null;
  return bytes.slice(12);
}

/**
 * Occupancy-only address identity. Does not change runtime listen defaults.
 * Compress/expand IPv6 and IPv4-mapped forms compare equal when they name the same address.
 */
export function canonicalizeListenAddress(address) {
  const raw = String(address ?? "").trim();
  const a = raw.replace(/^\[|\]$/g, "").toLowerCase();
  if (a === "" ) return { ok: false, reason: "empty" };
  if (a === "*") return { ok: true, family: "ipv4", wildcard: true, key: "ipv4:wildcard", ipv4: [0, 0, 0, 0] };
  if (isIpv4Literal(a)) {
    const ipv4 = a.split(".").map(Number);
    const wildcard = ipv4.every((x) => x === 0);
    return { ok: true, family: "ipv4", wildcard, ipv4, key: wildcard ? "ipv4:wildcard" : `ipv4:${ipv4.join(".")}` };
  }
  const bytes = parseIpv6Bytes(a);
  if (!bytes) return { ok: false, reason: "unparsed" };
  const mapped = ipv4MappedTail(bytes);
  const ipv4Wildcard = Boolean(mapped && mapped.every((x) => x === 0));
  const wildcard = bytes.every((x) => x === 0) || ipv4Wildcard;
  return {
    ok: true,
    family: "ipv6",
    wildcard,
    ipv4Wildcard,
    bytes,
    ipv4mapped: mapped,
    ipv4: ipv4Wildcard ? [0, 0, 0, 0] : undefined,
    key: ipv4Wildcard ? "ipv4:wildcard" : (bytes.every((x) => x === 0) ? "ipv6:wildcard" : `ipv6:${Buffer.from(bytes).toString("hex")}`),
  };
}

function isIpv4Any(c) {
  return Boolean(c && c.ok && (c.ipv4Wildcard || (c.family === "ipv4" && c.wildcard)));
}

export function addressesEquivalent(a, b) {
  const A = canonicalizeListenAddress(a);
  const B = canonicalizeListenAddress(b);
  if (!A.ok || !B.ok) {
    const na = String(a || "").replace(/^\[|\]$/g, "").toLowerCase();
    const nb = String(b || "").replace(/^\[|\]$/g, "").toLowerCase();
    return na !== "" && na === nb;
  }
  if (A.key === B.key) return true;
  if (A.ipv4 && B.ipv4mapped && bytesEq(A.ipv4, B.ipv4mapped)) return true;
  if (B.ipv4 && A.ipv4mapped && bytesEq(B.ipv4, A.ipv4mapped)) return true;
  return false;
}

function listenerPortAddressComplete(lis) {
  if (!lis || typeof lis !== "object") return false;
  if (!Object.prototype.hasOwnProperty.call(lis, "port") || lis.port == null || lis.port === "") return false;
  if (!Object.prototype.hasOwnProperty.call(lis, "address") || lis.address == null || String(lis.address).trim() === "") return false;
  const n = typeof lis.port === "number" ? lis.port : Number(lis.port);
  if (!Number.isSafeInteger(n) || n < 1 || n > 65535) return false;
  return true;
}

function occupancyRelation(bind, lis) {
  if (bind.transport !== lis.transport) return "no";
  /* Missing or unusable port/address must not be treated as a known non-occupation. */
  if (!listenerPortAddressComplete(lis)) return "unknown";
  if (Number(bind.port) !== Number(lis.port)) return "no";
  const bc = canonicalizeListenAddress(bind.address);
  const lc = canonicalizeListenAddress(lis.address);
  if (!bc.ok || !lc.ok) {
    /* Unparsed listen text is not a known miss. */
    if (addrEqual(bind.address, lis.address)) return "yes";
    return "unknown";
  }
  const bf = bc.family;
  const lf = lis.family || lc.family;
  const mappedCross = Boolean((bc.ipv4 && lc.ipv4mapped && bytesEq(bc.ipv4, lc.ipv4mapped)) || (lc.ipv4 && bc.ipv4mapped && bytesEq(lc.ipv4, bc.ipv4mapped)));
  /* mapped-ANY (::ffff:0.0.0.0) inherits IPv4 ANY: conflict with IPv4 / v4-mapped, not a known miss. */
  if (isIpv4Any(bc) || isIpv4Any(lc)) {
    const other = isIpv4Any(bc) ? lc : bc;
    if (other.family === "ipv4" || other.ipv4mapped || isIpv4Any(other)) return "yes";
    if (other.family === "ipv6") return "unknown";
    return "unknown";
  }
  if (bf && lf && bf !== lf && !mappedCross) {
    if (bc.wildcard || lc.wildcard) return "unknown";
    return "no";
  }
  if (addressesEquivalent(bind.address, lis.address) || bc.wildcard || lc.wildcard) return "yes";
  return "no";
}

function intInBound(value, bound) {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isSafeInteger(n) || n < bound.min || n > bound.max) return { ok: false, n };
  return { ok: true, n };
}

function walkUnknownKeys(obj, prefix, kind, findings) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return;
  const known = new Set(KNOWN_KEYS[kind] || []);
  for (const key of Object.keys(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (!known.has(key)) {
      findings.push(finding("WARN", "unknown_extension", "structure", path, "unvalidated extension key (not typo-corrected)"));
    }
  }
}

function checkNumeric(raw, path, findings, defaultsApplied) {
  const bound = NUMERIC_BOUNDS[path];
  if (!bound) return;
  const parts = path.split(".");
  let cur = raw;
  for (const p of parts) {
    if (cur == null) {
      defaultsApplied.push({ path, value: DOCUMENTED_DEFAULTS[path] ?? bound.fallback });
      return;
    }
    if (typeof cur !== "object" || Array.isArray(cur)) {
      /* explicit wrong container type is INVALID elsewhere; do not treat as omitted default */
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(cur, p)) {
      defaultsApplied.push({ path, value: DOCUMENTED_DEFAULTS[path] ?? bound.fallback });
      return;
    }
    cur = cur[p];
  }
  const r = intInBound(cur, bound);
  if (!r.ok) {
    findings.push(finding("INVALID", "out_of_range", "limits", path, `explicit value is not a safe integer in ${bound.min}..${bound.max}`));
  }
}

function publicKeyOk(rawB64) {
  const buf = strictBase64(rawB64, "std") || strictBase64(rawB64, "url");
  return buf && buf.length === 32 ? buf : null;
}

function jwkOk(jwk) {
  if (!jwk || typeof jwk !== "object") return null;
  if (jwk.kty !== "OKP" || jwk.crv !== "X25519" || typeof jwk.x !== "string") return null;
  const buf = strictBase64(jwk.x, "url") || strictBase64(jwk.x, "std");
  return buf && buf.length === 32 ? buf : null;
}

function hasPublicIdentity(ident) {
  if (!ident || typeof ident !== "object") return false;
  return Boolean(ident.publicRawB64 || ident.publicJwk);
}

function identityRequired(raw) {
  const peers = Array.isArray(raw.peers) ? raw.peers : [];
  const inbounds = Array.isArray(raw.inbounds) ? raw.inbounds : [];
  const reverses = Array.isArray(raw.reverses) ? raw.reverses : [];
  const exposes = Array.isArray(raw.exposes) ? raw.exposes : [];
  const joined = peers.length > 0 || inbounds.some((i) => i && i.protocol === "tunnel") || reverses.length > 0 || exposes.length > 0;
  return Boolean(joined || raw.role === "gate" || raw.peerEndpoint);
}

function isJoined(raw) {
  const peers = Array.isArray(raw.peers) ? raw.peers : [];
  const inbounds = Array.isArray(raw.inbounds) ? raw.inbounds : [];
  const reverses = Array.isArray(raw.reverses) ? raw.reverses : [];
  const exposes = Array.isArray(raw.exposes) ? raw.exposes : [];
  return peers.length > 0 || inbounds.some((i) => i && i.protocol === "tunnel") || reverses.length > 0 || exposes.length > 0;
}

function loopbackHost(host) {
  const h = String(host || "").trim().toLowerCase();
  return h === "127.0.0.1" || h === "::1" || h === "localhost" || h === "[::1]";
}

function ioExitMessage(code) {
  if (code === "EACCES" || code === "EPERM") return "EACCES";
  if (code === "ENOENT") return "ENOENT";
  if (code === "EISDIR") return "EISDIR";
  return "IO";
}

function readText(path, io) {
  try {
    return { ok: true, text: io.readFile(path, "utf8") };
  } catch (err) {
    return { ok: false, code: err && err.code ? String(err.code) : "IO" };
  }
}

export function preflight(opts = {}) {
  const findings = [];
  const defaultsApplied = [];
  const unverified = [];
  const coverage = FIRST_BATCH_RULES.map((r) => r.path);
  let exit = 0;
  let scope = "static";
  let envProbe = "off";
  let configPath = opts.configPath ? String(opts.configPath) : "";
  let raw;

  const fail = (code, message, extra = {}) => {
    const report = baseReport({
      ok: false,
      exit: code,
      findings: [...findings, finding(code === 1 ? "INVALID" : "INVALID", extra.findingCode || "cli", extra.layer || "io", extra.path || configPath || "", message)],
      defaultsApplied,
      unverified,
      coverage,
      scope,
      envProbe,
      configPath,
    });
    if (code === 4) {
      report.findings[report.findings.length - 1].class = "INVALID";
      report.findings[report.findings.length - 1].code = extra.findingCode || "io_or_usage";
    }
    report.exit = code;
    report.ok = false;
    report.ready = false;
    report.verifiedSecrets = false;
    return report;
  };

  if (opts.configText != null) {
    if (typeof opts.configText !== "string") {
      return finish(fail(4, "config text is not a string", { findingCode: "usage", layer: "io" }));
    }
    try {
      raw = JSON.parse(opts.configText);
    } catch {
      return finish(fail(4, "JSON syntax error", { findingCode: "json_syntax", layer: "io", path: configPath || "<text>" }));
    }
  } else if (configPath) {
    const got = readText(configPath, ioOf(opts));
    if (!got.ok) return finish(fail(4, `config read failed (${ioExitMessage(got.code)})`, { findingCode: ioExitMessage(got.code), layer: "io", path: configPath }));
    try {
      raw = JSON.parse(got.text);
    } catch {
      return finish(fail(4, "JSON syntax error", { findingCode: "json_syntax", layer: "io", path: configPath }));
    }
  } else {
    return finish(fail(4, "no config path or text", { findingCode: "usage", layer: "io" }));
  }

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    findings.push(finding("INVALID", "not_object", "structure", "", "config is not a JSON object"));
    return finish(assemble(1, findings, { defaultsApplied, unverified, coverage, scope, envProbe, configPath }));
  }

  walkUnknownKeys(raw, "", "", findings);
  for (const box of ["link", "linux", "windows", "android", "tun", "frame", "outer", "egress", "socksAuth", "zstd", "kdf", "identity"]) {
    if (!Object.prototype.hasOwnProperty.call(raw, box) || raw[box] == null) continue;
    if (typeof raw[box] !== "object" || Array.isArray(raw[box])) {
      findings.push(finding("INVALID", "type", "structure", box, `${box} must be an object when present`));
      continue;
    }
    walkUnknownKeys(raw[box], box, box, findings);
  }
  const arrayKinds = [
    ["inbounds", "inbound"],
    ["processes", "process"],
    ["rules", "rule"],
    ["peers", "peer"],
    ["exposes", "expose"],
    ["reverses", "reverse"],
  ];
  for (const [key, kind] of arrayKinds) {
    if (Array.isArray(raw[key])) {
      raw[key].forEach((row, i) => {
        if (row && typeof row === "object") walkUnknownKeys(row, `${key}[${i}]`, kind, findings);
      });
    } else if (raw[key] != null) {
      findings.push(finding("INVALID", "type", "structure", key, "must be an array when present"));
    }
  }

  if (raw.version !== 1) {
    findings.push(finding("INVALID", "version", "version", "version", "version must be 1"));
  }

  try {
    requireRoleOf(raw.role);
  } catch {
    findings.push(finding("INVALID", "role", "role", "role", "role must be edge or gate (missing is not defaulted to edge)"));
  }

  if (raw.mode == null || raw.mode === "") {
    defaultsApplied.push({ path: "mode", value: "fixed-port" });
  } else if (!MODES.includes(raw.mode)) {
    findings.push(finding("INVALID", "mode", "mode", "mode", "mode must be fixed-port or system-forward"));
  }

  if (raw.logLevel == null || raw.logLevel === "") {
    defaultsApplied.push({ path: "logLevel", value: "info" });
  } else if (!LOG_LEVELS.includes(raw.logLevel)) {
    findings.push(finding("INVALID", "log_level", "structure", "logLevel", "logLevel must be info or debug"));
  }

  if (raw.processDefault == null || raw.processDefault === "") {
    defaultsApplied.push({ path: "processDefault", value: "proxy" });
  } else if (!actionOf(raw.processDefault)) {
    findings.push(finding("INVALID", "process_default", "rules", "processDefault", "processDefault is not a known action"));
  }

  const mode = raw.mode == null || raw.mode === "" ? "fixed-port" : raw.mode;

  for (const path of Object.keys(NUMERIC_BOUNDS)) checkNumeric(raw, path, findings, defaultsApplied);

  if (raw.link && raw.link.allowLan != null && typeof raw.link.allowLan !== "boolean") {
    findings.push(finding("INVALID", "type", "structure", "link.allowLan", "must be boolean when present"));
  }
  if (raw.honey != null && typeof raw.honey !== "boolean") {
    findings.push(finding("INVALID", "type", "structure", "honey", "must be boolean when present"));
  }
  if (raw.frame && raw.frame.smallFramePolicy != null && raw.frame.smallFramePolicy !== "honey" && raw.frame.smallFramePolicy !== "expansion") {
    findings.push(finding("INVALID", "enum", "structure", "frame.smallFramePolicy", "must be expansion or honey"));
  }
  if (raw.frame && raw.frame.dte != null && raw.frame.dte !== "") {
    if (!FRAME_DTES.includes(raw.frame.dte)) {
      findings.push(finding("INVALID", "dte", "version", "frame.dte", "unknown frame.dte literal"));
    }
  } else {
    defaultsApplied.push({ path: "frame.dte", value: "bb-k-v4s" });
  }
  if (raw.outer && raw.outer.transport != null && !OUTER_TRANSPORTS.includes(raw.outer.transport)) {
    findings.push(finding("INVALID", "enum", "structure", "outer.transport", "unknown outer.transport"));
  }
  if (isPlainObject(raw.linux) && raw.linux.method != null && raw.linux.method !== "") {
    if (!LINUX_METHODS.includes(raw.linux.method)) {
      findings.push(finding("INVALID", "linux_method", "mode", "linux.method", "linux.method must be tproxy, redirect, or tun"));
    }
  } else if (!Object.prototype.hasOwnProperty.call(raw, "linux") || raw.linux == null || isPlainObject(raw.linux)) {
    defaultsApplied.push({ path: "linux.method", value: "redirect" });
  }
  if (raw.linux && raw.linux.ipv6 != null && raw.linux.ipv6 !== "") {
    if (raw.linux.ipv6 !== "block" && raw.linux.ipv6 !== "off") {
      findings.push(finding("INVALID", "enum", "mode", "linux.ipv6", "linux.ipv6 must be block or off"));
    }
  }
  if (isPlainObject(raw.windows) && Object.prototype.hasOwnProperty.call(raw.windows, "method") && raw.windows.method != null && String(raw.windows.method).trim() !== "") {
    if (!WINDOWS_METHODS.includes(raw.windows.method)) {
      findings.push(finding("INVALID", "windows_method", "mode", "windows.method", "windows.method is not wintun, portproxy, or windivert (no portproxy fallback)"));
    } else if (raw.windows.method === "wintun") {
      findings.push(finding("WARN", "wintun_note", "mode", "windows.method", "Wintun takeover is not claimed ready; IP packets are not PIDs; native/create-adapter stay default off"));
    }
  } else if (!Object.prototype.hasOwnProperty.call(raw, "windows") || raw.windows == null || isPlainObject(raw.windows)) {
    defaultsApplied.push({ path: "windows.method", value: "portproxy" });
  }

  const inbounds = Array.isArray(raw.inbounds) ? raw.inbounds : [];
  if (mode === "fixed-port" && inbounds.length === 0) {
    findings.push(finding("INVALID", "no_inbound", "inbounds", "inbounds", "fixed-port mode requires at least one inbound"));
  }
  const seenPorts = new Set();
  inbounds.forEach((row, i) => {
    const path = `inbounds[${i}]`;
    if (!row || typeof row !== "object") {
      findings.push(finding("INVALID", "type", "inbounds", path, "inbound must be an object"));
      return;
    }
    if (!INBOUND_PROTOCOLS.includes(row.protocol)) {
      findings.push(finding("INVALID", "inbound_protocol", "inbounds", `${path}.protocol`, "unknown inbound protocol"));
    }
    const port = row.port;
    const pr = intInBound(port, { min: 1, max: 65535 });
    if (!pr.ok) findings.push(finding("INVALID", "inbound_port", "inbounds", `${path}.port`, "port must be an integer 1..65535"));
    const listen = row.listen == null || row.listen === "" ? "127.0.0.1" : String(row.listen);
    if (pr.ok) {
      const key = `${listen}:${pr.n}`;
      if (seenPorts.has(key)) findings.push(finding("INVALID", "port_collision", "ports", path, "duplicate inbound listen:port in config"));
      seenPorts.add(key);
    }
    if (row.protocol === "tcp") {
      if (!row.targetHost || String(row.targetHost).trim() === "") {
        findings.push(finding("INVALID", "tcp_target", "inbounds", `${path}.targetHost`, "tcp inbound is missing target host"));
      }
      const tr = intInBound(row.targetPort, { min: 1, max: 65535 });
      if (!tr.ok) {
        findings.push(finding("INVALID", "tcp_target_port", "inbounds", `${path}.targetPort`, "tcp targetPort must be an integer 1..65535"));
      }
    }
  });

  if (Array.isArray(raw.processes)) {
    raw.processes.forEach((row, i) => {
      if (!row || typeof row !== "object") return;
      if (!String(row.name || "").trim()) findings.push(finding("INVALID", "process_name", "rules", `processes[${i}].name`, "process rule is missing a name"));
      if (row.action != null && !actionOf(row.action)) {
        findings.push(finding("INVALID", "process_action", "rules", `processes[${i}].action`, "unknown process action"));
      }
    });
  }

  if (Array.isArray(raw.rules)) {
    raw.rules.forEach((row, i) => {
      const path = `rules[${i}]`;
      if (!row || typeof row !== "object") {
        findings.push(finding("INVALID", "type", "rules", path, "rule must be an object"));
        return;
      }
      if (!RULE_TYPES.includes(row.type)) {
        findings.push(finding("INVALID", "rule_type", "rules", `${path}.type`, "unknown rule type"));
      }
      if (row.action != null && !actionOf(row.action)) {
        findings.push(finding("INVALID", "rule_action", "rules", `${path}.action`, "unknown rule action"));
      }
      if (row.type && row.type !== "MATCH" && !String(row.value || "").trim()) {
        findings.push(finding("INVALID", "rule_value", "rules", `${path}.value`, "rule value is empty"));
      }
    });
  }

  if (raw.peerEndpoint) {
    if (!parseHostPort(raw.peerEndpoint)) {
      findings.push(finding("INVALID", "peer_endpoint", "peers", "peerEndpoint", "peerEndpoint must be host:port, IPv4:port, or [IPv6]:port"));
    }
  }

  const peers = Array.isArray(raw.peers) ? raw.peers : [];
  peers.forEach((row, i) => {
    const path = `peers[${i}]`;
    if (!row || typeof row !== "object") {
      findings.push(finding("INVALID", "type", "peers", path, "peer must be an object"));
      return;
    }
    if (!parseHostPort(row.endpoint)) {
      findings.push(finding("INVALID", "peer_endpoint", "peers", `${path}.endpoint`, "peer endpoint must be host:port, IPv4:port, or [IPv6]:port"));
    }
    if (!publicKeyOk(row.publicRawB64)) {
      findings.push(finding("INVALID", "peer_pubkey", "peers", `${path}.publicRawB64`, "peer public key must be strict base64/base64url of 32 bytes"));
    }
    if (row.transport != null && row.transport !== "" && !OUTER_TRANSPORTS.includes(row.transport)) {
      findings.push(finding("INVALID", "enum", "peers", `${path}.transport`, "unknown peer transport"));
    }
  });

  if (inbounds.some((i) => i && i.protocol === "tunnel") && peers.length === 0) {
    findings.push(finding("INVALID", "tunnel_peers", "peers", "peers", "tunnel inbound requires at least one peer"));
  }
  if (inbounds.some((i) => i && i.protocol === "tunnel") && peers.length > 0 && !peers.some((p) => p && p.exit === true)) {
    findings.push(finding("INVALID", "tunnel_exit", "peers", "peers", "tunnel inbound requires a peer with exit=true"));
  }

  if (Array.isArray(raw.exposes)) {
    raw.exposes.forEach((row, i) => {
      if (!row || typeof row !== "object") return;
      if (!Array.isArray(row.allow) || row.allow.length === 0) {
        findings.push(finding("INVALID", "expose_allow", "peers", `exposes[${i}].allow`, "expose is missing an allow list"));
      }
    });
  }
  if (Array.isArray(raw.reverses)) {
    raw.reverses.forEach((row, i) => {
      if (!row || typeof row !== "object") return;
      if (!row.peer || !row.service) {
        findings.push(finding("INVALID", "reverse_ref", "peers", `reverses[${i}]`, "reverse inbound requires peer and service"));
      }
      const host = row.listen || "127.0.0.1";
      if (raw.link?.allowLan !== true && host !== "127.0.0.1" && host !== "::1") {
        findings.push(finding("WARN", "reverse_rebind", "peers", `reverses[${i}].listen`, "non-loopback reverse listen will rebind to loopback unless allowLan is true"));
      }
    });
  }

  const socksUser = raw.socksAuth && typeof raw.socksAuth.user === "string" ? raw.socksAuth.user : "";
  const socksPass = raw.socksAuth && typeof raw.socksAuth.pass === "string" ? raw.socksAuth.pass : "";
  if ((socksUser && !socksPass) || (!socksUser && socksPass)) {
    findings.push(finding("INVALID", "socks_auth", "structure", "socksAuth", "SOCKS username and password must be both set or both empty"));
  }

  const ident = raw.identity && typeof raw.identity === "object" ? raw.identity : null;
  if (ident && ident.privateJwk && typeof ident.privateJwk === "object" && Object.prototype.hasOwnProperty.call(ident.privateJwk, "d")) {
    findings.push(finding("WARN", "private_present", "identity", "identity.privateJwk", "a private scalar is present in config and must not be distributed; value not shown"));
  }
  let publicOk = false;
  if (hasPublicIdentity(ident)) {
    const fromRaw = ident.publicRawB64 != null && ident.publicRawB64 !== "" ? publicKeyOk(ident.publicRawB64) : null;
    const fromJwk = ident.publicJwk ? jwkOk(ident.publicJwk) : null;
    if (ident.publicRawB64 && !fromRaw) {
      findings.push(finding("INVALID", "identity_pubkey", "identity", "identity.publicRawB64", "identity publicRawB64 is not a strict 32-byte key"));
    } else if (ident.publicJwk && !fromJwk) {
      findings.push(finding("INVALID", "identity_jwk", "identity", "identity.publicJwk", "identity publicJwk must be OKP/X25519 with a strict 32-byte x"));
    } else if (fromRaw && fromJwk && !fromRaw.equals(fromJwk)) {
      findings.push(finding("INVALID", "identity_mismatch_fields", "identity", "identity", "publicRawB64 and publicJwk.x do not decode to the same key"));
    } else {
      publicOk = true;
      unverified.push("identity.privateJwk.match");
    }
  }

  const sealInConfig = Boolean(raw.seal && typeof raw.seal === "object");
  let sealFile = Boolean(opts.sealExists);
  if (!sealFile && configPath && opts.sealExists == null) {
    try {
      sealFile = ioOf(opts).exists(join(dirname(configPath), "lexis.seal.json"));
    } catch {
      sealFile = false;
    }
  }
  const sealEvidence = sealInConfig || sealFile;
  if (identityRequired(raw)) {
    if (hasPublicIdentity(ident) && !publicOk) {
      /* format errors already INVALID; still note match is not verified, but INVALID wins */
      unverified.push("identity.privateJwk.match");
    } else if (!hasPublicIdentity(ident) && !sealEvidence) {
      findings.push(finding("INVALID", "identity_missing", "identity", "identity", "required identity is missing and no seal evidence was found"));
    } else {
      if (!hasPublicIdentity(ident) && sealEvidence) {
        findings.push(finding("UNKNOWN", "seal_only", "identity", "identity", "required identity has seal evidence only; not unlocked, not verified"));
      }
      /* Public format OK is not a substitute for consistency. Do not read or unlock private material. */
      findings.push(finding("UNKNOWN", "identity_match_unverified", "identity", "identity", "required identity consistency cannot be verified without unlock; public-key format alone is not a substitute"));
      if (!unverified.includes("identity.privateJwk.match")) unverified.push("identity.privateJwk.match");
    }
  } else if (sealEvidence && !publicOk) {
    unverified.push("identity.seal.unlocked");
  }

  if (isJoined(raw)) {
    const token = raw.link && typeof raw.link.token === "string" ? raw.link.token : "";
    if (estimateTokenBits(token) < 128) {
      findings.push(finding("INVALID", "token_entropy", "identity", "link.token", "handshake token entropy is below 128 bits (value not shown)"));
    }
  }
  unverified.push("peer.dte.interop");
  unverified.push("peer.token.interop");

  const statusHost = typeof raw.statusHost === "string" && raw.statusHost.trim() ? raw.statusHost.trim() : "127.0.0.1";
  if (raw.statusHost == null || raw.statusHost === "") defaultsApplied.push({ path: "statusHost", value: "127.0.0.1" });
  const statusTokenSet = Boolean(raw.statusToken && String(raw.statusToken).trim());
  if (!loopbackHost(statusHost) && !statusTokenSet) {
    findings.push(finding("INVALID", "status_token", "structure", "statusToken", "non-loopback status host requires a status token (value not shown)"));
  }

  const maxConns = valueOrDefault(raw, "link.maxConns", 1024, findings);
  const maxHalf = valueOrDefault(raw, "link.maxHalfOpen", 512, findings);
  if (typeof maxConns === "number" && typeof maxHalf === "number" && maxConns < maxHalf) {
    findings.push(finding("WARN", "maxconns_halfopen", "limits", "link.maxConns", "maxConns is less than maxHalfOpen; half-open slots also count against maxConns"));
  }
  if (raw.outer && raw.outer.tlsVerify === false) {
    findings.push(finding("WARN", "tls_verify", "structure", "outer.tlsVerify", "TLS certificate verification is disabled"));
  }

  try {
    const cap = resolveAndroidCapture(raw);
    if (!cap.ok) {
      for (const reason of cap.reasons || []) {
        findings.push(finding("INVALID", "android_capture", "mode", "android", "android capture contract failed (details omitted if they would echo raw input)"));
        break;
      }
      if (!(cap.reasons || []).length) {
        findings.push(finding("INVALID", "android_capture", "mode", "android", "android capture contract failed"));
      }
    }
  } catch {
    findings.push(finding("INVALID", "android_capture", "mode", "android", "android capture evaluation failed"));
  }

  if (opts.envEnabled || opts.envSnapshot) {
    scope = "static+env-snapshot";
    envProbe = "snapshot";
    const snap = opts.envSnapshot;
    if (snap == null || typeof snap !== "object" || Array.isArray(snap)) {
      findings.push(finding("UNKNOWN", "env_snapshot", "env", "--env-json", "environment snapshot is missing or not an object"));
    } else {
      applyEnvSnapshot(raw, mode, statusHost, findings, snap);
    }
  }

  const classes = new Set(findings.map((f) => f.class));
  let code = 0;
  if (classes.has("INVALID") && findings.some((f) => f.class === "INVALID" && f.code !== "io_or_usage")) code = 1;
  /* usage/io already returned 4 */
  if (findings.some((f) => f.class === "CAPABILITY") && code === 0) code = 2;
  if (findings.some((f) => f.class === "UNKNOWN") && code === 0) code = 3;
  /* If both INVALID and CAPABILITY, priority is 1 */
  if (findings.some((f) => f.class === "INVALID")) code = 1;

  return finish(assemble(code, findings, { defaultsApplied, unverified, coverage, scope, envProbe, configPath }));
}

function valueOrDefault(raw, path, fallback, findings) {
  const bound = NUMERIC_BOUNDS[path];
  const parts = path.split(".");
  let cur = raw;
  for (const p of parts) {
    if (cur == null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, p)) return fallback;
    cur = cur[p];
  }
  const r = intInBound(cur, bound || { min: Number.MIN_SAFE_INTEGER, max: Number.MAX_SAFE_INTEGER });
  return r.ok ? r.n : null;
}

function configBinds(raw, mode, statusHost) {
  const binds = [];
  const inbounds = Array.isArray(raw.inbounds) ? raw.inbounds : [];
  /* Fixed ports only, matching actual agent binds. SOCKS UDP associate is udp.bind(0,"127.0.0.1") — not the configured TCP port. */
  const linuxMethod = raw.linux && typeof raw.linux === "object" && !Array.isArray(raw.linux) ? raw.linux.method : undefined;
  const transparentActive = mode === "system-forward" && linuxMethod !== "tun" && (linuxMethod == null || linuxMethod === "redirect" || linuxMethod === "tproxy");
  inbounds.forEach((row, i) => {
    if (!row || typeof row !== "object") return;
    const port = Number(row.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return;
    const address = row.listen == null || row.listen === "" ? "127.0.0.1" : String(row.listen);
    const proto = row.protocol;
    if (proto === "socks" || proto === "tcp" || proto === "tunnel" || proto === "http") {
      binds.push({ transport: "tcp", address, port, path: `inbounds[${i}]` });
    } else if (proto === "transparent") {
      if (!transparentActive) return;
      const taddr = linuxMethod === "tproxy" ? "0.0.0.0" : "127.0.0.1";
      binds.push({ transport: "tcp", address: taddr, port, path: `inbounds[${i}]` });
      binds.push({ transport: "udp", address: "0.0.0.0", port, path: `inbounds[${i}]` });
    }
  });
  const statusPort = valueOrDefault(raw, "statusPort", 17890, []);
  if (typeof statusPort === "number") binds.push({ transport: "tcp", address: statusHost || "127.0.0.1", port: statusPort, path: "statusPort" });
  if (mode === "system-forward") {
    const dnsPort = valueOrDefault(raw, "linux.dnsPort", 0, []);
    if (typeof dnsPort === "number" && dnsPort > 0) {
      binds.push({ transport: "udp", address: "127.0.0.1", port: dnsPort, path: "linux.dnsPort" });
    }
  }
  return binds;
}

function applyEnvSnapshot(raw, mode, statusHost, findings, snap) {
  if (snap.listeners == null) {
    findings.push(finding("UNKNOWN", "listeners_missing", "env", "listeners", "listeners field is missing from the snapshot"));
  } else if (snap.listeners && typeof snap.listeners === "object" && !Array.isArray(snap.listeners) && snap.listeners.unreadable) {
    findings.push(finding("UNKNOWN", "listeners_unreadable", "env", "listeners", "listener snapshot is unreadable"));
  } else if (!Array.isArray(snap.listeners)) {
    findings.push(finding("UNKNOWN", "listeners_type", "env", "listeners", "listeners must be an array or {unreadable:true}"));
  } else {
    const binds = configBinds(raw, mode, statusHost);
    for (const bind of binds) {
      let sawUnknown = false;
      let occupied = false;
      let malformed = false;
      for (const lis of snap.listeners) {
        if (!lis || typeof lis !== "object" || Array.isArray(lis)) {
          malformed = true;
          continue;
        }
        if (lis.unreadable) {
          sawUnknown = true;
          continue;
        }
        const transport = String(lis.transport || "").toLowerCase();
        if (transport !== "tcp" && transport !== "udp") {
          malformed = true;
          continue;
        }
        if (transport === "tcp") {
          const st = lis.state == null || lis.state === "" ? "LISTEN" : String(lis.state).toUpperCase();
          if (st !== "LISTEN") continue;
        }
        /* UDP: do not filter on TCP LISTEN. SOCKS does not contribute a fixed UDP port. */
        const rec = { transport, family: lis.family, address: lis.address, port: lis.port, v6only: lis.v6only };
        if (!listenerPortAddressComplete(rec)) {
          /* Required occupancy fields missing or unusable: not a known-empty table. */
          sawUnknown = true;
          continue;
        }
        const rel = occupancyRelation(bind, rec);
        if (rel === "yes") occupied = true;
        if (rel === "unknown") sawUnknown = true;
      }
      if (occupied) {
        findings.push(finding("CAPABILITY", "port_occupied", "env", bind.path, `${bind.transport} port ${bind.port} is occupied in the ${bind.transport} snapshot (sample only; not a bind probe)`));
      } else if (sawUnknown || malformed) {
        findings.push(finding("UNKNOWN", "port_occupancy_unknown", "env", bind.path, "listener snapshot is incomplete, malformed, or address-family/v6only is not known; occupancy not decided"));
      }
    }
  }

  if (mode === "system-forward" && (raw.linux?.method === "tun" || raw.linux?.method == null || raw.linux?.method === "redirect" || raw.linux?.method === "tproxy")) {
    /* tun method requires tunDev; other system-forward methods still optional */
    if (raw.linux?.method === "tun") {
      if (snap.tunDev == null) {
        findings.push(finding("UNKNOWN", "tun_missing", "env", "tunDev", "tunDev field is missing from the snapshot"));
      } else if (snap.tunDev && snap.tunDev.unreadable) {
        findings.push(finding("UNKNOWN", "tun_unreadable", "env", "tunDev", "tun device stat is unreadable"));
      } else if (!snap.tunDev.ok) {
        findings.push(finding("CAPABILITY", "tun_missing_dev", "env", "tunDev", "tun device is not available as a character device 10:200"));
      }
    }
    if (snap.euid == null && snap.caps == null) {
      findings.push(finding("UNKNOWN", "caps_missing", "env", "caps", "euid/caps fields are missing from the snapshot"));
    } else if (snap.caps && snap.caps.unreadable) {
      findings.push(finding("UNKNOWN", "caps_unreadable", "env", "caps", "capability snapshot is unreadable"));
    } else {
      const euid = snap.euid;
      const netAdmin = snap.caps && (snap.caps.netAdmin === true || (typeof snap.caps === "string" && /cap_net_admin/i.test(snap.caps)));
      if (euid !== 0 && netAdmin !== true) {
        if (euid == null && snap.caps == null) {
          /* already missing */
        } else if (snap.caps && snap.caps.netAdmin == null && typeof snap.caps !== "string" && euid !== 0) {
          findings.push(finding("UNKNOWN", "caps_incomplete", "env", "caps", "capability snapshot does not state netAdmin"));
        } else if (euid !== 0 && netAdmin !== true) {
          findings.push(finding("CAPABILITY", "net_admin", "env", "caps", "system-forward is missing a recorded net-admin/root capability"));
        }
      }
    }
    if (snap.commands == null) {
      findings.push(finding("UNKNOWN", "commands_missing", "env", "commands", "commands field is missing from the snapshot"));
    } else if (typeof snap.commands !== "object" || Array.isArray(snap.commands)) {
      findings.push(finding("UNKNOWN", "commands_type", "env", "commands", "commands snapshot is not an object; required ip field cannot be judged"));
    } else if (snap.commands.unreadable) {
      findings.push(finding("UNKNOWN", "commands_unreadable", "env", "commands", "commands snapshot is unreadable"));
    } else if (!Object.prototype.hasOwnProperty.call(snap.commands, "ip")) {
      findings.push(finding("UNKNOWN", "commands_ip_missing", "env", "commands.ip", "required commands.ip field is missing from the snapshot; not treated as known-present"));
    } else if (snap.commands.ip === false) {
      findings.push(finding("CAPABILITY", "ip_missing", "env", "commands.ip", "ip command is recorded as absent"));
    } else if (snap.commands.ip !== true) {
      findings.push(finding("UNKNOWN", "commands_ip_unknown", "env", "commands.ip", "commands.ip is not a clear true/false; not treated as known-present"));
    }
  }
}

function ioOf(opts) {
  return {
    readFile: opts.readFile || ((p, enc) => readFileSync(p, enc)),
    exists: opts.exists || ((p) => existsSync(p)),
    stat: opts.stat || ((p) => statSync(p)),
  };
}

function baseReport(partial) {
  return {
    ok: false,
    exit: 1,
    ready: false,
    verifiedSecrets: false,
    scope: "static",
    envProbe: "off",
    hostProbe: "NOT_RUN",
    preflight: PREFLIGHT_VERSION,
    findings: [],
    unverified: [],
    defaultsApplied: [],
    coverage: [],
    redacted: [...SECRET_KEYS],
    ...partial,
  };
}

function assemble(exit, findings, extra) {
  const invalid = findings.some((f) => f.class === "INVALID");
  const ok = exit === 0 && !invalid;
  return baseReport({
    ok,
    exit,
    ready: false,
    verifiedSecrets: false,
    findings,
    ...extra,
  });
}

function finish(report) {
  report.ready = false;
  report.verifiedSecrets = false;
  report.ok = report.exit === 0;
  return sanitizeReport(report);
}

const LEAK_RE = /("?(?:token|statusToken|pass|password|passphrase|privateJwk|d|seal)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[A-Za-z0-9+/=_-]{8,})/gi;

export function sanitizeText(text) {
  let s = String(text == null ? "" : text);
  s = s.replace(LEAK_RE, "$1[redacted]");
  s = s.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[redacted-key]");
  return s;
}

function sanitizeReport(report) {
  const out = { ...report, ready: false, verifiedSecrets: false, hostProbe: "NOT_RUN" };
  out.findings = (report.findings || []).map((f) => ({
    ...f,
    message: sanitizeText(f.message),
    path: sanitizeText(f.path || ""),
  }));
  out.configPath = sanitizeText(report.configPath || "");
  return out;
}

export function formatReport(report, format) {
  const r = sanitizeReport(report);
  if (format === "json") {
    return `${sanitizeText(JSON.stringify(r, null, 2))}\n`;
  }
  const lines = [];
  lines.push(`lexis-preflight ${r.preflight}`);
  lines.push(`exit=${r.exit} ok=${r.ok} ready=false scope=${r.scope} envProbe=${r.envProbe} hostProbe=NOT_RUN verifiedSecrets=false`);
  lines.push("static result only; not READY, not an install/safety pass, secrets not verified");
  lines.push("host live probe is NOT_RUN (not implemented); --env-probe without --env-json is usage exit 4; --env-json is snapshot-only and never a completed live check");
  if (r.configPath) lines.push(`config=${r.configPath}`);
  for (const f of r.findings || []) {
    lines.push(`- [${f.class}] ${f.code} ${f.path}: ${f.message}`);
  }
  if (r.defaultsApplied && r.defaultsApplied.length) {
    lines.push("defaults applied (not written):");
    for (const d of r.defaultsApplied) lines.push(`  ${d.path}=${d.value}`);
  }
  if (r.unverified && r.unverified.length) {
    lines.push("unverified:");
    for (const u of r.unverified) lines.push(`  ${u}`);
  }
  return `${lines.join("\n")}\n`;
}

export function parseArgv(argv) {
  const out = { format: "text", help: false, errors: [] };
  const a = Array.from(argv || []);
  for (let i = 0; i < a.length; i += 1) {
    const tok = a[i];
    if (tok === "--help" || tok === "-h") out.help = true;
    else if (tok === "--format") {
      const v = a[i + 1];
      if (!v || v.startsWith("--")) out.errors.push("missing --format value");
      else if (v !== "json" && v !== "text") out.errors.push("invalid --format");
      else out.format = v;
      i += 1;
    } else if (tok === "--config") {
      const v = a[i + 1];
      if (!v || v.startsWith("--")) out.errors.push("missing --config value");
      else out.config = v;
      i += 1;
    } else if (tok === "--env-json") {
      const v = a[i + 1];
      if (!v || v.startsWith("--")) out.errors.push("missing --env-json value");
      else out.envJson = v;
      i += 1;
    } else if (tok === "--env-probe") {
      out.envProbe = true;
    } else if (tok.startsWith("--")) {
      out.errors.push("unknown flag");
    } else {
      out.errors.push("unexpected argument");
    }
  }
  return out;
}

export function runCli(argv, io) {
  const parsed = parseArgv(argv);
  if (parsed.help && !parsed.errors.length) {
    return {
      exit: 0,
      stdout: "usage: node lexis-preflight.mjs [--config PATH] [--format json|text] [--env-json SNAPSHOT.json] [--env-probe]\n" +
        "  --env-json PATH   inject a complete environment snapshot; missing required fields are UNKNOWN; never falls back to the host\n" +
        "  --env-probe       without --env-json: usage exit 4. Host live probe is NOT_RUN / not implemented in this batch; this flag is not a completed live environment check.\n",
      stderr: "",
    };
  }
  if (parsed.errors.length) {
    return { exit: 4, stdout: "", stderr: "usage error\n" };
  }
  if (parsed.envProbe && !parsed.envJson) {
    return { exit: 4, stdout: "", stderr: "usage: --env-probe without --env-json is exit 4; host live probe is NOT_RUN / not implemented; pass --env-json for snapshot-only diagnostics (not a completed live check)\n" };
  }
  const here = dirname(fileURLToPath(import.meta.url));
  const configPath = resolve(parsed.config || join(here, "lexis.config.json"));
  const fsio = io || {
    readFile: (p, enc) => readFileSync(p, enc),
    exists: (p) => existsSync(p),
    stat: (p) => statSync(p),
  };
  let envSnapshot;
  let envEnabled = false;
  if (parsed.envJson) {
    envEnabled = true;
    const envPath = resolve(parsed.envJson);
    const got = readText(envPath, fsio);
    if (!got.ok) {
      const report = preflight({ configPath, configText: "{}" }); /* will be replaced */
      const dummy = {
        ok: false,
        exit: 4,
        ready: false,
        verifiedSecrets: false,
        scope: "static+env-snapshot",
        envProbe: "snapshot",
        preflight: PREFLIGHT_VERSION,
        findings: [finding("INVALID", ioExitMessage(got.code), "io", envPath, `env-json read failed (${ioExitMessage(got.code)})`)],
        unverified: [],
        defaultsApplied: [],
        coverage: [],
        redacted: [...SECRET_KEYS],
        configPath,
      };
      dummy.findings[0].class = "INVALID";
      const text = formatReport(dummy, parsed.format);
      return parsed.format === "json" ? { exit: 4, stdout: text, stderr: "" } : { exit: 4, stdout: text, stderr: parsed.format === "text" ? "" : "" };
    }
    try {
      envSnapshot = JSON.parse(got.text);
    } catch {
      const dummy = {
        ok: false,
        exit: 4,
        ready: false,
        verifiedSecrets: false,
        scope: "static+env-snapshot",
        envProbe: "snapshot",
        preflight: PREFLIGHT_VERSION,
        findings: [finding("INVALID", "json_syntax", "io", envPath, "env-json JSON syntax error")],
        unverified: [],
        defaultsApplied: [],
        coverage: [],
        redacted: [...SECRET_KEYS],
        configPath,
      };
      return { exit: 4, stdout: formatReport(dummy, parsed.format), stderr: "" };
    }
  }
  try {
    const report = preflight({
      configPath,
      envEnabled,
      envSnapshot,
      readFile: fsio.readFile,
      exists: fsio.exists,
      stat: fsio.stat,
    });
    return { exit: report.exit, stdout: formatReport(report, parsed.format), stderr: "" };
  } catch {
    return { exit: 4, stdout: "", stderr: "internal error\n" };
  }
}

export function isDirectRun() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fileURLToPath(import.meta.url) === resolve(entry);
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  const result = runCli(process.argv.slice(2));
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(sanitizeText(result.stderr));
  process.exit(result.exit);
}
