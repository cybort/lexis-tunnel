/**
 * PR007 host-batch1 (r36 / r2): Linux current-netns read-only env snapshot collector.
 * stdout-only. No file output, mkdir, or chmod. Import has no side effects.
 * Does not prove availability or READY. Does not fill --env-json. Does not unlock.
 */
import { spawn } from "node:child_process";
import { closeSync, fstatSync, openSync, readSync, readlinkSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isAbsolute, join, resolve as resolvePath } from "node:path";

export const COLLECT_VERSION = "pr007-host-batch2-r37";
export const SNAPSHOT_VERSION = "lexis-env-snapshot-1";

export const LIMITS = Object.freeze({
  sourceMs: 200,
  totalMs: 2000,
  chunk: 16 * 1024,
  tableMaxBytes: 1024 * 1024,
  tableMaxLines: 8192,
  lineMaxBytes: 4096,
  tablesPlusStatusMax: 4 * 1024 * 1024 + 64 * 1024,
  statusMax: 64 * 1024,
  stdoutMax: 4 * 1024 * 1024,
  stderrMax: 4 * 1024,
  pathInputMax: 8 * 1024,
  pathMaxEntries: 32,
  pathItemMax: 4096,
  killWaitMs: 150,
  stdinMax: 64 * 1024,
  progressMaxMessages: 32,
  progressPrefix: "LEXIS_COLLECT_PROGRESS ",
});

/** Module-level single-owner slot. An unconfirmed exit holds the quota; later calls must not spawn. */
export const collectorOwner = {
  inFlight: false,
  held: false,
  heldPid: null,
  lastCleanup: null,
  lastReason: null,
};

export function collectorOwnerSnapshot(owner = collectorOwner) {
  return {
    inFlight: owner.inFlight,
    held: owner.held,
    heldPid: owner.heldPid,
    lastCleanup: owner.lastCleanup,
    lastReason: owner.lastReason,
  };
}


const CAP_NET_ADMIN = 21n;
const TUN_MAJOR = 10;
const TUN_MINOR = 200;

export function monotonicMs() {
  return Number(process.hrtime.bigint() / 1000000n);
}

/** glibc-compatible dev_t major/minor (64-bit), not an 8+8 shift. */
export function devMajor(rdev) {
  const d = BigInt(rdev) & ((1n << 64n) - 1n);
  let major = (d & 0x00000000000fff00n) >> 8n;
  major |= (d & 0xfffff00000000000n) >> 32n;
  return Number(major);
}

export function devMinor(rdev) {
  const d = BigInt(rdev) & ((1n << 64n) - 1n);
  let minor = d & 0x00000000000000ffn;
  minor |= (d & 0x00000ffffff00000n) >> 12n;
  return Number(minor);
}

export function gnuMakedev(major, minor) {
  const ma = BigInt(major);
  const mi = BigInt(minor);
  let dev = (ma & 0xfffn) << 8n;
  dev |= (ma & 0xfffff000n) << 32n;
  dev |= mi & 0xffn;
  dev |= (mi & 0xffffff00n) << 12n;
  return dev;
}

export function parseIpv4ProcHex(hex) {
  if (!/^[0-9A-Fa-f]{8}$/.test(hex)) return null;
  const n = Number.parseInt(hex, 16);
  if (!Number.isInteger(n)) return null;
  return `${n & 255}.${(n >> 8) & 255}.${(n >> 16) & 255}.${(n >> 24) & 255}`;
}

export function parseIpv6ProcHex(hex) {
  if (!/^[0-9A-Fa-f]{32}$/.test(hex)) return null;
  const bytes = [];
  for (let i = 0; i < 4; i++) {
    const word = Number.parseInt(hex.slice(i * 8, i * 8 + 8), 16);
    if (!Number.isInteger(word)) return null;
    bytes.push(word & 255, (word >> 8) & 255, (word >> 16) & 255, (word >> 24) & 255);
  }
  const groups = [];
  for (let i = 0; i < 8; i++) {
    groups.push(((bytes[i * 2] << 8) | bytes[i * 2 + 1]).toString(16));
  }
  return compressIpv6(groups);
}

function compressIpv6(groups) {
  let best = { start: -1, len: 0 };
  let i = 0;
  while (i < 8) {
    if (groups[i] === "0") {
      let j = i;
      while (j < 8 && groups[j] === "0") j++;
      if (j - i > best.len) best = { start: i, len: j - i };
      i = j;
    } else i++;
  }
  if (best.len < 2) return groups.join(":");
  const head = groups.slice(0, best.start).join(":");
  const tail = groups.slice(best.start + best.len).join(":");
  return `${head}::${tail}`;
}

export function parseProcNetTable(text, { transport, family }) {
  const findings = { rows: [], incomplete: false, reasons: [], header: false };
  if (typeof text !== "string") {
    findings.incomplete = true;
    findings.reasons.push("not_text");
    return findings;
  }
  const lines = text.split(/\n/);
  /* Empty / whitespace-only / missing header is not a complete empty table. */
  const headerIndex = lines.findIndex((ln) => ln.trim() !== "");
  if (headerIndex < 0 || !/local_address/i.test(lines[headerIndex])) {
    findings.incomplete = true;
    findings.reasons.push(headerIndex < 0 ? "empty_source" : "missing_header");
    return findings;
  }
  findings.header = true;
  const start = headerIndex + 1;
  for (let i = start; i < lines.length; i++) {
    const raw = lines[i];
    if (raw === "" && i === lines.length - 1) continue;
    if (raw.length > LIMITS.lineMaxBytes) {
      findings.incomplete = true;
      findings.reasons.push("line_too_long");
      break;
    }
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    /* sl local_address rem_address st ... */
    if (parts.length < 4) {
      findings.incomplete = true;
      findings.reasons.push("short_line");
      continue;
    }
    const loc = parts[1] || "";
    const st = (parts[3] || "").toUpperCase();
    const colon = loc.lastIndexOf(":");
    if (colon <= 0) {
      findings.incomplete = true;
      findings.reasons.push("bad_local");
      continue;
    }
    const addrHex = loc.slice(0, colon);
    const portHex = loc.slice(colon + 1);
    const port = Number.parseInt(portHex, 16);
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
      findings.incomplete = true;
      findings.reasons.push("bad_port");
      continue;
    }
    const address = family === "ipv6" ? parseIpv6ProcHex(addrHex) : parseIpv4ProcHex(addrHex);
    if (!address) {
      findings.incomplete = true;
      findings.reasons.push("bad_address");
      continue;
    }
    if (transport === "tcp") {
      if (st !== "0A") continue;
    }
    findings.rows.push({
      transport,
      family,
      address,
      port,
      ...(transport === "tcp" ? { state: "LISTEN" } : {}),
    });
  }
  return findings;
}

export function parseCapEff(statusText) {
  if (typeof statusText !== "string") return { ok: false, reason: "not_text" };
  const m = statusText.match(/^CapEff:\s*([0-9A-Fa-f]+)\s*$/m);
  if (!m) return { ok: false, reason: "missing_capeff" };
  const hex = m[1];
  if (hex.length === 0 || hex.length > 32) return { ok: false, reason: "capeff_length" };
  let bits;
  try {
    bits = BigInt(`0x${hex}`);
  } catch {
    return { ok: false, reason: "capeff_parse" };
  }
  return { ok: true, netAdmin: ((bits >> CAP_NET_ADMIN) & 1n) === 1n, capEffHex: hex.toLowerCase() };
}

export function splitPathEnv(pathEnv) {
  const raw = pathEnv == null ? "" : String(pathEnv);
  const incomplete = [];
  if (raw.length > LIMITS.pathInputMax) {
    return { entries: [], incomplete: ["path_input_truncated"] };
  }
  const seen = new Set();
  const entries = [];
  for (const part of raw.split(":")) {
    if (entries.length >= LIMITS.pathMaxEntries) {
      incomplete.push("path_entry_limit");
      break;
    }
    if (!part) {
      incomplete.push("empty_or_relative");
      continue;
    }
    if (part.length > LIMITS.pathItemMax) {
      incomplete.push("path_item_too_long");
      continue;
    }
    if (!isAbsolute(part) || part === "/" && false) {
      /* keep going; "/" is absolute */
    }
    if (!isAbsolute(part)) {
      incomplete.push("empty_or_relative");
      continue;
    }
    if (seen.has(part)) continue;
    seen.add(part);
    entries.push(part);
  }
  return { entries, incomplete };
}

/**
 * Look for a regular executable named "ip" in absolute PATH dirs only.
 * Does not exec, does not readdir the directory, does not treat a directory as ip.
 * Incomplete search must not yield ip=false.
 */
export function searchIpInPath(pathEnv, statFn) {
  const split = splitPathEnv(pathEnv);
  let found = false;
  const reasons = [...split.incomplete];
  for (const dir of split.entries) {
    const candidate = join(dir, "ip");
    let st;
    try {
      st = statFn(candidate);
    } catch (err) {
      const code = err && err.code;
      if (code === "ENOENT") continue;
      reasons.push(code || "stat_error");
      continue;
    }
    if (!st) {
      reasons.push("stat_empty");
      continue;
    }
    const isFile = typeof st.isFile === "function" ? st.isFile() : st.isFile === true;
    if (!isFile) {
      /* directory or special: not a program; keep searching */
      continue;
    }
    const mode = Number(st.mode);
    if (!Number.isInteger(mode) || (mode & 0o111) === 0) {
      continue;
    }
    found = true;
    break;
  }
  if (found) return { ip: true, incomplete: reasons.length > 0 };
  if (reasons.length) return { unreadable: true, reasons };
  return { ip: false };
}

export function classifyTunStat(st) {
  if (!st) return { unreadable: true, reason: "no_stat" };
  const isChar = typeof st.isCharacterDevice === "function" ? st.isCharacterDevice() : st.isCharacterDevice === true;
  if (!isChar) return { ok: false, reason: "not_char" };
  if (st.rdev == null) return { unreadable: true, reason: "no_rdev" };
  let major;
  let minor;
  try {
    major = devMajor(st.rdev);
    minor = devMinor(st.rdev);
  } catch {
    return { unreadable: true, reason: "rdev_decode" };
  }
  if (!Number.isInteger(major) || !Number.isInteger(minor)) {
    return { unreadable: true, reason: "rdev_decode" };
  }
  if (major === TUN_MAJOR && minor === TUN_MINOR) return { ok: true, major, minor };
  return { ok: false, major, minor, reason: "not_tun_10_200" };
}

function emptyUnreadableEnv(extra = {}) {
  return {
    listeners: { unreadable: true },
    tunDev: { unreadable: true },
    caps: { unreadable: true },
    commands: { unreadable: true },
    ...extra,
  };
}

function compactUnknown(status, extra = {}) {
  return {
    snapshotVersion: SNAPSHOT_VERSION,
    collector: { version: COLLECT_VERSION, status, ...extra.collector },
    platform: extra.platform || "unknown",
    timedOut: Boolean(extra.timedOut),
    hostProbeNote: "NOT_RUN_on_preflight; this object is a collector snapshot, not a completed capability proof and not READY",
    listeners: { unreadable: true },
    tunDev: { unreadable: true },
    caps: { unreadable: true },
    commands: { unreadable: true },
    sources: extra.sources || [],
  };
}

/**
 * In-process assembly from already-read source records. Used by tests and the worker.
 * records.tables = { tcp, tcp6, udp, udp6 } each { ok, text, error, truncated }
 */
export function assembleSnapshot({
  platform,
  euid,
  pathEnv,
  tables,
  statusText,
  statusError,
  tunStat,
  tunError,
  netnsBefore,
  netnsAfter,
  timedOut = false,
  sources = [],
  pathStatFn,
} = {}) {
  const meta = {
    snapshotVersion: SNAPSHOT_VERSION,
    collector: { version: COLLECT_VERSION, status: "ok" },
    collectedAtWall: new Date().toISOString(),
    collectedAtMonotonicMs: null,
    ttlBudgetMs: LIMITS.totalMs,
    timedOut: Boolean(timedOut),
    platform: platform || "unknown",
    hostProbeNote: "NOT_RUN_on_preflight; collector sample only; not READY; not a live capability proof",
    sources,
  };
  if (platform !== "linux") {
    meta.collector.status = "not_implemented";
    Object.assign(meta, emptyUnreadableEnv());
    return meta;
  }

  const names = ["tcp", "tcp6", "udp", "udp6"];
  let listenersComplete = true;
  const allRows = [];
  const counts = {};
  for (const name of names) {
    const rec = (tables && tables[name]) || { ok: false, error: "missing" };
    const transport = name.startsWith("udp") ? "udp" : "tcp";
    const family = name.endsWith("6") ? "ipv6" : "ipv4";
    if (!rec.ok || rec.truncated || rec.error) {
      listenersComplete = false;
      counts[name] = { unreadable: true, error: rec.error || (rec.truncated ? "truncated" : "unread") };
      continue;
    }
    const parsed = parseProcNetTable(rec.text, { transport, family });
    counts[name] = { rows: parsed.rows.length, incomplete: parsed.incomplete, reasons: parsed.reasons };
    if (parsed.incomplete) listenersComplete = false;
    else allRows.push(...parsed.rows);
  }
  if (netnsBefore && netnsAfter && netnsBefore !== netnsAfter) {
    listenersComplete = false;
    counts.netns = { changed: true };
  }
  meta.listenerCounts = counts;
  if (listenersComplete) meta.listeners = allRows;
  else meta.listeners = { unreadable: true };

  if (tunError) meta.tunDev = { unreadable: true };
  else meta.tunDev = classifyTunStat(tunStat);

  if (typeof euid === "number" && Number.isInteger(euid) && euid >= 0) meta.euid = euid;
  if (statusError || statusText == null) {
    meta.caps = { unreadable: true };
  } else {
    const cap = parseCapEff(statusText);
    if (!cap.ok) meta.caps = { unreadable: true };
    else meta.caps = { netAdmin: cap.netAdmin };
  }

  const ip = searchIpInPath(pathEnv, pathStatFn || ((target) => statSync(target)));
  if (ip.ip === true) meta.commands = { ip: true };
  else if (ip.unreadable) meta.commands = { unreadable: true };
  else meta.commands = { ip: false };

  if (timedOut || !listenersComplete || meta.tunDev.unreadable || meta.caps.unreadable || meta.commands.unreadable) {
    meta.collector.status = timedOut ? "unknown_timeout" : "unknown";
  }
  return meta;
}

/** Bounded open/read/close. May block; must run in a killable worker, not on the CLI event loop. */
export function readBoundedFile(path, { maxBytes, deadlineMs, now = monotonicMs } = {}) {
  const fd = openSync(path, "r");
  let buf = Buffer.alloc(0);
  let truncated = null;
  try {
    const tmp = Buffer.alloc(LIMITS.chunk);
    for (;;) {
      if (typeof deadlineMs === "number" && now() >= deadlineMs) {
        truncated = "timeout";
        break;
      }
      const n = readSync(fd, tmp, 0, tmp.length, null);
      if (n === 0) break;
      buf = Buffer.concat([buf, tmp.subarray(0, n)]);
      if (buf.length > maxBytes) {
        truncated = "bytes";
        break;
      }
    }
  } finally {
    closeSync(fd);
  }
  return { text: buf.toString("utf8"), truncated, bytes: buf.length };
}

function emitProgress(name) {
  try {
    process.stderr.write(`${LIMITS.progressPrefix}${name}\n`);
  } catch {
    /* ignore */
  }
}

function workerReadAll(cfg) {
  const now0 = monotonicMs();
  const totalDeadline = now0 + (cfg.totalMs ?? LIMITS.totalMs);
  const procRoot = cfg.procRoot || "/proc";
  const tunPath = cfg.tunPath || "/dev/net/tun";
  const pathEnv = cfg.pathEnv != null ? cfg.pathEnv : process.env.PATH || "";
  const platform = cfg.platform || process.platform;
  const sources = [];
  const tables = {};
  let statusText;
  let statusError;
  let tunStat;
  let tunError;
  let netnsBefore;
  let netnsAfter;
  let timedOut = false;
  let budgetUsed = 0;

  const remain = () => Math.max(0, totalDeadline - monotonicMs());
  const timeSource = (name, fn) => {
    const start = monotonicMs();
    const srcDeadline = start + Math.min(cfg.sourceMs ?? LIMITS.sourceMs, remain());
    let error = null;
    let result;
    try {
      if (remain() <= 0) {
        timedOut = true;
        throw Object.assign(new Error("total_budget"), { code: "TIMEOUT" });
      }
      result = fn(srcDeadline);
    } catch (err) {
      error = err && err.code ? err.code : (err && err.message) || "error";
      if (error === "TIMEOUT" || (typeof srcDeadline === "number" && monotonicMs() >= srcDeadline && remain() <= 0)) {
        timedOut = true;
      }
    }
    const elapsed = monotonicMs() - start;
    budgetUsed += elapsed;
    sources.push({ source: name, ok: !error && !(result && result.truncated), elapsedMs: elapsed, error: error || (result && result.truncated) || null });
    emitProgress(name);
    return { result, error };
  };
  emitProgress("start");

  if (platform !== "linux") {
    return assembleSnapshot({ platform, sources, timedOut: false });
  }

  try {
    netnsBefore = readlinkSync(join(procRoot, "self/ns/net"));
  } catch {
    netnsBefore = null;
  }

  const tableNames = ["tcp", "tcp6", "udp", "udp6"];
  let tablesPlusStatusBytes = 0;
  let tablesPlusStatusExceeded = false;
  for (const name of tableNames) {
    if (tablesPlusStatusExceeded) {
      tables[name] = { ok: false, error: "tables_plus_status_max", truncated: "bytes" };
      emitProgress(`net/${name}`);
      sources.push({ source: `net/${name}`, ok: false, elapsedMs: 0, error: "tables_plus_status_max" });
      continue;
    }
    const { result, error } = timeSource(`net/${name}`, (deadline) =>
      readBoundedFile(join(procRoot, "net", name), { maxBytes: LIMITS.tableMaxBytes, deadlineMs: deadline }),
    );
    if (error) tables[name] = { ok: false, error };
    else tables[name] = { ok: !result.truncated, text: result.text, truncated: result.truncated, error: result.truncated || null, bytes: result.bytes };
    if (tables[name].text && tables[name].text.split("\n").length - 1 > LIMITS.tableMaxLines) {
      tables[name] = { ok: false, error: "too_many_lines", truncated: "lines" };
    }
    tablesPlusStatusBytes += (result && result.bytes) || 0;
    if (tablesPlusStatusBytes > LIMITS.tablesPlusStatusMax) {
      tablesPlusStatusExceeded = true;
      tables[name] = { ok: false, error: "tables_plus_status_max", truncated: "bytes", text: tables[name].text };
    }
  }

  if (tablesPlusStatusExceeded) {
    statusError = "tables_plus_status_max";
    emitProgress("self/status");
    sources.push({ source: "self/status", ok: false, elapsedMs: 0, error: "tables_plus_status_max" });
  } else {
    const st = timeSource("self/status", (deadline) =>
      readBoundedFile(join(procRoot, "self/status"), { maxBytes: LIMITS.statusMax, deadlineMs: deadline }),
    );
    if (st.error) statusError = st.error;
    else if (st.result.truncated) statusError = st.result.truncated;
    else statusText = st.result.text;
    tablesPlusStatusBytes += (st.result && st.result.bytes) || 0;
    if (tablesPlusStatusBytes > LIMITS.tablesPlusStatusMax) {
      statusError = "tables_plus_status_max";
      statusText = undefined;
    }
  }

  const tun = timeSource("tunDev", () => {
    const s = statSync(tunPath);
    /* access rdev via fstat-equivalent already in s */
    return s;
  });
  if (tun.error) tunError = tun.error;
  else tunStat = tun.result;

  try {
    netnsAfter = readlinkSync(join(procRoot, "self/ns/net"));
  } catch {
    netnsAfter = null;
  }

  let euid;
  try {
    euid = typeof process.geteuid === "function" ? process.geteuid() : process.getuid();
  } catch {
    euid = undefined;
  }

  const snap = assembleSnapshot({
    platform,
    euid,
    pathEnv,
    tables,
    statusText,
    statusError,
    tunStat,
    tunError,
    netnsBefore,
    netnsAfter,
    timedOut,
    sources,
    pathStatFn: (target) => statSync(target),
  });
  snap.collectedAtMonotonicMs = budgetUsed;
  return snap;
}

export function stringifySnapshot(snap) {
  const text = JSON.stringify(snap);
  if (Buffer.byteLength(text, "utf8") <= LIMITS.stdoutMax) return text;
  const compact = compactUnknown("too_large", { platform: snap.platform, timedOut: snap.timedOut, sources: [] });
  compact.collector.reason = "stdout_exceeded_4MiB";
  return JSON.stringify(compact);
}

function redactErr(text) {
  const s = String(text || "").replace(/CANARY_[A-Z0-9_]+/g, "[redacted]");
  const buf = Buffer.from(s, "utf8");
  if (buf.length <= LIMITS.stderrMax) return s;
  return buf.subarray(0, LIMITS.stderrMax).toString("utf8");
}

/**
 * Run the killable worker and wait for exit confirmation.
 * A single module owner is required. Timeout is not "already exited".
 * An unconfirmed exit holds the quota: later collectViaWorker calls must not spawn.
 */
export function collectViaWorker(config = {}, { execPath = process.execPath, scriptPath = fileURLToPath(import.meta.url), spawnImpl = spawn, now = monotonicMs, owner = collectorOwner } = {}) {
  const totalMs = config.totalMs ?? LIMITS.totalMs;
  const sourceMs = config.sourceMs ?? LIMITS.sourceMs;
  const killWaitMs = config.killWaitMs ?? LIMITS.killWaitMs;
  const refuse = (reason, cleanup) => {
    const snap = compactUnknown(reason, { platform: config.platform || process.platform });
    snap.collector.exitConfirmed = false;
    snap.collector.quotaHeld = Boolean(owner.held);
    return Promise.resolve({
      snapshot: snap,
      pid: owner.heldPid,
      exited: false,
      killed: false,
      cleanup,
      spawned: false,
      timedOut: false,
      stderr: "",
    });
  };
  if (owner.held) return refuse("quota_held_cleanup_incomplete", "quota_held");
  if (owner.inFlight) return refuse("owner_busy", "busy");

  owner.inFlight = true;
  owner.lastReason = null;

  let child;
  try {
    child = spawnImpl(execPath, [scriptPath, "--internal-worker"], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, ...(config.childEnv || {}) },
    });
  } catch (err) {
    owner.inFlight = false;
    owner.lastCleanup = "start_failed";
    owner.lastReason = err && err.code ? err.code : "spawn_throw";
    const snap = compactUnknown("worker_start_failed", { platform: config.platform || process.platform });
    snap.collector.exitConfirmed = true;
    snap.collector.startError = owner.lastReason;
    return Promise.resolve({
      snapshot: snap,
      pid: null,
      exited: true,
      killed: false,
      cleanup: "start_failed",
      spawned: false,
      timedOut: false,
      stderr: "",
    });
  }

  const pid = child.pid ?? null;
  let stdout = "";
  let stderr = "";
  let stdoutBytes = 0;
  let stderrBytes = 0;
  let stdoutStopped = false;
  let stderrStopped = false;
  let settled = false;
  let exitCode = null;
  let signal = null;
  let killed = false;
  let spawnFailed = false;
  let startError = null;
  let killReason = null;
  let progressCount = 0;
  let exitedBeforeKill = false;
  const started = now();

  const requestKill = (reason) => {
    if (settled || killed) {
      if (!killReason) killReason = reason;
      return;
    }
    killed = true;
    killReason = reason;
    try {
      child.kill("SIGKILL");
    } catch {
      /* already gone */
    }
  };

  if (child.stdout && child.stdout.setEncoding) child.stdout.setEncoding("utf8");
  if (child.stderr && child.stderr.setEncoding) child.stderr.setEncoding("utf8");
  if (child.stdout && child.stdout.on) {
    child.stdout.on("data", (chunk) => {
      const n = Buffer.byteLength(chunk);
      stdoutBytes += n;
      if (settled || stdoutStopped) return;
      if (stdoutBytes > LIMITS.stdoutMax) {
        stdoutStopped = true;
        requestKill("stdout_cap");
        return;
      }
      stdout += chunk;
    });
  }
  if (child.stderr && child.stderr.on) {
    child.stderr.on("data", (chunk) => {
      const n = Buffer.byteLength(chunk);
      stderrBytes += n;
      if (settled) return;
      const text = String(chunk);
      if (!stderrStopped) {
        if (stderrBytes > LIMITS.stderrMax) {
          stderrStopped = true;
          /* keep looking for progress in this chunk's prefix only */
        } else {
          stderr += text;
        }
      }
      const window = text;
      for (const line of window.split("\n")) {
        if (!line.startsWith(LIMITS.progressPrefix)) continue;
        progressCount += 1;
        if (progressCount > LIMITS.progressMaxMessages) {
          requestKill("progress_cap");
          return;
        }
        armSourceWatchdog();
      }
    });
  }

  let sourceTimer = null;
  function armSourceWatchdog() {
    if (sourceTimer) clearTimeout(sourceTimer);
    if (settled) return;
    sourceTimer = setTimeout(() => requestKill("source_deadline"), sourceMs);
  }
  let totalTimer = null;

  const waitExit = (ms) =>
    new Promise((resolve) => {
      if (exitCode != null || signal != null) return resolve({ exitCode, signal, spawnFailed });
      const t = setTimeout(() => resolve({ exitCode, signal, waited: true, spawnFailed }), ms);
      const onDone = (code, sig) => {
        clearTimeout(t);
        if (exitCode == null && signal == null) {
          exitCode = code;
          signal = sig;
        }
        resolve({ exitCode: code, signal: sig, spawnFailed });
      };
      if (child.once) child.once("exit", onDone);
      else resolve({ exitCode, signal, waited: true, spawnFailed });
    });

  if (child.once) {
    child.once("error", (err) => {
      spawnFailed = true;
      startError = err && err.code ? err.code : "spawn_error";
      if (pid == null && exitCode == null && signal == null) {
        /* never started: treat as confirmed start failure, no leftover process */
        exitCode = 1;
        signal = "SPAWN_ERROR";
      }
    });
  }
  if (child.stdin && child.stdin.once) {
    child.stdin.once("error", (err) => {
      startError = startError || (err && err.code) || "stdin_error";
      if (!settled && (exitCode == null && signal == null)) requestKill("stdin_error");
    });
  }

  try {
    if (child.stdin && child.stdin.write) child.stdin.write(JSON.stringify(config));
    if (child.stdin && child.stdin.end) child.stdin.end();
  } catch (err) {
    startError = startError || (err && err.code) || "stdin_write";
    requestKill("stdin_error");
  }

  return (async () => {
    try {
      armSourceWatchdog();
      totalTimer = setTimeout(() => requestKill("total_deadline"), totalMs);
      const first = await waitExit(totalMs + 5);
      const gotExit = first.exitCode != null || first.signal != null;
      if (gotExit && !killed) {
        exitedBeforeKill = true;
        settled = true;
        if (sourceTimer) clearTimeout(sourceTimer);
        if (totalTimer) clearTimeout(totalTimer);
        const snap = parseWorkerStdout(stdout, { platform: config.platform || process.platform, stderr, pid, killed: false, exitCode, signal });
        owner.inFlight = false;
        owner.lastCleanup = "exited";
        return { snapshot: snap, pid, exited: true, exitCode, signal, killed: false, cleanup: spawnFailed ? "start_failed" : "exited", spawned: true, timedOut: false, exitedBeforeKill: true, stderr: redactErr(stderr) };
      }
      /* Timeout or cap/source kill: not "already exited". */
      if (!killed) requestKill(killReason || "total_deadline");
      const second = await waitExit(killWaitMs);
      const exited = second.exitCode != null || second.signal != null;
      settled = true;
      if (sourceTimer) clearTimeout(sourceTimer);
      if (totalTimer) clearTimeout(totalTimer);
      if (!exited) {
        const snap = compactUnknown("cleanup_incomplete", {
          platform: config.platform || process.platform,
          timedOut: true,
          collector: { pid, killRequested: true, exitConfirmed: false, killReason, quotaHeld: true },
        });
        owner.inFlight = false;
        owner.held = true;
        owner.heldPid = pid;
        owner.lastCleanup = "incomplete";
        owner.lastReason = killReason;
        return { snapshot: snap, pid, exited: false, exitCode, signal, killed: true, cleanup: "incomplete", spawned: true, timedOut: true, exitedBeforeKill: false, killReason, stderr: redactErr(stderr) };
      }
      const status = killReason === "stdout_cap" || killReason === "progress_cap" || killReason === "stdin_error" || killReason === "source_deadline" || killReason === "total_deadline" || spawnFailed
        ? (spawnFailed && pid == null ? "worker_start_failed" : "unknown_timeout")
        : "unknown_timeout";
      const snap = compactUnknown(status, {
        platform: config.platform || process.platform,
        timedOut: true,
        collector: { pid, killRequested: true, exitConfirmed: true, elapsedMs: now() - started, killReason, startError },
      });
      owner.inFlight = false;
      owner.lastCleanup = "killed_confirmed";
      owner.lastReason = killReason;
      return { snapshot: snap, pid, exited: true, exitCode, signal, killed: true, cleanup: "killed_confirmed", spawned: true, timedOut: true, exitedBeforeKill: false, killReason, stderr: redactErr(stderr) };
    } catch (err) {
      settled = true;
      if (sourceTimer) clearTimeout(sourceTimer);
      if (totalTimer) clearTimeout(totalTimer);
      if (!killed && pid != null) {
        try { child.kill("SIGKILL"); } catch { /* */ }
        const confirmed = await waitExit(killWaitMs);
        const exited = confirmed.exitCode != null || confirmed.signal != null;
        if (!exited) {
          owner.inFlight = false;
          owner.held = true;
          owner.heldPid = pid;
          owner.lastCleanup = "incomplete";
          const snap = compactUnknown("cleanup_incomplete", { platform: config.platform || process.platform, timedOut: false, collector: { pid, exitConfirmed: false, reason: "owner_exception" } });
          return { snapshot: snap, pid, exited: false, killed: true, cleanup: "incomplete", spawned: true, timedOut: false, stderr: redactErr(stderr) };
        }
      }
      owner.inFlight = false;
      owner.lastCleanup = "owner_error";
      const snap = compactUnknown("worker_error", { platform: config.platform || process.platform, collector: { pid, exitConfirmed: true } });
      return { snapshot: snap, pid, exited: true, killed, cleanup: "owner_error", spawned: true, timedOut: false, stderr: redactErr(String(err && err.message ? err.message : err)) };
    }
  })();
}

function parseWorkerStdout(text, { platform, pid, killed, exitCode, signal }) {
  const trimmed = String(text || "").trim();
  if (!trimmed) {
    return compactUnknown(killed ? "unknown_timeout" : "worker_empty", { platform, collector: { pid, exitCode, signal } });
  }
  try {
    const snap = JSON.parse(trimmed);
    if (!snap || typeof snap !== "object") throw new Error("not_object");
    return snap;
  } catch {
    return compactUnknown("worker_bad_json", { platform, collector: { pid, exitCode, signal } });
  }
}

export async function collectHostSnapshot(config = {}, opts = {}) {
  return collectViaWorker(config, opts);
}

export function runCli(argv = process.argv.slice(2), { stdout, stderr, collect } = {}) {
  const out = stdout || process.stdout;
  const err = stderr || process.stderr;
  if (argv.includes("--help") || argv.includes("-h")) {
    out.write(
      "usage: node lexis-host-collect.mjs\n" +
        "  Write one bounded JSON snapshot of the current Linux netns to stdout.\n" +
        "  No --output, no file write, no chmod. Import does not collect.\n" +
        "  Sample only: not READY, not a live capability proof. Preflight hostProbe stays NOT_RUN.\n" +
        "  --env-json is not filled from this collector.\n",
    );
    return 0;
  }
  if (argv.includes("--output") || argv.includes("-o") || argv.some((a) => a.startsWith("--output="))) {
    err.write(redactErr("usage: file output is refused; collector is stdout-only (r36 H1)\n"));
    return 4;
  }
  const unknown = argv.filter((a) => a !== "--internal-worker" && a !== "--help" && a !== "-h");
  if (unknown.length) {
    err.write(redactErr(`usage: unknown argument ${unknown[0]}; collector is stdout-only, no extra flags\n`));
    return 4;
  }
  return null; /* caller continues to collect */
}


function thisIsDirectRun() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fileURLToPath(import.meta.url) === resolvePath(entry);
  } catch {
    return false;
  }
}

async function mainCli() {
  const argv = process.argv.slice(2);
  if (argv.includes("--internal-worker")) {
    let raw = "";
    let stdinBytes = 0;
    let stdinExceeded = false;
    process.stdin.setEncoding("utf8");
    for await (const chunk of process.stdin) {
      stdinBytes += Buffer.byteLength(chunk);
      if (stdinBytes > LIMITS.stdinMax) {
        stdinExceeded = true;
        break;
      }
      raw += chunk;
    }
    if (stdinExceeded) {
      process.stderr.write(redactErr("worker: stdin exceeded cap\n"));
      process.stdout.write(stringifySnapshot(compactUnknown("worker_stdin_exceeded")));
      process.exitCode = 2;
      return;
    }
    let cfg = {};
    try {
      cfg = raw.trim() ? JSON.parse(raw) : {};
    } catch (err) {
      process.stderr.write(redactErr("worker: bad stdin json\n"));
      process.stdout.write(stringifySnapshot(compactUnknown("worker_bad_stdin")));
      process.exitCode = 2;
      return;
    }
    try {
      const snap = workerReadAll(cfg);
      process.stdout.write(stringifySnapshot(snap));
      process.exitCode = 0;
    } catch (err) {
      process.stderr.write(redactErr(`worker: ${err && err.message ? err.message : err}\n`));
      process.stdout.write(stringifySnapshot(compactUnknown("worker_error", { platform: cfg.platform || process.platform })));
      process.exitCode = 2;
    }
    return;
  }
  const usage = runCli(argv);
  if (usage != null) {
    process.exitCode = usage;
    return;
  }
  try {
    const { snapshot, stderr, cleanup } = await collectViaWorker({ platform: process.platform });
    process.stdout.write(stringifySnapshot(snapshot) + "\n");
    if (stderr) process.stderr.write(redactErr(stderr));
    process.exitCode = cleanup === "incomplete" ? 3 : 0;
  } catch (err) {
    process.stderr.write(redactErr(`collect: ${err && err.message ? err.message : err}\n`));
    process.stdout.write(stringifySnapshot(compactUnknown("collect_error", { platform: process.platform })) + "\n");
    process.exitCode = 2;
  }
}

if (thisIsDirectRun()) {
  mainCli();
}
