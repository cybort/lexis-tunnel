/**
 * PR-008 sandbox upgrade transaction core (r43 K1–K4 + r44 F1–F3/E1).
 * FIXTURE_ONLY synthetic payloads. Does not run install scripts, services,
 * or agent main. Does not claim product readiness or power-loss durability.
 * Bounded fixture provider (synthetic_bound only): not a general executor,
 * not real services. Process exit, stop ACK, and owner are distinct.
 */
import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { dirname, join, posix as pathPosix, resolve, sep } from "node:path";
import { spawn } from "node:child_process";

export const JOURNAL_SCHEMA = "pr008-upgrade-txn-v1";
export const FIXTURE_FORMAT = "pr008-fixture-v1";
export const DURABILITY = "fsync_attempted_not_powerloss_tested";
export const READY_CLAIM = "not_product_ready";
export const PR010 = "NOT_RUN";
export const PROVIDER_TIMEOUT = "fixture_bound_v1";
export const PROVIDER_TIMEOUT_REAL_SERVICE = "NOT_RUN";
export const PROVIDER_TIMEOUT_SCOPE = "synthetic_bound_only";
export const BOUND_BUDGET = Object.freeze({
  startBudgetMs: 1000,
  readyBudgetMs: 1000,
  stopBudgetMs: 1000,
  confirmBudgetMs: 1000,
  txDeadlineMs: 4000,
});
export const JOURNAL_MAX_BYTES = 65536;

export const MAX_FILES = 64;
export const MAX_TOTAL_BYTES = 1048576;
export const MAX_FILE_BYTES = 262144;
export const MAX_DEPTH = 8;
export const MAX_PATH_LEN = 200;

export const LINUX_RUNTIME_REQUIRED = Object.freeze([
  "lexis-agent.mjs",
  "lexis-frame.mjs",
  "lexis-http.mjs",
  "lexis-tun.mjs",
  "lexis-dns-local.mjs",
  "lexis-udp-flow.mjs",
  "lexis-dns6.mjs",
  "lexis-ip.mjs",
  "lexis-ip6.mjs",
  "lexis-attribution.mjs",
  "zstd.wasm",
]);

const SECRET_NAMES = new Set(["lexis.seal.json", "lexis.passphrase", "lexis-tls.key"]);
const ROOT_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const PKG_ID_RE = /^fx1-[0-9a-f]{32}$/;
const POINTER_RE = /^fx1-[0-9a-f]{32}$/;
const PHASES = new Set([
  "planned", "prepared", "switching", "switched", "switched_durability_unknown", "verifying",
  "committed", "rolling_back", "rolled_back", "rollback_failed", "aborted", "failed",
]);
const DIGEST_RE = /^[0-9a-f]{64}$/;
const BIGINT_STAT = { bigint: true };
const FSYNC_UNSUPPORTED = new Set(["ENOTSUP", "EOPNOTSUPP", "EINVAL"]);

export class UpgradeTxnError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = "UpgradeTxnError";
    this.code = code;
    this.extra = extra;
  }
}

export function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

export function defaultStartProvider() {
  return {
    kind: "synthetic_noop",
    start() {
      return { ok: true, handle: { synthetic: true, id: "noop" }, ready: true };
    },
    ready() {
      return true;
    },
    stop() {},
  };
}

export function isBoundProvider(provider) {
  return !!(provider && provider.fixtureOnly === true && provider.bound === true && provider.kind === "synthetic_bound");
}

export function createBoundFixtureProvider(opts = {}) {
  return {
    kind: "synthetic_bound",
    fixtureOnly: true,
    bound: true,
    startMode: opts.startMode || "ok",
    readyMode: opts.readyMode || "ok",
    stopMode: opts.stopMode || "ok",
    sleepMs: typeof opts.sleepMs === "number" ? opts.sleepMs : 30000,
    holdAfterTermMs: typeof opts.holdAfterTermMs === "number" ? opts.holdAfterTermMs : 0,
    handleId: opts.handleId || `bound-${process.pid}`,
    simulateConfirmFailure: opts.simulateConfirmFailure === true,
    simulateExitUnconfirmed: opts.simulateExitUnconfirmed === true,
    simulateReadyUnconfirmed: opts.simulateReadyUnconfirmed === true,
    prepareDelayMs: typeof opts.prepareDelayMs === "number" ? opts.prepareDelayMs : 0,
    start() { throw new UpgradeTxnError("bound_direct_call", "use boundInvoke"); },
    ready() { throw new UpgradeTxnError("bound_direct_call", "use boundInvoke"); },
    stop() { throw new UpgradeTxnError("bound_direct_call", "use boundInvoke"); },
  };
}

const BOUND_RUNNER_SOURCE = `import { readFileSync, writeFileSync } from "node:fs";
const plan = JSON.parse(readFileSync(process.argv[2], "utf8"));
if (plan.fixtureOnly !== true || plan.kind !== "synthetic_bound") process.exit(2);
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}
const resultPath = plan.resultPath;
const handle = { synthetic: true, id: plan.handleId || "bound", bound: true };
if (plan.mode === "ok") {
  writeFileSync(resultPath, JSON.stringify({ ok: true, handle, ready: true, stopped: true }) + "\\n");
  process.exit(0);
}
if (plan.mode === "fail") {
  writeFileSync(resultPath, JSON.stringify({ ok: false, ready: false, stopped: false }) + "\\n");
  process.exit(0);
}
if (plan.mode === "block") {
  await sleep(plan.sleepMs || 30000);
  writeFileSync(resultPath, JSON.stringify({ ok: true, late: true, handle, ready: true, stopped: true }) + "\\n");
  process.exit(0);
}
if (plan.mode === "late") {
  writeFileSync(resultPath, JSON.stringify({ ok: true, late: true, handle, ready: true, stopped: true }) + "\\n");
  await sleep(plan.sleepMs || 30000);
  process.exit(0);
}
if (plan.mode === "term-hold") {
  process.on("SIGTERM", async () => {
    await sleep(plan.holdAfterTermMs || 200);
    process.exit(0);
  });
  await sleep(plan.sleepMs || 30000);
  process.exit(0);
}
process.exit(3);
`;


const accounts = new Map();
const liveChildren = new Set();

function boundDir(opened) {
  return join(opened.root, ".bound");
}

function sleepSlice(ms) {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function remainingMs(deadlineAt) {
  if (deadlineAt == null) return BOUND_BUDGET.txDeadlineMs;
  return Math.max(0, deadlineAt - Date.now());
}

function capBudget(cap, deadlineAt) {
  return Math.min(Math.max(0, cap), remainingMs(deadlineAt));
}

let armedTxDeadlineMs = null;
export function armTxDeadlineMs(ms) {
  armedTxDeadlineMs = (ms == null || ms === false) ? null : Math.max(0, ms);
}
function takeArmedTxDeadlineMs() {
  const v = armedTxDeadlineMs;
  armedTxDeadlineMs = null;
  return v;
}

function procExitObserved(pid) {
  if (!pid) return false;
  try {
    const text = readFileSync(`/proc/${pid}/stat`, "utf8");
    const rparen = text.lastIndexOf(")");
    if (rparen < 0) return false;
    const state = text.slice(rparen + 2, rparen + 3);
    return state === "Z" || state === "X";
  } catch (err) {
    if (err && err.code === "ENOENT") return true;
    return false;
  }
}

function waitExitObserved(pid, budgetMs, deadlineAt = null) {
  const fromBudget = Date.now() + Math.max(0, budgetMs);
  const end = deadlineAt == null ? fromBudget : Math.min(fromBudget, deadlineAt);
  while (Date.now() < end) {
    if (procExitObserved(pid)) return true;
    sleepSlice(Math.min(15, end - Date.now()));
  }
  return procExitObserved(pid);
}

function rememberPriorUnconfirmed(acc, newPid = null) {
  if (!acc) return;
  if ((acc.exitUnknown || acc.executionPending || acc.holdUnconfirmed || acc.priorUnconfirmed) && acc.pid && acc.pid !== newPid && acc.exitConfirmed !== true) {
    acc.priorPids = Array.isArray(acc.priorPids) ? acc.priorPids : [];
    if (!acc.priorPids.includes(acc.pid)) acc.priorPids.push(acc.pid);
    acc.priorUnconfirmed = true;
  }
}

function priorsStillUnknown(acc) {
  if (!acc) return false;
  const pids = Array.isArray(acc.priorPids) ? acc.priorPids : [];
  const still = [];
  for (const pid of pids) {
    if (!procExitObserved(pid)) still.push(pid);
  }
  acc.priorPids = still;
  if (still.length > 0) {
    acc.priorUnconfirmed = true;
    return true;
  }
  if (acc.priorSticky === true) {
    acc.priorUnconfirmed = true;
    return true;
  }
  acc.priorUnconfirmed = false;
  return false;
}

function bestEffortKill(pid, sig = "SIGKILL") {
  if (!pid) return;
  try {
    process.kill(pid, sig);
  } catch (err) {
    if (!err || err.code !== "ESRCH") throw err;
  }
}

export function reapBoundLeftovers() {
  for (const ch of liveChildren) {
    try {
      if (ch.pid) process.kill(ch.pid, "SIGKILL");
    } catch {
      /* ignore */
    }
  }
  liveChildren.clear();
}

function ensureAccount(txid, fields) {
  if (!txid) return null;
  const cur = accounts.get(txid) || {
    txid,
    opened: null,
    provider: null,
    handle: null,
    pid: null,
    exitConfirmed: false,
    exitUnknown: false,
    executionPending: false,
    stopAck: null,
    stopCalls: 0,
    stopRanThisTurn: false,
    stopped: false,
    deadlineAt: Date.now() + BOUND_BUDGET.txDeadlineMs,
  };
  Object.assign(cur, fields);
  accounts.set(txid, cur);
  return cur;
}

function beginAccountTurn(txid) {
  const acc = accounts.get(txid);
  if (acc) acc.stopRanThisTurn = false;
}

function stopAckSuccess(br) {
  if (!br || br.unconfirmed || !br.exitConfirmed) return false;
  if (br.timedOut && !(br.result && br.result.stopped === true)) return false;
  return !!(br.result && br.result.stopped === true && br.result.ok !== false);
}

function stopAckFailure(br) {
  return !!(br && br.result && br.result.stopped === false);
}

export function boundInvoke(opened, provider, stage, args, budgetMs, deadlineAt) {
  if (!isBoundProvider(provider)) {
    throwCode("bound_provider_required");
  }
  const txid = args && args.txid;
  const remaining = remainingMs(deadlineAt);
  const stageBudget = capBudget(budgetMs, deadlineAt);
  const confirmBudget = capBudget(BOUND_BUDGET.confirmBudgetMs, deadlineAt);
  if (provider.simulateConfirmFailure === true && stage === "stop") {
    ensureAccount(txid, { opened, provider, deadlineAt, executionPending: true, exitUnknown: true, holdUnconfirmed: true, handle: (args && args.handle) || (accounts.get(txid) && accounts.get(txid).handle) });
    return { status: "unconfirmed", confirmed: false, timedOut: false, late: false, result: null, simulated: true, exitConfirmed: false, unconfirmed: true, elapsed: 0 };
  }
  if (provider.simulateExitUnconfirmed === true && stage === "start") {
    ensureAccount(txid, { opened, provider, deadlineAt, executionPending: true, exitUnknown: true, holdUnconfirmed: true, handle: null });
    return { status: "unconfirmed", confirmed: false, timedOut: true, late: false, result: null, simulated: true, exitConfirmed: false, unconfirmed: true, elapsed: 0, spawned: false };
  }
  if (provider.simulateReadyUnconfirmed === true && stage === "ready") {
    const prev = txid ? accounts.get(txid) : null;
    const handle = (args && args.handle) || (prev && prev.handle) || null;
    rememberPriorUnconfirmed(prev, null);
    ensureAccount(txid, {
      opened,
      provider,
      deadlineAt,
      handle,
      executionPending: true,
      exitUnknown: true,
      holdUnconfirmed: true,
      priorUnconfirmed: true,
      priorSticky: true,
    });
    return { status: "unconfirmed", confirmed: false, timedOut: true, late: false, result: null, simulated: true, exitConfirmed: false, unconfirmed: true, elapsed: 0, spawned: false };
  }
  if (remaining <= 0 || stageBudget <= 0) {
    ensureAccount(txid, { opened, provider, deadlineAt, executionPending: true, exitUnknown: true });
    return { status: "deadline", confirmed: false, timedOut: true, late: false, result: null, exitConfirmed: false, unconfirmed: true, elapsed: 0, expired: true, spawned: false };
  }
  const mode = stage === "start" ? provider.startMode : stage === "ready" ? provider.readyMode : provider.stopMode;
  ensureRealDir(opened, boundDir(opened));
  const dir = boundDir(opened);
  const planPath = join(dir, `${txid || "tx"}-${stage}-plan.json`);
  const resultPath = join(dir, `${txid || "tx"}-${stage}-result.json`);
  const runnerPath = join(dir, "runner.mjs");
  writeFileSync(runnerPath, BOUND_RUNNER_SOURCE, { mode: 0o700 });
  const plan = {
    fixtureOnly: true,
    kind: "synthetic_bound",
    stage,
    mode,
    sleepMs: provider.sleepMs,
    holdAfterTermMs: provider.holdAfterTermMs || 0,
    handleId: provider.handleId,
    resultPath,
    txid: txid || null,
  };
  writeFileSync(planPath, `${JSON.stringify(plan)}\n`, { mode: 0o600 });
  const started = Date.now();
  if (provider.prepareDelayMs > 0) sleepSlice(provider.prepareDelayMs);
  const remainingAfterPrepare = remainingMs(deadlineAt);
  const stageBudgetNow = capBudget(budgetMs, deadlineAt);
  if (remainingAfterPrepare <= 0 || stageBudgetNow <= 0) {
    const prev = txid ? accounts.get(txid) : null;
    rememberPriorUnconfirmed(prev, null);
    ensureAccount(txid, { opened, provider, deadlineAt, executionPending: true, exitUnknown: true, holdUnconfirmed: true });
    return { status: "deadline", confirmed: false, timedOut: true, late: false, result: null, exitConfirmed: false, unconfirmed: true, elapsed: Date.now() - started, expired: true, spawned: false };
  }
  const child = spawn(process.execPath, [runnerPath, planPath], {
    encoding: "utf8",
    stdio: ["ignore", "ignore", "ignore"],
    cwd: opened.root,
    env: { ...process.env, LEXIS_BOUND_FIXTURE: "1" },
  });
  if (child.pid) liveChildren.add(child);
  child.on("exit", () => { liveChildren.delete(child); });
  const pid = child.pid;
  {
    const prev = txid ? accounts.get(txid) : null;
    rememberPriorUnconfirmed(prev, pid);
    ensureAccount(txid, { opened, provider, deadlineAt, pid, executionPending: true });
  }
  const useTerm = mode === "term-hold";
  let timedOut = false;
  let exitConfirmed = waitExitObserved(pid, stageBudgetNow, deadlineAt);
  if (!exitConfirmed) {
    timedOut = true;
    bestEffortKill(pid, useTerm ? "SIGTERM" : "SIGKILL");
    const confirmWait = capBudget(BOUND_BUDGET.confirmBudgetMs, deadlineAt);
    exitConfirmed = waitExitObserved(pid, confirmWait, deadlineAt);
    if (!exitConfirmed) {
      bestEffortKill(pid, "SIGKILL");
      /* do not wait past confirm budget or absolute deadline */
    }
  }
  const elapsed = Date.now() - started;
  const unconfirmed = !exitConfirmed;
  let result = null;
  if (existsNoFollow(resultPath) && !isSymlink(resultPath)) {
    try {
      result = JSON.parse(readFileSync(resultPath, "utf8"));
    } catch {
      result = null;
    }
  }
  const late = !!(timedOut && result);
  const acc = txid ? accounts.get(txid) : null;
  const priorStill = priorsStillUnknown(acc) || !!(acc && acc.priorSticky);
  const accFields = {
    opened,
    provider,
    deadlineAt,
    pid,
    exitConfirmed,
    exitUnknown: unconfirmed || priorStill,
    executionPending: unconfirmed || priorStill,
    holdUnconfirmed: unconfirmed || priorStill,
    priorUnconfirmed: priorStill,
  };
  if (late && result && result.handle) accFields.handle = result.handle;
  ensureAccount(txid, accFields);
  return {
    status: unconfirmed ? "unconfirmed" : (timedOut ? "timeout" : "ok"),
    confirmed: exitConfirmed,
    timedOut,
    late,
    result: late ? null : result,
    lateResult: late ? result : null,
    elapsed,
    exitStatus: exitConfirmed && !timedOut ? 0 : null,
    signal: timedOut ? (useTerm ? "SIGTERM" : "SIGKILL") : null,
    pid: pid || null,
    exitConfirmed,
    unconfirmed,
    spawned: true,
    priorUnconfirmed: priorStill,
  };
}

function settleStop(txid, provider, handle, opened, deadlineAt) {
  const acc = accounts.get(txid) || ensureAccount(txid, { opened, provider, handle, deadlineAt });
  if (handle && !acc.handle) acc.handle = handle;
  if (opened) acc.opened = opened;
  if (provider) acc.provider = provider;
  if (deadlineAt) acc.deadlineAt = deadlineAt;
  if (acc.stopAck === "success") {
    if (priorsStillUnknown(acc) || acc.priorSticky === true || acc.priorUnconfirmed === true || (acc.exitUnknown && acc.holdUnconfirmed)) {
      return { stopped: false, found: true, already: true, resourceStopped: true, priorUnconfirmed: true, stopCalls: acc.stopCalls };
    }
    return { stopped: true, found: true, already: true, stopCalls: acc.stopCalls };
  }
  if (acc.stopRanThisTurn) {
    return { stopped: acc.stopAck === "success", found: true, already: true, stopCalls: acc.stopCalls };
  }
  if ((acc.exitUnknown || acc.executionPending) && !acc.handle && acc.pid && !acc.exitConfirmed) {
    acc.stopRanThisTurn = true;
    if (acc.holdUnconfirmed) {
      /* confirm budget already spent this invoke; do not wait again and flip to cleaned */
      return { stopped: false, found: true, unconfirmed: true, stopCalls: acc.stopCalls };
    }
    if (remainingMs(acc.deadlineAt) > 0 && acc.pid) {
      const confirmWait = capBudget(BOUND_BUDGET.confirmBudgetMs, acc.deadlineAt);
      const nowExited = waitExitObserved(acc.pid, confirmWait, acc.deadlineAt);
      if (nowExited) {
        acc.exitConfirmed = true;
        acc.exitUnknown = false;
        acc.executionPending = false;
        acc.stopped = true;
        acc.stopAck = "success";
        return { stopped: true, found: true, stopCalls: acc.stopCalls, noResource: true };
      }
    }
    return { stopped: false, found: true, unconfirmed: true, stopCalls: acc.stopCalls };
  }
  if ((acc.exitUnknown || acc.executionPending) && !acc.handle && !acc.pid && acc.exitConfirmed !== true) {
    /* start never confirmed; no pid/handle to reap — keep pending, do not invent success */
    acc.stopRanThisTurn = true;
    return { stopped: false, found: true, unconfirmed: true, stopCalls: acc.stopCalls };
  }
  if (acc.exitConfirmed && !acc.handle && !acc.executionPending && !acc.exitUnknown) {
    acc.stopped = true;
    acc.stopAck = "success";
    acc.stopRanThisTurn = true;
    return { stopped: true, found: true, noResource: true, stopCalls: acc.stopCalls };
  }
  const prov = acc.provider || provider;
  const open = acc.opened || opened;
  if (!isBoundProvider(prov) || !open) {
    acc.stopRanThisTurn = true;
    acc.stopCalls += 1;
    const r = stopHandle(prov, acc.handle || handle);
    if (r.stopped) {
      acc.stopAck = "success";
      acc.stopped = true;
      acc.executionPending = false;
    } else {
      acc.stopAck = "fail";
    }
    return { stopped: !!r.stopped, found: true, stopCalls: acc.stopCalls };
  }
  if (remainingMs(acc.deadlineAt) <= 0) {
    acc.exitUnknown = acc.exitUnknown || !acc.exitConfirmed;
    acc.executionPending = true;
    return { stopped: false, found: true, expired: true, stopCalls: acc.stopCalls };
  }
  acc.stopRanThisTurn = true;
  acc.stopCalls += 1;
  const budget = capBudget(BOUND_BUDGET.stopBudgetMs, acc.deadlineAt);
  const br = boundInvoke(open, prov, "stop", { txid, handle: acc.handle || handle }, budget, acc.deadlineAt);
  if (stopAckSuccess(br)) {
    acc.stopAck = "success";
    acc.resourceStopped = true;
    const priorStill = priorsStillUnknown(acc) || acc.priorSticky === true;
    if (priorStill) {
      acc.priorUnconfirmed = true;
      acc.exitUnknown = true;
      acc.executionPending = true;
      acc.stopped = false;
      return { stopped: false, found: true, resourceStopped: true, priorUnconfirmed: true, stopCalls: acc.stopCalls };
    }
    acc.stopped = true;
    acc.executionPending = false;
    acc.exitConfirmed = true;
    acc.exitUnknown = false;
    acc.priorUnconfirmed = false;
    return { stopped: true, found: true, stopCalls: acc.stopCalls };
  }
  if (stopAckFailure(br) || br.unconfirmed || !br.exitConfirmed) {
    acc.stopAck = stopAckFailure(br) ? "fail" : acc.stopAck;
    acc.exitUnknown = !br.exitConfirmed || br.unconfirmed;
    acc.executionPending = true;
    acc.stopped = false;
    return { stopped: false, found: true, stopCalls: acc.stopCalls, unconfirmed: !!br.unconfirmed };
  }
  acc.stopped = false;
  acc.executionPending = true;
  return { stopped: false, found: true, stopCalls: acc.stopCalls };
}

function throwCode(code, extra = {}) {
  throw new UpgradeTxnError(code, code, extra);
}

function lstat(p) {
  return lstatSync(p, BIGINT_STAT);
}

function existsNoFollow(p) {
  try {
    lstat(p);
    return true;
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    throw err;
  }
}

function isSymlink(p) {
  try {
    return lstat(p).isSymbolicLink();
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    throw err;
  }
}

function assertRegularFile(p, code = "payload_not_regular") {
  let st;
  try {
    st = lstat(p);
  } catch {
    throwCode("payload_missing", { pathKind: "file" });
  }
  if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "file" });
  if (!st.isFile()) throwCode(code, { mode: String(st.mode) });
  if (st.nlink > 1n) throwCode("hardlink_rejected");
  return st;
}

function assertDirNoLink(p, code = "not_directory") {
  let st;
  try {
    st = lstat(p);
  } catch (err) {
    throwCode(code, { errno: err.code || "stat" });
  }
  if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "dir" });
  if (!st.isDirectory()) throwCode(code);
  return st;
}

function walkNoSymlinkComponents(absPath) {
  if (typeof absPath !== "string" || !absPath.startsWith(sep)) throwCode("path_not_absolute");
  const parts = absPath.split(sep);
  let acc = sep;
  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i];
    if (seg === "") continue;
    if (seg === ".." || seg === ".") throwCode("path_escape", { seg });
    acc = join(acc, seg);
    let st;
    try {
      st = lstat(acc);
    } catch (err) {
      if (i === parts.length - 1 && err.code === "ENOENT") return;
      throwCode("path_unresolvable", { errno: err.code });
    }
    if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "ancestor" });
  }
}

function realNoFollowParent(sandboxParent) {
  if (typeof sandboxParent !== "string" || !sandboxParent.startsWith(sep)) {
    throwCode("parent_not_absolute");
  }
  if (sandboxParent.includes("\0")) throwCode("path_escape");
  walkNoSymlinkComponents(sandboxParent);
  const st = assertDirNoLink(sandboxParent, "parent_not_directory");
  const resolved = resolve(sandboxParent);
  const canon = resolved.endsWith(sep) && resolved !== sep ? resolved.slice(0, -1) : resolved;
  if (sandboxParent.endsWith(sep) && sandboxParent !== sep) throwCode("parent_not_canonical");
  if (canon !== sandboxParent) {
    if (canon !== resolve(sandboxParent)) throwCode("parent_not_canonical");
  }
  return { path: canon, dev: st.dev };
}

export function openRoot({ sandboxParent, rootName, createIfMissing = false } = {}) {
  if (rootName == null || !ROOT_NAME_RE.test(rootName) || rootName.includes("..")) {
    throwCode("root_name_rejected");
  }
  const parent = realNoFollowParent(sandboxParent);
  const root = join(parent.path, rootName);
  if (rootName.includes(sep) || rootName.startsWith("/") || rootName.includes("\0")) {
    throwCode("root_name_rejected");
  }
  if (existsNoFollow(root)) {
    walkNoSymlinkComponents(root);
    assertDirNoLink(root, "root_not_directory");
  } else if (createIfMissing) {
    mkdirSync(root, { mode: 0o700 });
    walkNoSymlinkComponents(root);
  } else {
    throwCode("root_missing");
  }
  const st = lstat(root);
  if (st.dev !== parent.dev) throwCode("EXDEV");
  return { sandboxParent: parent.path, rootName, root, dev: st.dev };
}

function rootPaths(root) {
  return {
    root,
    current: join(root, "current"),
    previous: join(root, "previous"),
    journal: join(root, "journal"),
    lock: join(root, "lock"),
    user: join(root, "user"),
    versions: join(root, "versions"),
  };
}

function underRoot(root, absPath) {
  if (absPath === root) return true;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return absPath.startsWith(prefix);
}

/** F1: every component from ROOT to absPath is a non-link and same dev as opened.dev. */
export function assertInsideRootNoLinkSameDev(opened, absPath, { mustExist = true } = {}) {
  if (!underRoot(opened.root, absPath)) throwCode("path_escape");
  const rootSt = assertDirNoLink(opened.root, "root_not_directory");
  if (rootSt.dev !== opened.dev) throwCode("EXDEV");
  const rest = absPath.slice(opened.root.length);
  if (!rest) return rootSt;
  const parts = rest.split(sep).filter(Boolean);
  let acc = opened.root;
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === ".." || parts[i] === ".") throwCode("path_escape");
    acc = join(acc, parts[i]);
    let st;
    try {
      st = lstat(acc);
    } catch (err) {
      if (!mustExist && i === parts.length - 1 && err.code === "ENOENT") return null;
      throwCode("path_unresolvable", { errno: err && err.code });
    }
    if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "ancestor" });
    if (st.dev !== opened.dev) throwCode("EXDEV");
  }
  return lstat(acc);
}

function ensureRealDir(opened, dir) {
  if (existsNoFollow(dir)) {
    assertInsideRootNoLinkSameDev(opened, dir);
    const st = lstat(dir);
    if (!st.isDirectory()) throwCode("not_directory");
    return;
  }
  const parent = dirname(dir);
  if (parent !== opened.root && !underRoot(opened.root, parent)) throwCode("path_escape");
  if (parent !== dir) ensureRealDir(opened, parent === opened.root ? opened.root : parent);
  if (parent === opened.root) assertInsideRootNoLinkSameDev(opened, opened.root);
  mkdirSync(dir, { mode: 0o700 });
  assertInsideRootNoLinkSameDev(opened, dir);
}

function assertSameDev(stA, stB) {
  if (stA.dev !== stB.dev) throwCode("EXDEV");
}

let forceExdevOnce = false;
export function armForceExdev() {
  forceExdevOnce = true;
}
let forceFsyncFailOnce = null;
export function armForceFsyncFail(code = "EIO") {
  forceFsyncFailOnce = code;
}
let forceDirFsyncFailOnce = null;
export function armForceDirFsyncFail(code = "EIO") {
  forceDirFsyncFailOnce = code;
}

function isUnsupportedFsync(err) {
  return err && FSYNC_UNSUPPORTED.has(err.code);
}

function fsyncChecked(fd, { isDir = false } = {}) {
  if (isDir && forceDirFsyncFailOnce) {
    const code = forceDirFsyncFailOnce;
    forceDirFsyncFailOnce = null;
    if (FSYNC_UNSUPPORTED.has(code)) return { ok: true, capability: false, code };
    throwCode("FSYNC_FAILED", { errno: code, isDir: true });
  }
  if (forceFsyncFailOnce) {
    const code = forceFsyncFailOnce;
    forceFsyncFailOnce = null;
    if (FSYNC_UNSUPPORTED.has(code)) return { ok: true, capability: false, code };
    throwCode("FSYNC_FAILED", { errno: code, isDir });
  }
  try {
    fsyncSync(fd);
    return { ok: true, capability: true };
  } catch (err) {
    if (isUnsupportedFsync(err)) return { ok: true, capability: false, code: err.code };
    throwCode("FSYNC_FAILED", { errno: err.code, isDir });
  }
}

function atomicWriteFile(dest, data, expectedDev) {
  if (forceExdevOnce) {
    forceExdevOnce = false;
    throwCode("EXDEV");
  }
  if (isSymlink(dest)) throwCode("symlink_rejected", { where: "pointer" });
  const dir = dirname(dest);
  const dirSt = assertDirNoLink(dir, "dir_missing");
  if (expectedDev != null) assertSameDev(dirSt, { dev: expectedDev });
  const tmp = join(dir, `.${dest.split(sep).pop()}.${process.pid}.${Date.now()}.tmp`);
  const buf = Buffer.from(data);
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeSync(fd, buf);
    fsyncChecked(fd, { isDir: false });
  } catch (err) {
    try { closeSync(fd); } catch { /* ignore */ }
    try { if (existsNoFollow(tmp) && !isSymlink(tmp)) rmSync(tmp); } catch { /* ignore */ }
    throw err;
  }
  closeSync(fd);
  if (isSymlink(tmp)) {
    try { rmSync(tmp); } catch { /* ignore */ }
    throwCode("symlink_rejected", { where: "tmp" });
  }
  const tmpSt = lstat(tmp);
  assertSameDev(tmpSt, dirSt);
  if (existsNoFollow(dest) && isSymlink(dest)) throwCode("symlink_rejected", { where: "dest" });
  renameSync(tmp, dest);
  const post = { renamed: true, dest, destKind: destKindOf(dest), isDir: true };
  try {
    const dfd = openSync(dir, "r");
    try {
      fsyncChecked(dfd, { isDir: true });
    } finally {
      closeSync(dfd);
    }
  } catch (err) {
    if (err && err.code === "FSYNC_FAILED") {
      err.extra = { ...(err.extra || {}), ...post };
      throw err;
    }
    /* opening the dir failed: treat as I/O failure after rename */
    if (err && err.code && err.code !== "ENOENT") throwCode("FSYNC_FAILED", { errno: err.code, ...post });
  }
}

function destKindOf(dest) {
  const base = dest.split(sep).pop();
  if (base === "current" || base === "previous" || base === "journal" || base === "lock") return base;
  return "file";
}

function readPointer(p) {
  if (!existsNoFollow(p)) return null;
  if (isSymlink(p)) throwCode("symlink_rejected", { where: "pointer" });
  const st = assertRegularFile(p, "pointer_not_regular");
  const text = readFileSync(p, "utf8").trim();
  if (!POINTER_RE.test(text)) throwCode("pointer_invalid");
  return { id: text, st };
}

function writePointer(p, id, dev) {
  if (!POINTER_RE.test(id)) throwCode("pkg_id_rejected");
  atomicWriteFile(p, `${id}\n`, dev);
}

function validateJournalFields(obj) {
  if (!obj || typeof obj !== "object" || obj.schema !== JOURNAL_SCHEMA) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (typeof obj.txid !== "string" || obj.txid.length < 1 || obj.txid.length > 128) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (typeof obj.oldId !== "string" || !POINTER_RE.test(obj.oldId)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (typeof obj.newId !== "string" || !POINTER_RE.test(obj.newId)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (!PHASES.has(obj.phase)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (obj.fixtureOnly !== true) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (typeof obj.payloadDigest !== "string" || !DIGEST_RE.test(obj.payloadDigest)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (typeof obj.payloadTreeDigest !== "string" || !DIGEST_RE.test(obj.payloadTreeDigest)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (typeof obj.oldPayloadDigest !== "string" || !DIGEST_RE.test(obj.oldPayloadDigest)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (obj.priorPreviousId != null && (typeof obj.priorPreviousId !== "string" || !POINTER_RE.test(obj.priorPreviousId))) {
    return { ok: false, code: "JOURNAL_UNTRUSTED" };
  }
  if (obj.cleanupComplete != null && typeof obj.cleanupComplete !== "boolean") return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (obj.handleStopped != null && typeof obj.handleStopped !== "boolean") return { ok: false, code: "JOURNAL_UNTRUSTED" };
  if (obj.durabilityUnknown != null && typeof obj.durabilityUnknown !== "boolean") return { ok: false, code: "JOURNAL_UNTRUSTED" };
  return { ok: true };
}

function parseJournalSafe(p) {
  try {
    if (!existsNoFollow(p)) return { ok: true, journal: null };
    if (isSymlink(p)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
    const st = lstat(p);
    if (!st.isFile() || st.nlink > 1n) return { ok: false, code: "JOURNAL_UNTRUSTED" };
    if (st.size > BigInt(JOURNAL_MAX_BYTES)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
    const raw = readFileSync(p);
    if (raw.length > JOURNAL_MAX_BYTES) return { ok: false, code: "JOURNAL_UNTRUSTED" };
    let obj;
    try {
      obj = JSON.parse(raw.toString("utf8"));
    } catch {
      return { ok: false, code: "JOURNAL_UNTRUSTED" };
    }
    const v = validateJournalFields(obj);
    if (!v.ok) return v;
    return { ok: true, journal: obj };
  } catch {
    return { ok: false, code: "JOURNAL_UNTRUSTED" };
  }
}

function writeJournal(p, obj, dev) {
  const v = validateJournalFields(obj);
  if (!v.ok) throwCode("JOURNAL_UNTRUSTED");
  const body = `${JSON.stringify(obj, null, 2)}\n`;
  if (Buffer.byteLength(body) > JOURNAL_MAX_BYTES) throwCode("JOURNAL_UNTRUSTED");
  atomicWriteFile(p, body, dev);
}

export function snapshotUser(userDir) {
  const out = {};
  if (!existsNoFollow(userDir)) return out;
  if (isSymlink(userDir)) throwCode("symlink_rejected", { where: "user" });
  const walk = (dir, rel) => {
    const entries = listDir(dir);
    for (const name of entries) {
      const relPath = rel ? `${rel}/${name}` : name;
      const fp = join(dir, name);
      const st = lstat(fp);
      if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "user" });
      if (st.isDirectory()) {
        walk(fp, relPath);
        continue;
      }
      if (!st.isFile() || st.nlink > 1n) throwCode("user_material_not_regular");
      if (typeof st.mtimeNs !== "bigint") throwCode("mtime_ns_unavailable");
      const buf = readFileSync(fp);
      out[relPath] = {
        sha256: sha256(buf),
        bytes: st.size,
        mode: st.mode,
        mtimeNs: st.mtimeNs,
      };
    }
  };
  walk(userDir, "");
  return out;
}

export function userUnchanged(before, after) {
  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  for (const k of keys) {
    const a = before[k];
    const b = after[k];
    if (!a || !b) return false;
    if (typeof a.mtimeNs !== "bigint" || typeof b.mtimeNs !== "bigint") return false;
    if (a.sha256 !== b.sha256 || a.bytes !== b.bytes || a.mode !== b.mode || a.mtimeNs !== b.mtimeNs) {
      return false;
    }
  }
  return true;
}

function listDir(dir) {
  return readdirSync(dir, { withFileTypes: false }).slice().sort();
}

function normalizeRelPath(p) {
  if (typeof p !== "string" || p.length === 0 || p.length > MAX_PATH_LEN) throwCode("path_illegal");
  if (p.includes("\0") || p.includes("\\") || p.includes(":")) throwCode("path_escape");
  if (p.startsWith("/") || p.startsWith("//")) throwCode("path_escape");
  const norm = pathPosix.normalize(p);
  if (norm !== p) throwCode("path_not_canonical");
  if (norm.startsWith("/") || norm === ".." || norm.startsWith("../") || norm.split("/").includes("..") || norm.split("/").includes(".")) {
    throwCode("path_escape");
  }
  if (norm.endsWith("/")) throwCode("path_illegal");
  const depth = norm.split("/").length;
  if (depth > MAX_DEPTH) throwCode("payload_depth");
  if (norm === "user" || norm.startsWith("user/")) throwCode("user_path_in_payload");
  const base = norm.split("/").pop();
  if (SECRET_NAMES.has(base)) throwCode("secret_path_in_payload");
  return norm;
}

export function canonicalFixture(manifest) {
  if (!manifest || typeof manifest !== "object") throwCode("unknown_package_format");
  if (manifest.format !== FIXTURE_FORMAT || manifest.fixtureOnly !== true) {
    throwCode("unknown_package_format");
  }
  if (manifest.packageVerified === true && manifest.outerZipSha256) {
    throwCode("outer_manifest_not_package_verified");
  }
  if (!Array.isArray(manifest.files)) throwCode("unknown_package_format");
  if (manifest.files.length === 0 || manifest.files.length > MAX_FILES) throwCode("payload_bounds");
  const seen = new Set();
  const seenLower = new Set();
  const files = [];
  let total = 0;
  for (const f of manifest.files) {
    if (!f || typeof f.path !== "string" || typeof f.sha256 !== "string" || typeof f.bytes !== "number") {
      throwCode("unknown_package_format");
    }
    const path = normalizeRelPath(f.path);
    const lower = path.toLowerCase();
    if (seen.has(path) || seenLower.has(lower)) throwCode("path_duplicate");
    seen.add(path);
    seenLower.add(lower);
    if (!Number.isInteger(f.bytes) || f.bytes < 0 || f.bytes > MAX_FILE_BYTES) throwCode("payload_bounds");
    if (!DIGEST_RE.test(f.sha256)) throwCode("payload_hash_illegal");
    total += f.bytes;
    if (total > MAX_TOTAL_BYTES) throwCode("payload_bounds");
    files.push({ path, bytes: f.bytes, sha256: f.sha256 });
  }
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const profile = manifest.profile || null;
  if (profile === "linux-agent-runtime-v1") {
    const have = new Set(files.map((x) => x.path));
    for (const req of LINUX_RUNTIME_REQUIRED) {
      if (!have.has(req)) throwCode("missing_module", { module: req });
    }
  } else if (profile != null) {
    throwCode("unknown_package_format");
  }
  const canon = { format: FIXTURE_FORMAT, fixtureOnly: true, profile, files };
  const digest = sha256(Buffer.from(JSON.stringify(canon)));
  const pkgId = `fx1-${digest.slice(0, 32)}`;
  return { canon, digest, pkgId };
}

export function digestVersionTree(opened, pkgId) {
  if (!POINTER_RE.test(pkgId)) throwCode("pkg_id_rejected");
  const dir = join(opened.root, "versions", pkgId);
  assertInsideRootNoLinkSameDev(opened, dir);
  const files = [];
  const walk = (d, rel) => {
    assertInsideRootNoLinkSameDev(opened, d);
    for (const name of listDir(d)) {
      const relPath = rel ? `${rel}/${name}` : name;
      const fp = join(d, name);
      const st = lstat(fp);
      if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "payload" });
      if (st.dev !== opened.dev) throwCode("EXDEV");
      if (st.isDirectory()) {
        walk(fp, relPath);
        continue;
      }
      if (!st.isFile() || st.nlink > 1n) throwCode("payload_not_regular");
      const buf = readFileSync(fp);
      files.push({ path: relPath, bytes: buf.length, sha256: sha256(buf) });
    }
  };
  walk(dir, "");
  files.sort((a, b) => (a.path < b.path ? -1 : 1));
  return sha256(Buffer.from(JSON.stringify({ files })));
}

export function verifyPayloadDir(dir, canon, opened = null) {
  if (opened) {
    assertInsideRootNoLinkSameDev(opened, dir);
    const versions = join(opened.root, "versions");
    assertInsideRootNoLinkSameDev(opened, versions);
    if (!underRoot(versions, dir) && dir !== versions) throwCode("path_escape");
  } else {
    if (isSymlink(dir)) throwCode("symlink_rejected", { where: "payload" });
    assertDirNoLink(dir, "payload_missing");
  }
  const found = [];
  const walk = (d, rel) => {
    if (opened) assertInsideRootNoLinkSameDev(opened, d);
    for (const name of listDir(d)) {
      const relPath = rel ? `${rel}/${name}` : name;
      const fp = join(d, name);
      const st = lstat(fp);
      if (st.isSymbolicLink()) throwCode("symlink_rejected", { where: "payload" });
      if (opened && st.dev !== opened.dev) throwCode("EXDEV");
      if (st.isDirectory()) {
        if (rel.split("/").filter(Boolean).length + 1 > MAX_DEPTH) throwCode("payload_depth");
        walk(fp, relPath);
        continue;
      }
      if (!st.isFile()) throwCode("payload_not_regular");
      if (st.nlink > 1n) throwCode("hardlink_rejected");
      found.push(relPath);
    }
  };
  walk(dir, "");
  const expect = new Set(canon.files.map((f) => f.path));
  const got = new Set(found);
  for (const p of got) if (!expect.has(p)) throwCode("payload_extra", { pathKind: "extra" });
  for (const p of expect) if (!got.has(p)) throwCode("missing_module");
  for (const f of canon.files) {
    const fp = join(dir, f.path);
    if (opened) assertInsideRootNoLinkSameDev(opened, fp);
    const st = assertRegularFile(fp);
    if (opened && st.dev !== opened.dev) throwCode("EXDEV");
    if (st.size !== BigInt(f.bytes)) throwCode("payload_size_mismatch");
    const h = sha256(readFileSync(fp));
    if (h !== f.sha256) throwCode("payload_hash_mismatch");
  }
  return true;
}

function admitUserConfig(opened) {
  const userDir = rootPaths(opened.root).user;
  assertInsideRootNoLinkSameDev(opened, userDir);
  const cfg = join(userDir, "lexis.config.json");
  assertInsideRootNoLinkSameDev(opened, cfg);
  assertRegularFile(cfg, "config_not_regular");
  let obj;
  try {
    obj = JSON.parse(readFileSync(cfg, "utf8"));
  } catch {
    throwCode("config_incompatible");
  }
  if (!obj || obj.version !== 1) throwCode("config_incompatible");
}

function verifyInstalledVersion(opened, pkgId, expectedDigest) {
  if (!POINTER_RE.test(pkgId)) return { ok: false, code: "JOURNAL_UNTRUSTED" };
  const dir = join(opened.root, "versions", pkgId);
  try {
    if (!existsNoFollow(dir)) return { ok: false, code: "VERSION_UNVERIFIED" };
    assertInsideRootNoLinkSameDev(opened, dir);
    const digest = digestVersionTree(opened, pkgId);
    if (expectedDigest && digest !== expectedDigest) return { ok: false, code: "DIGEST_MISMATCH" };
    return { ok: true, digest };
  } catch (err) {
    return { ok: false, code: err.code || "VERSION_UNVERIFIED" };
  }
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function readLock(p) {
  if (!existsNoFollow(p)) return null;
  if (isSymlink(p)) throwCode("symlink_rejected", { where: "lock" });
  try {
    return JSON.parse(readFileSync(p, "utf8"));
  } catch {
    throwCode("LOCK_CORRUPT");
  }
}

function acquireLock(p, owner, txid, dev, { adoptDead = false } = {}) {
  const existing = readLock(p);
  if (existing) {
    const other = existing.owner && existing.owner !== owner;
    const live = pidAlive(existing.pid);
    if (live && existing.pid !== process.pid && other) throwCode("owner_conflict");
    if (live && existing.pid !== process.pid && !adoptDead) throwCode("owner_conflict");
    if (live && existing.pid === process.pid) {
      if (!adoptDead && existing.txid && existing.txid !== txid) throwCode("reentry_rejected");
    }
    if (!live && !adoptDead) throwCode("owner_conflict");
  }
  atomicWriteFile(p, `${JSON.stringify({ owner, pid: process.pid, txid, at: Date.now() })}\n`, dev);
}

function releaseLock(p, txid) {
  if (!existsNoFollow(p)) return;
  try {
    const cur = readLock(p);
    if (cur && cur.txid && txid && cur.txid !== txid) return;
    if (isSymlink(p)) return;
    rmSync(p);
  } catch {
    /* leave lock for inspection if release fails */
  }
}

function inspectState(opened) {
  const p = rootPaths(opened.root);
  const parsed = existsNoFollow(p.journal) ? parseJournalSafe(p.journal) : { ok: true, journal: null };
  const journalUntrusted = parsed.ok === false;
  const journal = parsed.ok ? parsed.journal : null;
  let current = null;
  let previous = null;
  let currentUnknown = false;
  try {
    current = existsNoFollow(p.current) ? readPointer(p.current) : null;
  } catch (err) {
    if (err && err.code === "pointer_invalid") currentUnknown = true;
    else throw err;
  }
  try {
    previous = existsNoFollow(p.previous) ? readPointer(p.previous) : null;
  } catch (err) {
    if (err && err.code === "pointer_invalid") previous = { id: null, invalid: true };
    else throw err;
  }
  return { paths: p, journal, journalUntrusted, journalCode: journalUntrusted ? parsed.code : null, current, previous, currentUnknown };
}

export function inspectRoot(opened) {
  const s = inspectState(opened);
  return {
    current: s.current && s.current.id,
    previous: s.previous && s.previous.id,
    phase: s.journalUntrusted ? "untrusted" : (s.journal ? s.journal.phase : "idle"),
    txid: s.journal ? s.journal.txid : null,
    currentUnknown: s.currentUnknown,
    journalUntrusted: s.journalUntrusted,
    cleanupComplete: s.journal && typeof s.journal.cleanupComplete === "boolean" ? s.journal.cleanupComplete : null,
    durabilityUnknown: !!(s.journal && s.journal.durabilityUnknown),
    durability: DURABILITY,
    readyClaim: READY_CLAIM,
    pr010: PR010,
    providerTimeout: PROVIDER_TIMEOUT,
    providerTimeoutRealService: PROVIDER_TIMEOUT_REAL_SERVICE,
    providerTimeoutScope: PROVIDER_TIMEOUT_SCOPE,
  };
}

function resultBase(extra) {
  return {
    durability: DURABILITY,
    readyClaim: READY_CLAIM,
    liveness: "not_claimed",
    pr010: PR010,
    providerTimeout: PROVIDER_TIMEOUT,
    providerTimeoutRealService: PROVIDER_TIMEOUT_REAL_SERVICE,
    providerTimeoutScope: PROVIDER_TIMEOUT_SCOPE,
    ...extra,
  };
}

function compareUserOrThrow(before, userDir) {
  const after = snapshotUser(userDir);
  const unchanged = userUnchanged(before, after);
  return { unchanged, afterCount: Object.keys(after).length, beforeCount: Object.keys(before).length };
}

export function seedSyntheticRoot(opened, { oldId, oldFiles, userFiles } = {}) {
  const p = rootPaths(opened.root);
  ensureRealDir(opened, p.versions);
  ensureRealDir(opened, p.user);
  if (oldId) {
    if (!PKG_ID_RE.test(oldId)) throwCode("pkg_id_rejected");
    const dir = join(p.versions, oldId);
    ensureRealDir(opened, dir);
    for (const [rel, content] of Object.entries(oldFiles || {})) {
      const path = normalizeRelPath(rel);
      const fp = join(dir, path);
      ensureRealDir(opened, dirname(fp));
      assertInsideRootNoLinkSameDev(opened, dirname(fp));
      writeFileSync(fp, content, { mode: 0o600, flag: "wx" });
      assertInsideRootNoLinkSameDev(opened, fp);
    }
    writePointer(p.current, oldId, opened.dev);
  }
  for (const [rel, content] of Object.entries(userFiles || {})) {
    const path = normalizeRelPath(rel.startsWith("user/") ? rel.slice(5) : rel);
    const fp = join(p.user, path);
    ensureRealDir(opened, dirname(fp));
    writeFileSync(fp, content, { mode: 0o600, flag: "wx" });
    assertInsideRootNoLinkSameDev(opened, fp);
  }
}

export function writeVersionPayload(opened, pkgId, filesMap) {
  if (!PKG_ID_RE.test(pkgId)) throwCode("pkg_id_rejected");
  const versions = join(opened.root, "versions");
  ensureRealDir(opened, versions);
  const dir = join(versions, pkgId);
  ensureRealDir(opened, dir);
  for (const [rel, content] of Object.entries(filesMap)) {
    const path = normalizeRelPath(rel);
    const fp = join(dir, path);
    ensureRealDir(opened, dirname(fp));
    writeFileSync(fp, content, { mode: 0o600, flag: "wx" });
    assertInsideRootNoLinkSameDev(opened, fp);
  }
  return dir;
}

export function fixtureFromFiles(filesMap, { profile = "linux-agent-runtime-v1" } = {}) {
  const files = Object.entries(filesMap)
    .map(([path, content]) => {
      const buf = Buffer.from(content);
      return { path, bytes: buf.length, sha256: sha256(buf) };
    })
    .sort((a, b) => (a.path < b.path ? -1 : 1));
  const manifest = { format: FIXTURE_FORMAT, fixtureOnly: true, profile, files };
  const { canon, digest, pkgId } = canonicalFixture(manifest);
  return { manifest, canon, digest, pkgId };
}

const ownedByTx = new Map();

function registerOwned(txid, provider, handle, opened = null, deadlineAt = null) {
  if (!txid) return;
  ownedByTx.set(txid, { provider, handle, stopped: false, opened, deadlineAt });
  ensureAccount(txid, { provider, handle, opened, deadlineAt: deadlineAt || (opened && accounts.get(txid) && accounts.get(txid).deadlineAt) || Date.now() + BOUND_BUDGET.txDeadlineMs });
}

function stopOwned(txid, provider, handle) {
  const rec = ownedByTx.get(txid);
  const acc = accounts.get(txid);
  const prov = (acc && acc.provider) || (rec && rec.provider) || provider;
  const h = (acc && acc.handle) || (rec && rec.handle !== undefined ? rec.handle : handle);
  const opened = (acc && acc.opened) || (rec && rec.opened) || null;
  const deadlineAt = (acc && acc.deadlineAt) || (rec && rec.deadlineAt) || Date.now() + BOUND_BUDGET.txDeadlineMs;

  if (isBoundProvider(prov) || acc) {
    if (!acc && !h) {
      /* disk may still say cleanup incomplete; empty map is not proof of reclaim */
      return { stopped: false, found: false, unknownOwner: true };
    }
    const r = settleStop(txid, prov, h, opened, deadlineAt);
    if (rec) rec.stopped = r.stopped;
    if (r.stopped && rec) ownedByTx.delete(txid);
    return r;
  }

  if (!h) {
    if (rec) ownedByTx.delete(txid);
    return { stopped: true, found: false };
  }
  const r = stopHandle(prov, h);
  if (rec) rec.stopped = r.stopped;
  if (r.stopped) ownedByTx.delete(txid);
  return { stopped: r.stopped, found: true };
}

function stopHandle(provider, handle) {
  if (!handle) return { stopped: true };
  try {
    provider && provider.stop && provider.stop(handle);
    return { stopped: true };
  } catch {
    return { stopped: false };
  }
}

function rollbackFailedResult(opened, userBefore, stopped, code, phase = "rollback_failed") {
  const u = compareUserOrThrow(userBefore, pSafeUser(opened));
  let current = null;
  try {
    const st = inspectState(opened);
    current = st.current && st.current.id;
  } catch {
    current = null;
  }
  return resultBase({
    outcome: "sandbox_rollback_failed",
    restored: false,
    pointerRestored: false,
    cleanupComplete: !!(stopped && stopped.stopped),
    phase,
    current,
    userUnchanged: u.unchanged,
    handleStopped: !!(stopped && stopped.stopped),
    code,
  });
}

function pSafeUser(opened) {
  return rootPaths(opened.root).user;
}

function restorePreviousPointer(opened, journal) {
  const prevPath = rootPaths(opened.root).previous;
  if (journal.priorPreviousId) {
    writePointer(prevPath, journal.priorPreviousId, opened.dev);
  } else if (existsNoFollow(prevPath) && !isSymlink(prevPath)) {
    rmSync(prevPath);
  }
}

function doRollback(opened, journal, userBefore, provider, handle) {
  const p = rootPaths(opened.root);
  const verified = verifyInstalledVersion(opened, journal.oldId, journal.oldPayloadDigest);
  if (!verified.ok) {
    return resultBase({
      outcome: "UNKNOWN",
      restored: false,
      preserved: true,
      phase: journal.phase,
      current: inspectState(opened).current && inspectState(opened).current.id,
      code: verified.code,
      userUnchanged: compareUserOrThrow(userBefore, p.user).unchanged,
    });
  }
  beginAccountTurn(journal.txid);
  const stopped = stopOwned(journal.txid, provider, handle);
  const rolling = { ...journal, phase: "rolling_back" };
  try {
    writeJournal(p.journal, rolling, opened.dev);
  } catch (err) {
    return rollbackFailedResult(opened, userBefore, stopped, err.code || "journal_write");
  }
  try {
    writePointer(p.current, journal.oldId, opened.dev);
  } catch (err) {
    const failed = { ...rolling, phase: "rollback_failed", rollbackError: err.code || "pointer_write" };
    try { writeJournal(p.journal, failed, opened.dev); } catch { /* still cannot claim restored */ }
    return rollbackFailedResult(opened, userBefore, stopped, err.code || "rollback_pointer");
  }
  try {
    restorePreviousPointer(opened, journal);
  } catch (err) {
    const failed = { ...rolling, phase: "rollback_failed", rollbackError: err.code || "previous_restore" };
    try { writeJournal(p.journal, failed, opened.dev); } catch { /* ignore */ }
    return rollbackFailedResult(opened, userBefore, stopped, err.code || "previous_restore");
  }
  const cur = readPointer(p.current);
  const pointerOk = cur && cur.id === journal.oldId;
  const cleanupOk = stopped.stopped;
  const terminalPhase = pointerOk && cleanupOk ? "rolled_back" : "rollback_failed";
  const done = {
    ...rolling,
    phase: terminalPhase,
    cleanupComplete: !!cleanupOk,
    handleStopped: !!cleanupOk,
    rollbackError: cleanupOk ? undefined : (stopped.stopped ? undefined : "cleanup_incomplete"),
  };
  try {
    writeJournal(p.journal, done, opened.dev);
  } catch (err) {
    return rollbackFailedResult(opened, userBefore, stopped, err.code || "journal_finalize");
  }
  const u = compareUserOrThrow(userBefore, p.user);
  return resultBase({
    outcome: pointerOk && cleanupOk ? "sandbox_rolled_back" : "sandbox_rollback_failed",
    restored: !!(pointerOk && cleanupOk),
    pointerRestored: !!pointerOk,
    cleanupComplete: !!cleanupOk,
    phase: terminalPhase,
    current: cur && cur.id,
    previous: inspectState(opened).previous && inspectState(opened).previous.id,
    userUnchanged: u.unchanged,
    handleStopped: stopped.stopped,
  });
}

function observeSwitch(opened, liveJournal, err, publishedFlag) {
  const extra = err && err.extra ? err.extra : {};
  const renamedCurrent = extra.renamed === true && extra.destKind === "current";
  let currentId = null;
  try {
    const st = inspectState(opened);
    currentId = st.current && st.current.id;
  } catch {
    currentId = null;
  }
  const newId = liveJournal && liveJournal.newId;
  const switched = !!(publishedFlag || renamedCurrent || (newId && currentId === newId));
  return { switched, currentId, durabilityUnknown: !!renamedCurrent || !!(liveJournal && liveJournal.durabilityUnknown) };
}

function retryCleanupTerminal(opened, journal, userBefore, startProvider) {
  const p = rootPaths(opened.root);
  const st = inspectState(opened);
  const curId = st.current && st.current.id;
  if (curId !== journal.oldId) {
    return unknownPreserved(opened, userBefore, { phase: journal.phase, code: "TERMINAL_CONTRADICTION" });
  }
  const ov = verifyInstalledVersion(opened, journal.oldId, journal.oldPayloadDigest);
  if (!ov.ok) return unknownPreserved(opened, userBefore, { phase: journal.phase, code: ov.code });
  beginAccountTurn(journal.txid);
  const recoverAcc = accounts.get(journal.txid);
  if (recoverAcc) recoverAcc.holdUnconfirmed = false;
  if (journal.cleanupComplete === false && !accounts.get(journal.txid) && !ownedByTx.get(journal.txid)) {
    const u = compareUserOrThrow(userBefore, p.user);
    return resultBase({
      outcome: "UNKNOWN",
      restored: false,
      preserved: true,
      pointerRestored: true,
      cleanupComplete: false,
      handleStopped: false,
      phase: journal.phase,
      current: curId,
      userUnchanged: u.unchanged,
      code: "unknown_owner",
    });
  }
  const stopped = stopOwned(journal.txid, startProvider || defaultStartProvider(), null);
  if (stopped.unknownOwner) {
    const u = compareUserOrThrow(userBefore, p.user);
    return resultBase({
      outcome: "UNKNOWN",
      restored: false,
      preserved: true,
      cleanupComplete: false,
      handleStopped: false,
      phase: journal.phase,
      current: curId,
      userUnchanged: u.unchanged,
      code: "unknown_owner",
    });
  }
  if (stopped.stopped) {
    const done = { ...journal, phase: "rolled_back", cleanupComplete: true, handleStopped: true };
    try {
      writeJournal(p.journal, done, opened.dev);
    } catch (err) {
      return rollbackFailedResult(opened, userBefore, stopped, err.code || "journal_finalize");
    }
    const u = compareUserOrThrow(userBefore, p.user);
    return resultBase({
      outcome: "sandbox_rolled_back",
      restored: true,
      pointerRestored: true,
      cleanupComplete: true,
      handleStopped: true,
      phase: "rolled_back",
      current: curId,
      previous: st.previous && st.previous.id,
      userUnchanged: u.unchanged,
    });
  }
  const failed = { ...journal, phase: "rollback_failed", cleanupComplete: false, handleStopped: false, rollbackError: journal.rollbackError || "cleanup_incomplete" };
  try {
    writeJournal(p.journal, failed, opened.dev);
  } catch {
    /* still cannot claim restored */
  }
  const u = compareUserOrThrow(userBefore, p.user);
  return resultBase({
    outcome: "sandbox_rollback_failed",
    restored: false,
    pointerRestored: true,
    cleanupComplete: false,
    handleStopped: false,
    phase: "rollback_failed",
    current: curId,
    userUnchanged: u.unchanged,
    code: "cleanup_incomplete",
  });
}

function crashIf(hooks, name) {
  if (hooks && hooks.crashAfter === name) {
    const err = new UpgradeTxnError("INJECTED_CRASH", "INJECTED_CRASH", { at: name });
    err.injectedCrash = true;
    throw err;
  }
  if (hooks && typeof hooks.afterPhase === "function") hooks.afterPhase(name);
}

function unknownPreserved(opened, userBefore, extra) {
  const st = inspectState(opened);
  return resultBase({
    outcome: "UNKNOWN",
    restored: false,
    preserved: true,
    current: st.current && st.current.id,
    previous: st.previous && st.previous.id,
    phase: st.journalUntrusted ? "untrusted" : (st.journal ? st.journal.phase : extra.phase),
    userUnchanged: existsNoFollow(rootPaths(opened.root).user) ? compareUserOrThrow(userBefore, rootPaths(opened.root).user).unchanged : true,
    ...extra,
  });
}

export function recover(opened, { startProvider, hooks } = {}) {
  const p = rootPaths(opened.root);
  const userBefore = existsNoFollow(p.user) ? snapshotUser(p.user) : {};
  let st;
  try {
    st = inspectState(opened);
  } catch (err) {
    return resultBase({ outcome: "UNKNOWN", restored: false, preserved: true, code: err.code || "inspect_failed" });
  }
  if (st.journalUntrusted) {
    return unknownPreserved(opened, userBefore, { code: st.journalCode || "JOURNAL_UNTRUSTED" });
  }
  if (st.currentUnknown) {
    return unknownPreserved(opened, userBefore, { currentUnknown: true });
  }
  const journal = st.journal;
  if (!journal) {
    return resultBase({
      outcome: "idle",
      phase: "idle",
      current: st.current && st.current.id,
      userUnchanged: compareUserOrThrow(userBefore, p.user).unchanged,
    });
  }
  const curId = st.current && st.current.id;
  const { oldId, newId, phase } = journal;
  if (curId && curId !== oldId && curId !== newId) {
    return unknownPreserved(opened, userBefore, { phase });
  }
  /* F2: terminal phases must match endpoints; never succeed on unverified oldId */
  if (phase === "committed") {
    if (curId !== newId) return unknownPreserved(opened, userBefore, { phase, code: "TERMINAL_CONTRADICTION" });
    const nv = verifyInstalledVersion(opened, newId, journal.payloadTreeDigest);
    if (!nv.ok) return unknownPreserved(opened, userBefore, { phase, code: nv.code });
    const u = compareUserOrThrow(userBefore, p.user);
    return resultBase({ outcome: "sandbox_committed", phase, current: curId, previous: st.previous && st.previous.id, userUnchanged: u.unchanged });
  }
  const cleanupPending = journal.cleanupComplete === false || journal.handleStopped === false;
  if (phase === "rolled_back" || phase === "aborted" || phase === "failed") {
    if (phase === "rolled_back" && cleanupPending) {
      /* fall through: disk claimed rollback but cleanup not settled */
    } else {
      if (curId !== oldId) return unknownPreserved(opened, userBefore, { phase, code: "TERMINAL_CONTRADICTION" });
      const ov = verifyInstalledVersion(opened, oldId, journal.oldPayloadDigest);
      if (!ov.ok) return unknownPreserved(opened, userBefore, { phase, code: ov.code });
      const u = compareUserOrThrow(userBefore, p.user);
      return resultBase({ outcome: phase === "rolled_back" ? "sandbox_rolled_back" : phase, phase, current: curId, restored: phase === "rolled_back", cleanupComplete: true, userUnchanged: u.unchanged });
    }
  }
  if (phase === "rollback_failed" || (phase === "rolled_back" && cleanupPending)) {
    try {
      acquireLock(p.lock, "recover", journal.txid, opened.dev, { adoptDead: true });
    } catch (err) {
      if (err.code === "owner_conflict" || err.code === "reentry_rejected") {
        return resultBase({ outcome: "rejected", code: err.code, phase, current: curId, restored: false, cleanupComplete: false });
      }
      return unknownPreserved(opened, userBefore, { code: err.code || "lock_failed", phase });
    }
    try {
      return retryCleanupTerminal(opened, journal, userBefore, startProvider);
    } finally {
      releaseLock(p.lock, journal.txid);
    }
  }

  try {
    acquireLock(p.lock, "recover", journal.txid, opened.dev, { adoptDead: true });
  } catch (err) {
    if (err.code === "owner_conflict" || err.code === "reentry_rejected") {
      return resultBase({ outcome: "rejected", code: err.code, phase, current: curId, restored: false });
    }
    return unknownPreserved(opened, userBefore, { code: err.code || "lock_failed", phase });
  }
  try {
    if (phase === "planned" || phase === "prepared") {
      if (curId && curId !== oldId) return unknownPreserved(opened, userBefore, { phase, code: "TERMINAL_CONTRADICTION" });
      const ov = verifyInstalledVersion(opened, oldId, journal.oldPayloadDigest);
      if (!ov.ok) return unknownPreserved(opened, userBefore, { phase, code: ov.code });
      const aborted = { ...journal, phase: "aborted" };
      writeJournal(p.journal, aborted, opened.dev);
      crashIf(hooks, "recover_aborted");
      return resultBase({
        outcome: "aborted",
        phase: "aborted",
        current: curId,
        restored: false,
        userUnchanged: compareUserOrThrow(userBefore, p.user).unchanged,
      });
    }
    if (phase === "switching" || phase === "switched" || phase === "switched_durability_unknown" || phase === "verifying" || phase === "rolling_back") {
      const ov = verifyInstalledVersion(opened, oldId, journal.oldPayloadDigest);
      if (!ov.ok) return unknownPreserved(opened, userBefore, { phase, code: ov.code });
      return doRollback(opened, journal, userBefore, startProvider || defaultStartProvider(), null);
    }
    return unknownPreserved(opened, userBefore, { phase });
  } finally {
    releaseLock(p.lock, journal.txid);
  }
}

const PRE_PUBLISH_CODES = new Set([
  "unknown_package_format", "payload_hash_mismatch", "payload_size_mismatch", "missing_module",
  "payload_extra", "payload_bounds", "path_escape", "path_illegal", "path_not_canonical",
  "path_duplicate", "symlink_rejected", "hardlink_rejected", "secret_path_in_payload",
  "user_path_in_payload", "config_incompatible", "owner_conflict", "reentry_rejected",
  "EXDEV", "FSYNC_FAILED", "pkg_id_conflict", "pkg_id_rejected",
  "outer_manifest_not_package_verified", "current_missing", "root_name_rejected",
  "user_missing", "path_unresolvable", "VERSION_UNVERIFIED", "DIGEST_MISMATCH",
  "JOURNAL_UNTRUSTED", "mtime_ns_unavailable",
]);

export function upgrade(opened, { fixtureManifest, startProvider, hooks, outerZipSha256 } = {}) {
  const p = rootPaths(opened.root);
  const provider = startProvider || defaultStartProvider();
  const userBefore = snapshotUser(p.user);
  const txid = `tx-${Date.now()}-${process.pid}`;
  let lockHeld = false;
  let published = false;
  let liveJournal = null;
  const armed = takeArmedTxDeadlineMs();
  let upgradeDeadline = Date.now() + (armed == null ? BOUND_BUDGET.txDeadlineMs : armed);
  try {
    assertInsideRootNoLinkSameDev(opened, opened.root);
    if (existsNoFollow(p.versions)) assertInsideRootNoLinkSameDev(opened, p.versions);
    if (existsNoFollow(p.user)) assertInsideRootNoLinkSameDev(opened, p.user);

    const { canon, digest, pkgId } = canonicalFixture(fixtureManifest);
    void outerZipSha256;
    admitUserConfig(opened);
    const cur = readPointer(p.current);
    if (!cur) throwCode("current_missing");
    const oldId = cur.id;
    const newId = pkgId;
    if (oldId === newId) throwCode("pkg_id_conflict");
    const oldCheck = verifyInstalledVersion(opened, oldId, null);
    if (!oldCheck.ok) throwCode(oldCheck.code || "VERSION_UNVERIFIED");
    const payloadDir = join(p.versions, newId);
    verifyPayloadDir(payloadDir, canon, opened);
    const newTree = digestVersionTree(opened, newId);

    const existingParsed = existsNoFollow(p.journal) ? parseJournalSafe(p.journal) : { ok: true, journal: null };
    if (!existingParsed.ok) throwCode("JOURNAL_UNTRUSTED");
    if (existingParsed.journal && (
      !["committed", "rolled_back", "aborted", "failed"].includes(existingParsed.journal.phase)
      || existingParsed.journal.cleanupComplete === false
    )) {
      throwCode("reentry_rejected");
    }

    let priorPreviousId = null;
    if (existsNoFollow(p.previous)) {
      const prev = readPointer(p.previous);
      priorPreviousId = prev && prev.id ? prev.id : null;
    }

    acquireLock(p.lock, "upgrade", txid, opened.dev, { adoptDead: false });
    lockHeld = true;

    const journal0 = {
      schema: JOURNAL_SCHEMA,
      txid,
      oldId,
      newId,
      phase: "prepared",
      fixtureOnly: true,
      payloadDigest: digest,
      payloadTreeDigest: newTree,
      oldPayloadDigest: oldCheck.digest,
      oldCurrent: oldId,
      priorPreviousId,
      durability: DURABILITY,
    };
    liveJournal = journal0;
    writeJournal(p.journal, journal0, opened.dev);
    crashIf(hooks, "prepared");

    const switching = { ...journal0, phase: "switching" };
    liveJournal = switching;
    writeJournal(p.journal, switching, opened.dev);
    crashIf(hooks, "switching");

    writePointer(p.current, newId, opened.dev);
    published = true;
    if (hooks && hooks.crashAfter === "switched_before_journal") {
      const err = new UpgradeTxnError("INJECTED_CRASH", "INJECTED_CRASH", { at: "switched_before_journal" });
      err.injectedCrash = true;
      throw err;
    }

    const switched = { ...switching, phase: "switched" };
    liveJournal = switched;
    writeJournal(p.journal, switched, opened.dev);
    crashIf(hooks, "switched");

    const verifying = { ...switched, phase: "verifying" };
    liveJournal = verifying;
    writeJournal(p.journal, verifying, opened.dev);
    crashIf(hooks, "verifying");

    let handle = null;
    let startOut;
    const txLeft = () => remainingMs(upgradeDeadline);
    if (isBoundProvider(provider)) {
      beginAccountTurn(txid);
      ensureAccount(txid, { opened, provider, deadlineAt: upgradeDeadline, executionPending: true });
      const startBudget = capBudget(BOUND_BUDGET.startBudgetMs, upgradeDeadline);
      const br = boundInvoke(opened, provider, "start", { root: opened.root, newId, oldId, txid, synthetic: true }, startBudget, upgradeDeadline);
      if (br.expired && br.spawned === false) {
        return finishRollback(opened, verifying, userBefore, provider, null, "start_deadline");
      }
      if (br.late && br.lateResult && br.lateResult.handle) {
        registerOwned(txid, provider, br.lateResult.handle, opened, upgradeDeadline);
        /* single stop happens in finishRollback/stopOwned; do not stop here */
        return finishRollback(opened, verifying, userBefore, provider, br.lateResult.handle, "start_late");
      }
      if (br.unconfirmed || !br.exitConfirmed) {
        ensureAccount(txid, { opened, provider, deadlineAt: upgradeDeadline, executionPending: true, exitUnknown: true, handle: null });
        return finishRollback(opened, verifying, userBefore, provider, null, br.timedOut ? "start_unconfirmed" : "start_unconfirmed");
      }
      if (br.timedOut) {
        /* exit confirmed after kill, no late handle: start body is gone, no resource */
        return finishRollback(opened, verifying, userBefore, provider, null, "start_timeout");
      }
      startOut = br.result;
    } else {
      try {
        startOut = provider.start({ root: opened.root, newId, oldId, txid, synthetic: true });
      } catch (err) {
        return finishRollback(opened, verifying, userBefore, provider, null, "start_threw");
      }
    }
    handle = startOut && startOut.handle;
    if (handle) registerOwned(txid, provider, handle, opened, upgradeDeadline);
    crashIf(hooks, "started");
    let ok = startOut && startOut.ok !== false;
    let ready = false;
    try {
      if (isBoundProvider(provider)) {
        const readyBudget = capBudget(BOUND_BUDGET.readyBudgetMs, upgradeDeadline);
        const rr = boundInvoke(opened, provider, "ready", { handle, txid }, readyBudget, upgradeDeadline);
        if (rr.expired && rr.spawned === false) {
          return finishRollback(opened, verifying, userBefore, provider, handle, "ready_deadline");
        }
        if (rr.late) {
          return finishRollback(opened, verifying, userBefore, provider, handle, "ready_late");
        }
        if (rr.unconfirmed || !rr.exitConfirmed) {
          return finishRollback(opened, verifying, userBefore, provider, handle, "ready_unconfirmed");
        }
        if (rr.timedOut) {
          return finishRollback(opened, verifying, userBefore, provider, handle, "ready_timeout");
        }
        ready = ok && rr.result && rr.result.ready === true;
      } else {
        ready = ok && startOut && startOut.ready === true && (typeof provider.ready !== "function" || provider.ready(handle) === true);
      }
    } catch (err) {
      return finishRollback(opened, verifying, userBefore, provider, handle, "ready_threw");
    }
    if (!ok || !ready) {
      return finishRollback(opened, verifying, userBefore, provider, handle, !ok ? "fake_start_failed" : "fake_ready_false");
    }

    if (hooks && hooks.expireDeadlineAt === "before_commit") {
      upgradeDeadline = Date.now() - 1;
      const acc = accounts.get(txid);
      if (acc) acc.deadlineAt = upgradeDeadline;
    }
    if (isBoundProvider(provider) && remainingMs(upgradeDeadline) <= 0) {
      return finishRollback(opened, verifying, userBefore, provider, handle, "tx_deadline");
    }

    writePointer(p.previous, oldId, opened.dev);
    crashIf(hooks, "commit_previous");
    const committed = { ...verifying, phase: "committed" };
    liveJournal = committed;
    writeJournal(p.journal, committed, opened.dev);
    const u = compareUserOrThrow(userBefore, p.user);
    const now = inspectState(opened);
    return resultBase({
      outcome: "sandbox_committed",
      phase: "committed",
      current: now.current && now.current.id,
      previous: now.previous && now.previous.id,
      newId,
      oldId,
      payloadVerified: true,
      outerManifestMatch: false,
      fixtureOnly: true,
      userUnchanged: u.unchanged,
      executedPackage: false,
    });
  } catch (err) {
    if (err && err.injectedCrash) throw err;
    const observed = observeSwitch(opened, liveJournal, err, published);
    if (observed.switched && liveJournal) {
      if (observed.durabilityUnknown) {
        try {
          const j = { ...liveJournal, phase: "switched_durability_unknown", durabilityUnknown: true };
          writeJournal(p.journal, j, opened.dev);
          liveJournal = j;
        } catch {
          /* journal persist may fail; still recover from visible current */
        }
      }
      return finishRollback(opened, liveJournal, userBefore, provider, null, err && err.code ? err.code : "post_switch_error");
    }
    if (err && err.code && PRE_PUBLISH_CODES.has(err.code)) {
      const u = existsNoFollow(p.user) ? compareUserOrThrow(userBefore, p.user) : { unchanged: true };
      const now = existsNoFollow(p.current) ? inspectState(opened) : { current: null };
      return resultBase({
        outcome: "rejected",
        code: err.code,
        published: false,
        current: now.current && now.current.id,
        userUnchanged: u.unchanged,
        payloadVerified: false,
        outerManifestMatch: false,
        executedPackage: false,
        restored: false,
      });
    }
    throw err;
  } finally {
    if (lockHeld) releaseLock(p.lock, txid);
  }
}

function finishRollback(opened, journal, userBefore, provider, handle, reason) {
  const r = doRollback(opened, journal, userBefore, provider, handle);
  r.reason = reason;
  return r;
}

export function devicesDiffer(pathA, pathB) {
  const a = lstat(pathA);
  const b = lstat(pathB);
  return a.dev !== b.dev;
}

export const __test__ = {
  rootPaths,
  atomicWriteFile,
  assertSameDev,
  devicesDiffer,
  writePointer,
  readPointer,
  writeJournal,
  parseJournalSafe,
  acquireLock,
  releaseLock,
  pidAlive,
  userUnchanged,
  ownedByTx,
  digestVersionTree,
  assertInsideRootNoLinkSameDev,
  observeSwitch,
  destKindOf,
  accounts,
  liveChildren,
  boundDir,
  beginAccountTurn,
  reapBoundLeftovers,
  armTxDeadlineMs,
  priorsStillUnknown,
  rememberPriorUnconfirmed,
};
