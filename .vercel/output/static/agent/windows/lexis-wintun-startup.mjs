/** Product startup wiring for windows.method=wintun.
 *
 * The official helper lifecycle and route take/restore runners are callable here.
 * Native load, CreateAdapter, and route execution are default-off and require
 * explicit flags plus official pin/path and a publisher-pin Authenticode check.
 * This module never uses a shell string. A packet is not a PID.
 *
 * Implementation of a runner is not evidence that Wintun.sys ran. Default
 * agent startup on this project will not LoadLibrary, create an adapter, or
 * change routes. Injected mock runners are for plan-order and cleanup tests.
 */
import { execFile as defaultExecFile, spawn } from "node:child_process";
import { isAbsolute, join } from "node:path";
import { assessWintunLoad, classifyWintunPacket, invalidWindowsMethodMessage, windowsMethodForwardKind, WINTUN_STATUS } from "./lexis-wintun.mjs";
import { planWintunRoutes } from "./lexis-wintun-route.mjs";

export const HELPER_BASENAME = "lexis-wintun-helper.exe";
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const ADAPTER_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const ARCH = /^(amd64|x86_64|x64|arm64|aarch64|arm|arm32|x86|i386)$/;
const TOKEN = /^[A-Za-z0-9_.:\\/=-]+$/;

export function wintunExecutePolicy(config = {}) {
  const w = config.windows || {};
  return {
    allowNative: w.allowNative === true,
    allowCreateAdapter: w.allowCreateAdapter === true,
    allowRouteApply: w.allowRouteApply === true,
    requireAuthenticode: w.requireAuthenticode !== false,
  };
}

export function wintunPrerequisitesFromAssess(report = {}, extras = {}) {
  const pinEval = extras.publisherPinEval || evaluatePublisherPin({
    config: extras.config || {},
    platform: extras.platform || report.platform || process.platform,
    authenticode: extras.authenticode,
    signer: extras.signer,
  });
  return {
    filesVerified: report.filesVerified === true,
    absoluteDllPath: Boolean(report.dllPath) && isAbsolute(report.dllPath),
    officialPin: report.filesVerified === true,
    authenticodePublisherPin: pinEval.verified === true,
    authenticodePublisherPinStatus: pinEval.status || WINTUN_STATUS.authenticodePublisherPin,
    publisherPin: pinEval,
  };
}

/** Ready only when official pin, absolute path, and publisher-pin Authenticode all hold.
 * Publisher pin is not implemented (no verified official CN/certificate metadata),
 * so the product assess path never reports ready. Tests may inject a pin only into
 * a mock prerequisite object; that is not a product claim.
 */
export function wintunReady(prereq = {}) {
  const pinOk = prereq.authenticodePublisherPin === true;
  const files = prereq.filesVerified === true && prereq.officialPin !== false;
  const abs = prereq.absoluteDllPath === true;
  return Boolean(pinOk && files && abs);
}

function mustToken(value, label, pattern = TOKEN) {
  const text = String(value ?? "");
  if (!pattern.test(text)) throw new Error(`refusing non-whitelisted ${label}`);
  return text;
}

export function helperArgv({
  dllPath,
  arch = "amd64",
  adapterName = "lexis",
  bridge = "127.0.0.1:17891",
  allowNative = false,
  allowCreateAdapter = false,
  requireAuthenticode = true,
} = {}) {
  if (dllPath) {
    if (!isAbsolute(dllPath) || dllPath.includes("..") || !dllPath.toLowerCase().endsWith("wintun.dll")) {
      throw new Error("helper --dll must be an absolute official wintun.dll path");
    }
  }
  const argv = [];
  if (dllPath) argv.push("--dll", dllPath);
  argv.push("--arch", mustToken(arch, "arch", ARCH));
  argv.push("--adapter-name", mustToken(adapterName, "adapter", ADAPTER_NAME));
  const br = mustToken(bridge, "bridge", /^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/);
  const port = Number(br.split(":")[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid bridge port");
  argv.push("--bridge", br);
  if (requireAuthenticode) argv.push("--require-authenticode");
  if (allowNative === true) argv.push("--allow-native");
  if (allowCreateAdapter === true) argv.push("--create-adapter");
  for (const item of argv) {
    if (item.startsWith("-") && !item.startsWith("--")) throw new Error("short flags are not used");
    if (/[;&|`$<>\n\r]/.test(item)) throw new Error("shell metacharacter in helper argv");
  }
  return argv;
}

export function routeStepsFromPlan(plan) {
  const take = [];
  const name = mustToken(plan.adapterName || "lexis", "adapter", ADAPTER_NAME);
  const addr = mustToken(plan.adapterAddr || "10.7.0.2", "addr", IPV4);
  const gateway = mustToken(plan.gateway || "10.7.0.1", "gateway", IPV4);
  take.push({
    id: "set-address",
    exe: "netsh",
    argv: ["interface", "ipv4", "set", "address", `name=${name}`, "source=static", `addr=${addr}`, "mask=255.255.255.0", `gateway=${gateway}`],
  });
  const def = { id: "default-route", exe: "route", argv: ["add", "0.0.0.0", "mask", "0.0.0.0", gateway, "metric", "5"] };
  if (plan.ifIndex) {
    const idx = Number(plan.ifIndex);
    if (!Number.isInteger(idx) || idx < 1 || idx > 2147483647) throw new Error("invalid ifIndex");
    def.argv.push("if", String(idx));
  }
  take.push(def);
  const peers = plan.peerAddrs || [];
  const origGw = plan.originalGateway ? mustToken(plan.originalGateway, "originalGateway", IPV4) : null;
  peers.forEach((peer, i) => {
    const ip = mustToken(peer, "peer", IPV4);
    if (!origGw) return;
    const step = { id: `bypass-${i}`, exe: "route", argv: ["add", ip, "mask", "255.255.255.255", origGw, "metric", "1"] };
    if (plan.originalIfIndex) {
      const idx = Number(plan.originalIfIndex);
      if (!Number.isInteger(idx) || idx < 1 || idx > 2147483647) throw new Error("invalid originalIfIndex");
      step.argv.push("if", String(idx));
    }
    take.push(step);
  });
  const restore = take.slice().reverse().map((step) => {
    if (step.exe === "route" && step.argv[0] === "add") {
      return { id: `undo-${step.id}`, exe: "route", argv: ["delete", ...step.argv.slice(1)] };
    }
    if (step.id === "set-address") {
      return { id: "delete-address", exe: "netsh", argv: ["interface", "ipv4", "delete", "address", `name=${name}`, `addr=${addr}`] };
    }
    return { id: `undo-${step.id}`, exe: step.exe, argv: [...step.argv] };
  });
  return { take, restore };
}

const ALLOWED_EXES = new Set(["netsh", "netsh.exe", "route", "route.exe", HELPER_BASENAME]);

export function assertWhitelistedExec(exe, argv) {
  const base = String(exe).replace(/^.*[\\/]/, "");
  if (!ALLOWED_EXES.has(base)) throw new Error(`exe not in whitelist: ${base}`);
  if (isAbsolute(String(exe))) {
    const lower = String(exe).replace(/\//g, "\\").toLowerCase();
    const sys = (process.env.SystemRoot || "C:\\Windows").replace(/\//g, "\\").toLowerCase();
    const okSystem = lower.startsWith(`${sys}\\system32\\`) && (base === "netsh.exe" || base === "route.exe");
    const okHelper = base === HELPER_BASENAME && !String(exe).includes("..");
    if (!okSystem && !okHelper) throw new Error("absolute exe is not a system32 netsh/route or a helper basename");
  }
  if (!Array.isArray(argv) || argv.some((item) => typeof item !== "string" || /[;&|`$<>\n\r]/.test(item))) {
    throw new Error("argv must be a string array without shell metacharacters");
  }
  return true;
}

export function createWintunJournal() {
  return { helper: null, taken: [], restored: [], started: false };
}

export function simulatedSideEffectKey(exe, argv = []) {
  const base = String(exe).replace(/^.*[\\/]/, "").replace(/\.exe$/i, "");
  if (base === "route") {
    const rest = argv[0] === "add" || argv[0] === "delete" ? argv.slice(1) : argv;
    return `route:${rest.join("\0")}`;
  }
  if (base === "netsh") {
    const name = argv.find((a) => String(a).startsWith("name=")) || "";
    const addr = argv.find((a) => String(a).startsWith("addr=")) || "";
    return `netsh-addr:${name}:${addr}`;
  }
  return `${base}:${argv.join("\0")}`;
}

export function isSimulatedUndo(exe, argv = [], tag = "") {
  if (String(tag).startsWith("undo:")) return true;
  const base = String(exe).replace(/^.*[\\/]/, "").replace(/\.exe$/i, "");
  if (base === "route" && argv[0] === "delete") return true;
  if (base === "netsh" && argv.includes("delete")) return true;
  return false;
}

export function createRecordingRunner(opts = {}) {
  const calls = [];
  const helperReady = opts.helperReady !== false;
  const execOk = opts.execOk !== false;
  return {
    kind: "recording",
    calls,
    helperReady,
    appliedEffects: new Map(),
    async exec(exe, argv, tag = "exec") {
      assertWhitelistedExec(exe, argv);
      calls.push({ tag, exe, argv: [...argv] });
      if (String(tag).startsWith("undo:") && opts.undoOk === false) {
        return { ok: false, status: 1, reason: "recorded undo failure" };
      }
      if (!execOk && !String(tag).startsWith("undo:")) return { ok: false, status: 1, reason: "recorded exec failure" };
      const result = { ok: true, status: 0 };
      const key = simulatedSideEffectKey(exe, argv);
      if (isSimulatedUndo(exe, argv, tag)) this.appliedEffects.delete(key);
      else this.appliedEffects.set(key, { exe, argv: [...argv], tag, key });
      return result;
    },
    async spawnHelper(exe, argv) {
      assertWhitelistedExec(exe, argv);
      calls.push({ tag: "spawn-helper", exe, argv: [...argv] });
      const handle = {
        ok: true,
        pid: 0,
        mocked: true,
        ready: helperReady,
        simulateExit(code = 1) {
          handle.lifecycle?.markGone("helper-exit", { exitCode: code });
        },
        simulateError(message) {
          handle.lifecycle?.markGone("helper-error", { error: String(message || "helper error") });
        },
      };
      this.lastHelper = handle;
      return handle;
    },
    async stopHelper(handle) {
      calls.push({ tag: "stop-helper", handle: handle || null });
      handle?.lifecycle?.markGone("helper-stopped", { exitCode: 0 });
      return { ok: true };
    },
  };
}

/** Real execFile runner. Callable on Windows when the plan says so. This host's
 * default startup never calls it with execute=true. It still refuses unless
 * plan.execute is true and platform is win32.
 */
export function attachHelperLifecycle(handle, hooks = {}) {
  if (!handle) throw new Error("helper handle is required");
  if (handle.lifecycle) {
    if (hooks.onGone) handle.lifecycle.addGoneHook(hooks.onGone);
    if (hooks.onReady) handle.lifecycle.addReadyHook(hooks.onReady);
    return handle.lifecycle;
  }
  const goneHooks = [];
  const readyHooks = [];
  if (hooks.onGone) goneHooks.push(hooks.onGone);
  if (hooks.onReady) readyHooks.push(hooks.onReady);
  const state = {
    ready: handle.ready === true,
    gone: false,
    exitCode: null,
    signal: null,
    error: null,
    line: handle.line || "",
    reason: "",
  };
  const readyWaiters = [];
  const goneWaiters = [];
  const markGone = (reason, extra = {}) => {
    if (state.gone) return;
    state.gone = true;
    state.reason = reason || "helper-gone";
    if (extra.exitCode !== undefined) state.exitCode = extra.exitCode;
    if (extra.signal !== undefined) state.signal = extra.signal;
    if (extra.error !== undefined) state.error = extra.error;
    handle.ready = false;
    const info = { ...state };
    for (const hook of goneHooks.slice()) {
      try { hook(info); } catch { /* hooks must not break cleanup */ }
    }
    for (const wait of goneWaiters.splice(0)) wait(info);
    for (const wait of readyWaiters.splice(0)) wait(info);
  };
  const markReady = (line) => {
    if (state.gone || state.ready) return;
    state.ready = true;
    state.line = line;
    handle.ready = true;
    handle.line = line;
    const info = { ...state };
    for (const hook of readyHooks.slice()) {
      try { hook(info); } catch { /* ignore */ }
    }
    for (const wait of readyWaiters.splice(0)) wait(info);
  };
  const child = handle.child;
  const onExit = (code, signal) => markGone("helper-exit", { exitCode: code, signal });
  const onError = (err) => markGone("helper-error", { error: String(err?.message || err) });
  const onData = (chunk) => {
    buf += String(chunk);
    const line = buf.split(/\r?\n/).find((row) => row.startsWith("lexis-wintun-helper ready"));
    if (!line) return;
    const session = /(?:^|\s)session=1(?:\s|$)/.test(line);
    const bridge = /(?:^|\s)bridge=1(?:\s|$)/.test(line);
    if (session && bridge) markReady(line);
    else markGone(`helper ready line incomplete: ${line}`);
  };
  let buf = "";
  if (child) {
    child.on("exit", onExit);
    child.on("error", onError);
    if (child.stdout) child.stdout.on("data", onData);
  } else if (handle.ready === false) {
    markGone("helper reported not ready");
  } else if (handle.ready === true) {
    markReady(handle.line || "lexis-wintun-helper ready session=1 bridge=1");
  }
  const lifecycle = {
    state,
    markGone,
    addGoneHook(hook) { if (hook) goneHooks.push(hook); if (state.gone) hook({ ...state }); },
    addReadyHook(hook) { if (hook) readyHooks.push(hook); if (state.ready) hook({ ...state }); },
    waitReady(timeoutMs = 8000) {
      if (state.gone) return Promise.resolve({ ok: false, ready: false, reason: state.reason || "helper exited before ready" });
      if (state.ready) return Promise.resolve({ ok: true, ready: true, line: state.line });
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (state.ready || state.gone) return;
          markGone("helper ready timeout");
        }, timeoutMs);
        readyWaiters.push((info) => {
          clearTimeout(timer);
          if (info.ready && !info.gone) resolve({ ok: true, ready: true, line: info.line });
          else resolve({ ok: false, ready: false, reason: info.reason || "helper exited before ready" });
        });
      });
    },
    whenGone() {
      if (state.gone) return Promise.resolve({ ...state });
      return new Promise((resolve) => goneWaiters.push((info) => resolve(info)));
    },
    detach() {
      if (!child) return;
      child.off?.("exit", onExit);
      child.off?.("error", onError);
      child.stdout?.off?.("data", onData);
    },
  };
  handle.lifecycle = lifecycle;
  return lifecycle;
}

/** Wait until the helper announces session+bridge ready, or until it exits/errors.
 * Listeners for exit/error are kept after ready so later failures still surface.
 */
export function waitForHelperReady(handle, { timeoutMs = 8000 } = {}) {
  if (!handle) return Promise.resolve({ ok: false, ready: false, reason: "no helper handle" });
  const life = attachHelperLifecycle(handle);
  return life.waitReady(timeoutMs);
}

/** Real execFile runner. Callable on Windows when the plan says so. This host's
 * default startup never calls it with execute=true. Product applySystem must
 * pass node:child_process execFile (the factory also defaults to that builtin
 * so a forgotten inject cannot throw "execFile not provided" on a later enable).
 * It still refuses unless plan.execute is true and platform is win32.
 */
export function createExecFileRunner({ execFile = defaultExecFile, platform = process.platform } = {}) {
  const run = typeof execFile === "function" ? execFile : defaultExecFile;
  return {
    kind: "execFile",
    execFile: run,
    async exec(exe, argv) {
      assertWhitelistedExec(exe, argv);
      if (platform !== "win32") {
        return { ok: false, refused: true, reason: "execFile runner will not change routes or load a driver on this platform" };
      }
      if (typeof run !== "function") throw new Error("execFile not provided");
      return await new Promise((resolve) => {
        run(exe, argv, { timeout: 8000, windowsHide: true }, (err, stdout, stderr) => {
          resolve({ ok: !err, status: err?.status ?? 0, stdout, stderr, error: err ? String(err.message || err) : "" });
        });
      });
    },
    async spawnHelper(exe, argv) {
      assertWhitelistedExec(exe, argv);
      if (platform !== "win32") {
        return { ok: false, refused: true, reason: "will not spawn a native helper that loads Wintun on this platform" };
      }
      const child = spawn(exe, argv, { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
      const handle = { ok: true, pid: child.pid, child };
      const early = await new Promise((resolve) => {
        const onError = (err) => resolve({ ok: false, reason: String(err?.message || err) });
        const onSpawn = () => {
          child.off("error", onError);
          resolve(null);
        };
        child.once("error", onError);
        if (typeof child.once === "function") child.once("spawn", onSpawn);
        else queueMicrotask(onSpawn);
      });
      if (early) return early;
      handle.child = child;
      attachHelperLifecycle(handle);
      this.lastHelper = handle;
      return handle;
    },
    async stopHelper(handle) {
      const child = handle?.child;
      if (child && !child.killed) {
        try { child.kill(); } catch { /* already gone */ }
      }
      return { ok: true };
    },
  };
}

/** Operator-supplied Authenticode pin contract. The product does not ship or
 * invent an official publisher CN, thumbprint, or private key. A configured
 * pin is not itself a WinVerifyTrust match, so it does not make ready true.
 */
export function describePublisherPinPolicy(config = {}) {
  const pin = config.windows?.authenticodePublisherPin;
  if (pin && typeof pin === "object") {
    if (pin.privateKey || pin.privateKeyPem || pin.pfx || pin.pfxPassword || pin.secret) {
      return { configured: false, accepted: false, verified: false, reason: "refusing private-key or secret material in publisher pin config" };
    }
    const subject = typeof pin.subjectCommonName === "string" ? pin.subjectCommonName.trim() : "";
    const issuer = typeof pin.issuerCommonName === "string" ? pin.issuerCommonName.trim() : "";
    const thumb = typeof pin.sha256Thumbprint === "string" ? pin.sha256Thumbprint.trim().toLowerCase() : "";
    const source = typeof pin.evidenceSource === "string" ? pin.evidenceSource.trim() : "";
    const thumbOk = /^[0-9a-f]{64}$/.test(thumb);
    if ((subject || thumbOk) && source) {
      return {
        configured: true,
        accepted: false,
        verified: false,
        subjectCommonName: subject || null,
        issuerCommonName: issuer || null,
        sha256Thumbprint: thumbOk ? thumb : null,
        evidenceSource: source,
        reason: "operator pin is recorded; it is not itself a WinVerifyTrust match and does not make ready true",
      };
    }
    return { configured: false, accepted: false, verified: false, reason: "publisher pin config is incomplete (need evidenceSource plus subjectCommonName or sha256Thumbprint)" };
  }
  return { configured: false, accepted: false, verified: false, reason: "no operator-supplied official publisher evidence; product does not ship a CN" };
}

/** Fail-closed comparison of an extracted signer against the operator pin.
 * A synthetic fixture may exercise this function in tests; that is not a
 * Windows WinVerifyTrust result and must not be treated as product ready.
 */
export function matchPublisherPin({
  platform = process.platform,
  policy = {},
  authenticode = { ok: false, status: "unavailable" },
  signer = null,
} = {}) {
  if (policy.configured !== true) {
    return { verified: false, failClosed: true, status: "unconfigured", reason: policy.reason || "publisher pin not configured" };
  }
  if (platform !== "win32") {
    return { verified: false, failClosed: true, status: "unsupported-platform", reason: "Authenticode signer match is Windows-only; this host cannot verify a signature" };
  }
  if (!authenticode || authenticode.ok !== true) {
    const status = authenticode?.status || (authenticode?.unavailable ? "unavailable" : "untrusted");
    return { verified: false, failClosed: true, status, reason: authenticode?.reason || "Authenticode verification did not succeed on the hashed file" };
  }
  if (!signer || typeof signer !== "object") {
    return { verified: false, failClosed: true, status: "no-signer", reason: "no signer was extracted from the same verified file" };
  }
  const subject = typeof signer.subjectCommonName === "string" ? signer.subjectCommonName.trim() : "";
  const issuer = typeof signer.issuerCommonName === "string" ? signer.issuerCommonName.trim() : "";
  const thumb = typeof signer.sha256Thumbprint === "string" ? signer.sha256Thumbprint.trim().toLowerCase() : "";
  if (policy.sha256Thumbprint) {
    if (!/^[0-9a-f]{64}$/.test(thumb) || thumb !== policy.sha256Thumbprint) {
      return { verified: false, failClosed: true, status: "mismatch", reason: "signer SHA-256 thumbprint does not match the operator pin" };
    }
  }
  if (policy.subjectCommonName) {
    if (!subject || subject !== policy.subjectCommonName) {
      return { verified: false, failClosed: true, status: "mismatch", reason: "signer subject CN does not match the operator pin" };
    }
  }
  if (policy.issuerCommonName) {
    if (!issuer || issuer !== policy.issuerCommonName) {
      return { verified: false, failClosed: true, status: "mismatch", reason: "signer issuer CN does not match the operator pin" };
    }
  }
  return { verified: true, failClosed: false, status: "matched", reason: "signer extracted from the verified file matches the operator pin" };
}

/** Product evaluation: never sets verified on a non-Windows host, and never
 * invents a signer. Callers may inject a Windows authenticode/signer only from
 * a real extract of the already-hashed file.
 */
export function evaluatePublisherPin({ config = {}, platform = process.platform, authenticode = null, signer = null } = {}) {
  const policy = describePublisherPinPolicy(config);
  const match = matchPublisherPin({
    platform,
    policy,
    authenticode: authenticode || { ok: false, status: platform === "win32" ? "not-run" : "unavailable", reason: platform === "win32" ? "WinVerifyTrust has not been run" : "unsupported platform" },
    signer,
  });
  return { policy, ...match, verified: match.verified === true };
}



export function buildWintunStartupPlan({
  config = {},
  platform = process.platform,
  here = "",
  searchDirs = [],
  assess = null,
  prerequisites = null,
  policy = null,
  helperDir = "",
} = {}) {
  const kind = windowsMethodForwardKind(config.windows?.method);
  const pol = policy || wintunExecutePolicy(config);
  const report = assess || assessWintunLoad({ platform, searchDirs: searchDirs.length ? searchDirs : [here], files: {} });
  const prereq = prerequisites || wintunPrerequisitesFromAssess(report, { config, platform });
  const ready = wintunReady(prereq);
  const routePlan = planWintunRoutes({
    adapterName: config.windows?.adapterName || "lexis",
    adapterAddr: config.windows?.adapterAddr || "10.7.0.2",
    gateway: config.windows?.gateway || "10.7.0.1",
    ifIndex: config.windows?.ifIndex || 0,
    peerAddrs: (config.peers || []).map((p) => String(p.endpoint || "").replace(/:.*$/, "")).filter((h) => IPV4.test(h)),
    originalGateway: config.windows?.originalGateway || "",
    originalIfIndex: config.windows?.originalIfIndex || 0,
  });
  const steps = routeStepsFromPlan(routePlan);
  const helperPath = join(helperDir || here || ".", HELPER_BASENAME);
  const canNative = pol.allowNative === true && pol.allowCreateAdapter === true && ready && platform === "win32";
  const canRoute = canNative && pol.allowRouteApply === true;
  let argv = [];
  let argvError = "";
  try {
    argv = helperArgv({
      dllPath: report.dllPath || "",
      arch: report.arch || "amd64",
      adapterName: routePlan.adapterName,
      bridge: "127.0.0.1:17891",
      allowNative: canNative,
      allowCreateAdapter: canNative,
      requireAuthenticode: pol.requireAuthenticode,
    });
  } catch (err) {
    argvError = err.message || String(err);
  }
  const reasons = [];
  if (kind.kind !== "wintun") reasons.push(kind.message || invalidWindowsMethodMessage(config.windows?.method));
  if (!prereq.filesVerified || !prereq.officialPin) reasons.push("缺少与官方 pin 一致的绝对路径 wintun.dll");
  if (!prereq.absoluteDllPath && report.dllPath) reasons.push("DLL 路径不是绝对路径");
  if (prereq.authenticodePublisherPin !== true) {
    reasons.push("Authenticode 发行者固定名未在已验证文件上匹配（未配置/不匹配/不可信/非 Windows 均 fail-closed，不编造 CN），拒绝 ready");
  }
  if (pol.allowNative !== true || pol.allowCreateAdapter !== true) reasons.push("CreateAdapter/native 默认关闭，需显式 windows.allowNative 与 allowCreateAdapter");
  if (pol.allowRouteApply !== true) reasons.push("路由接管执行默认关闭，需显式 windows.allowRouteApply");
  if (platform !== "win32") reasons.push(`当前平台是 ${platform}，不会在本机执行 LoadLibrary、CreateAdapter 或改路由`);
  const execute = canNative;
  return {
    kind: kind.kind,
    ready,
    execute,
    canNative,
    canRoute,
    policy: pol,
    prerequisites: prereq,
    report,
    helperPath,
    argv,
    argvError,
    routePlan,
    steps,
    reasons,
    sequence: ["verify-pin-path", "authenticode-publisher-pin", "spawn-helper-lifecycle", "wait-helper-ready", "route-take", "pump-ipc", "on-fail-or-exit-restore", "cleanup-only-journaled"],
    pidAttribution: WINTUN_STATUS.pidAttribution,
    runtimeEvidence: "none",
  };
}

export function describeWintunStartup(plan) {
  const why = (plan.reasons || []).join("；") || "未就绪";
  if (plan.execute) {
    return {
      allow: true,
      pretendReady: false,
      message: `windows.method=wintun 显式启用路径已接线并将按计划执行（仍不伪造 PID，不声称此前已在真机测过）。`,
    };
  }
  return {
    allow: false,
    pretendReady: false,
    message: `系统接管未启动（windows.method=wintun）：${why}。helper 生命周期与路由 take/restore 执行器已接到产品启动计划，但默认关闭且缺少必要条件时不会执行。PID 归属是 NOT_IMPLEMENTED，包不是 PID。`,
  };
}

export async function runWintunStartup(plan, { runner, journal = createWintunJournal() } = {}) {
  if (!plan || plan.kind !== "wintun") {
    return { started: false, refused: true, reason: "not a wintun plan", journal };
  }
  if (!plan.execute) {
    return { started: false, refused: true, reason: describeWintunStartup(plan).message, journal, plan };
  }
  if (!runner) throw new Error("runner is required for execute");
  if (!plan.canNative) {
    return { started: false, refused: true, reason: "routes and native helper require the same ready helper lifecycle; canRoute is false without canNative", journal, plan };
  }
  const spawned = await runner.spawnHelper(plan.helperPath, plan.argv);
  if (!spawned?.ok) {
    await runWintunCleanup(journal, { runner, reason: "helper-spawn-failed" });
    return { started: false, refused: true, reason: spawned?.reason || "helper spawn failed", journal };
  }
  journal.helper = spawned;
  const life = attachHelperLifecycle(spawned, {
    onGone: (info) => {
      journal.helperGone = true;
      journal.helperGoneReason = info.reason;
      if (journal.started && !journal.cleaned && !journal.cleanupInFlight) {
        void runWintunCleanup(journal, { runner, reason: info.reason || "helper-exit-after-ready" });
      }
    },
  });
  journal.lifecycle = life;
  const ready = await life.waitReady();
  journal.helperReady = ready.ok === true;
  if (!ready.ok || life.state.gone) {
    await runWintunCleanup(journal, { runner, reason: ready.reason || life.state.reason || "helper-not-ready" });
    return { started: false, refused: true, reason: ready.reason || life.state.reason || "helper session/bridge not ready", journal };
  }
  if (plan.canRoute) {
    for (const step of plan.steps.take) {
      if (life.state.gone || journal.helperGone) {
        await runWintunCleanup(journal, { runner, reason: "helper-exit-during-take" });
        return { started: false, refused: true, reason: life.state.reason || "helper exited during route take", journal };
      }
      const got = await runner.exec(step.exe, step.argv, step.id);
      /* A successful side effect must enter the same rollback journal before
       * any gone/error/cleanup decision, including when the helper died during
       * exec or in the gap after exec returned ok. */
      if (got?.ok) journal.taken.push(step);
      if (life.state.gone || journal.helperGone) {
        await runWintunCleanup(journal, { runner, reason: "helper-exit-during-take" });
        return { started: false, refused: true, reason: life.state.reason || "helper exited during route take", journal };
      }
      if (!got?.ok) {
        await runWintunCleanup(journal, { runner, reason: `route-take-failed:${step.id}` });
        return { started: false, refused: true, reason: got?.reason || `route take failed at ${step.id}`, journal };
      }
    }
  }
  if (life.state.gone || journal.helperGone) {
    await runWintunCleanup(journal, { runner, reason: "helper-exit-after-ready" });
    return { started: false, refused: true, reason: life.state.reason || "helper exited after ready", journal };
  }
  journal.started = true;
  return { started: true, refused: false, journal, helperReady: true, whenHelperGone: life.whenGone(), lifecycle: life };
}

/** Restore only steps this journal recorded, in reverse, then stop the helper this session spawned. */
export async function runWintunCleanup(journal, { runner, reason = "cleanup" } = {}) {
  const restored = [];
  if (!journal) return { restored, reason, helperStopped: false, complete: true };
  if (journal.cleanupInFlight) return journal.cleanupInFlight;
  if (journal.cleaned && !(journal.taken || []).length && !journal.helper) {
    return { restored: [], failedRestores: journal.failedRestores || [], reason, helperStopped: false, complete: true, idempotent: true };
  }
  journal.cleanupInFlight = (async () => {
  const taken = [...(journal.taken || [])].reverse();
  const failedRestores = [];
  const stillTaken = [];
  for (const step of taken) {
    const undo = step.exe === "route" && step.argv[0] === "add"
      ? { exe: "route", argv: ["delete", ...step.argv.slice(1)] }
      : step.id === "set-address"
        ? { exe: "netsh", argv: ["interface", "ipv4", "delete", "address", step.argv.find((a) => a.startsWith("name=")), step.argv.find((a) => a.startsWith("addr="))].filter(Boolean) }
        : null;
    if (!undo) continue;
    assertWhitelistedExec(undo.exe, undo.argv);
    const got = runner ? await runner.exec(undo.exe, undo.argv, `undo:${step.id}`) : { ok: false, reason: "no runner" };
    if (got?.ok) {
      restored.push(undo);
      journal.restored = journal.restored || [];
      journal.restored.push(undo);
    } else {
      failedRestores.push({ undo, result: got, step });
      stillTaken.push(step);
    }
  }
  journal.taken = stillTaken;
  journal.failedRestores = [...(journal.failedRestores || []), ...failedRestores];
  let helperStopped = false;
  if (journal.helper && runner?.stopHelper) {
    await runner.stopHelper(journal.helper);
    helperStopped = true;
    journal.helper = null;
    journal.helperReady = false;
  }
  journal.started = false;
  journal.helperReady = false;
  journal.cleaned = true;
  const result = { restored, failedRestores, reason, helperStopped, complete: failedRestores.length === 0 };
  journal.cleanupInFlight = null;
  journal.lifecycle?.detach?.();
  return result;
  })();
  return journal.cleanupInFlight;
}

export function failClosedDisposition(packet, context) {
  return classifyWintunPacket(packet, context);
}

export function defaultWintunMatrix() {
  return {
    officialApiTable: { callable: "yes", productWired: "yes", runtimeEvidence: "linux-unit" },
    pathAndHashVerify: { callable: "yes", productWired: "yes", runtimeEvidence: "linux-unit" },
    loadFileIdentity: { callable: "yes", productWired: "yes-default-off", runtimeEvidence: "not-run" },
    officialLifecycleHelper: { callable: "yes", productWired: "yes-default-off", runtimeEvidence: "host-test-not-wintun-sys" },
    createAdapterRunner: { callable: "yes-default-off", productWired: "yes-default-off", runtimeEvidence: "not-run" },
    routeTakeRestoreRunner: { callable: "yes-default-off", productWired: "yes-default-off", runtimeEvidence: "mock-only" },
    processIpcBridge: { callable: "yes", productWired: "yes", runtimeEvidence: "host-test-not-wintun-sys" },
    exitFailureUninstallCleanup: { callable: "yes", productWired: "yes", runtimeEvidence: "mock-only" },
    authenticodeWinVerifyTrust: { callable: "yes", productWired: "yes-default-off", runtimeEvidence: "not-run" },
    authenticodePublisherPin: { callable: "yes", productWired: "yes-fail-closed", runtimeEvidence: "host-test-match-windows-extract-not-run" },
    pidAttribution: { callable: "yes", productWired: "yes-fail-closed", runtimeEvidence: "host-test-contract-windows-lookup-not-run" },
    helperLifecycleAfterReady: { callable: "yes", productWired: "yes", runtimeEvidence: "host-test-not-wintun-sys" },
    fairBridgePump: { callable: "yes", productWired: "yes", runtimeEvidence: "host-test-not-wintun-sys" },
    wintunSysSession: { callable: "yes-default-off", productWired: "yes-default-off", runtimeEvidence: "not-run" },
    adminPrivilegeEvidence: { callable: "n/a", productWired: "n/a", runtimeEvidence: "not-run" },
    recoveryEvidence: { callable: "yes", productWired: "yes", runtimeEvidence: "mock-only-not-real-machine" },
  };
}
