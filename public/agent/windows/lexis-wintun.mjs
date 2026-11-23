/** Wintun userspace adapter: packet pipeline, license pin, and load feasibility.
 * This module does not install or load a kernel driver. A packet is not a PID.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseIpv4, parseTcp, parseUdp } from "../lexis-tun.mjs";

export const WINTUN_PIN = {
  version: "0.14.1",
  officialSite: "https://www.wintun.net/",
  url: "https://www.wintun.net/builds/wintun-0.14.1.zip",
  zipSha256: "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
  sourceGit: "https://git.zx2c4.com/wintun",
  sourceLicense: "GPL-2.0",
  headerSpdx: "GPL-2.0 OR MIT",
  redistributableLicense: "Prebuilt Binaries License (official zip from wintun.net only; use only via the permitted wintun.h API; do not modify or redistribute the DLL alone)",
  header: "wintun/include/wintun.h",
  headerSha256: "510a5984fbf73efd21a61ada60edfe05e1a38a77c8c47f6d62e0ab1cdbdd460f",
  licenseSha256: "183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2",
  dllSha256: {
    amd64: "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    arm64: "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
    arm: "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9",
    x86: "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
  },
  verifiedAt: "2026-11-15 17:16:00 CST",
  verification: "Fetched https://www.wintun.net/ and the official zip; published SHA2-256 in the HTML matched sha256sum of the downloaded bytes; header and license copies in this tree match the extract.",
  includesDriver: false,
  installsDriver: false,
};

export const WINTUN_API_NAMES = Object.freeze([
  "WintunCreateAdapter",
  "WintunOpenAdapter",
  "WintunCloseAdapter",
  "WintunDeleteDriver",
  "WintunGetAdapterLUID",
  "WintunGetRunningDriverVersion",
  "WintunSetLogger",
  "WintunStartSession",
  "WintunEndSession",
  "WintunGetReadWaitEvent",
  "WintunReceivePacket",
  "WintunReleaseReceivePacket",
  "WintunAllocateSendPacket",
  "WintunSendPacket",
]);

export const WINTUN_STATUS = Object.freeze({
  officialApiTable: "IMPLEMENTED",
  pathAndHashVerify: "IMPLEMENTED",
  absoluteDllPath: "IMPLEMENTED",
  loadFileIdentity: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  windowsLoadLibraryBind: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  authenticodeWinVerifyTrust: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  authenticodePublisherPin: "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN",
  engineBridge: "IMPLEMENTED",
  packetClassify: "IMPLEMENTED",
  sessionLifecycleOrchestrator: "IMPLEMENTED",
  officialCreateOpenSessionIo: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  ipcProcessBridge: "IMPLEMENTED",
  routePlanRestore: "IMPLEMENTED",
  adapterCreateExecution: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  routeRewriteExecution: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  systemTakeover: "CALLABLE_DEFAULT_OFF_NOT_RUN",
  pidAttribution: "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN",
  wintunSysSessionEvidence: "NOT_RUN",
  adminPrivilegeEvidence: "NOT_RUN",
  recoveryEvidence: "MOCK_ONLY",
  stagingAclHandleContract: "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN",
  continuousBridgeIpc: "CALLABLE_HOST_TEST_NOT_WINTUN_SYS",
  helperLifecycleAfterReady: "HOST_TEST_NOT_WINTUN_SYS",
  fairBridgePump: "HOST_TEST_NOT_WINTUN_SYS",
});

/** Classify a configured windows.method for every Windows startup path.
 * Unknown/invalid values never fall back to portproxy.
 */
export function windowsMethodForwardKind(method) {
  if (method === "wintun") {
    return { kind: "wintun", execApply: false, fallbackToPortproxy: false };
  }
  if (method === "portproxy") {
    return { kind: "portproxy", execApply: true, fallbackToPortproxy: false };
  }
  if (method === "windivert") {
    return { kind: "windivert", execApply: true, fallbackToPortproxy: false };
  }
  const message = invalidWindowsMethodMessage(method);
  return {
    kind: "refuse",
    execApply: false,
    fallbackToPortproxy: false,
    message,
    script: refuseInvalidWindowsMethodScript(message),
  };
}

export function invalidWindowsMethodMessage(method) {
  const shown = method == null || method === "" ? "(empty)" : String(method);
  return `系统接管已拒绝启动（windows.method 无法识别：${shown}）：不会回退到 portproxy 伪装成已配置的入口。请写成 wintun、portproxy 或 windivert。`;
}

export function refuseInvalidWindowsMethodScript(message) {
  const text = message || invalidWindowsMethodMessage("invalid");
  return `$ErrorActionPreference = "Stop"
# Unknown windows.method. Do not add a loopback fixed-port relay, start WinDivert, or change routes.
Write-Output "${text.replace('"', "'")}"
exit 0
`;
}

function ip4(ip) {
  const parts = String(ip).split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts.reduce((acc, part) => ((acc << 8) | part) >>> 0, 0);
}

function inCidr(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split("/");
  const addr = ip4(ip);
  const net = ip4(base);
  if (addr == null || net == null) return false;
  const bits = bitsRaw === undefined || bitsRaw === "" ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (net & mask) === (addr & mask);
}

function isLoopback(ip) {
  return inCidr(ip, "127.0.0.0/8");
}

function listed(ip, addrs) {
  return (addrs || []).some((item) => String(item) === String(ip) || inCidr(ip, String(item).includes("/") ? item : `${item}/32`));
}

function kindOf(proto, dport) {
  if (proto === "udp" && dport === 53) return "dns-udp";
  if (proto === "tcp" && dport === 53) return "dns-tcp";
  return proto;
}

function emptyResult(overrides) {
  return {
    ok: false,
    proto: "invalid",
    kind: "other",
    originalDest: null,
    originalSrc: null,
    disposition: "drop-unsupported",
    action: null,
    onLinkDown: "n/a",
    failClosed: false,
    processIdentity: "absent",
    reason: "",
    ...overrides,
  };
}

/** Classify one IPv4 packet. Never treats the packet or packetMeta.pid as a process identity. */
export function classifyWintunPacket(packet, context = {}) {
  const buf = Buffer.from(packet || []);
  const version = buf.length ? buf[0] >> 4 : 0;
  if (version === 6) {
    return emptyResult({ proto: "ipv6", reason: "这一批不扩大 IPv6 设计范围，IPv6 包拒绝捕获" });
  }
  const ip = parseIpv4(buf);
  if (!ip) return emptyResult({ proto: version === 4 ? "ipv4" : "invalid", reason: "不是完整的 IPv4 包" });

  let proto = "other";
  let ports = null;
  if (ip.proto === 6) {
    proto = "tcp";
    ports = parseTcp(ip.payload);
  } else if (ip.proto === 17) {
    proto = "udp";
    ports = parseUdp(ip.payload);
  }
  if (!ports) {
    return emptyResult({ proto, reason: "只处理 IPv4 TCP/UDP（含 53），其它协议拒绝捕获" });
  }

  const originalSrc = { host: ip.src, port: ports.sport };
  const originalDest = { host: ip.dst, port: ports.dport };
  const kind = kindOf(proto, ports.dport);
  const base = {
    ok: true,
    proto,
    kind,
    originalDest,
    originalSrc,
    processIdentity: "absent",
    failClosed: false,
    onLinkDown: "n/a",
  };

  if (isLoopback(originalDest.host)) {
    return { ...base, disposition: "bypass-loopback", action: "bypass", onLinkDown: "keep-bypass", reason: "回环旁路" };
  }
  if (listed(originalDest.host, context.peerAddrs)) {
    return { ...base, disposition: "bypass-peer", action: "bypass", onLinkDown: "keep-bypass", reason: "对端外层旁路" };
  }
  if (listed(originalDest.host, context.selfAddrs) || listed(originalDest.host, context.adapterAddrs)) {
    return { ...base, disposition: "bypass-self", action: "bypass", onLinkDown: "keep-bypass", reason: "自身旁路" };
  }

  const query = { dest: originalDest, src: originalSrc, proto, kind, host: originalDest.host, ip: originalDest.host, port: originalDest.port, network: proto };
  // Intentionally ignore packetMeta.pid / packetMeta.process: a Wintun packet is not a PID.
  const decision = typeof context.decide === "function" ? context.decide(query) : { action: "proxy", reason: "默认" };
  const action = decision?.action || "proxy";
  const reason = decision?.reason || "默认";
  const linkUp = context.linkUp !== false;

  if (action === "reject") {
    return { ...base, disposition: "reject", action, onLinkDown: "keep-reject", reason };
  }
  if (action === "bypass") {
    return { ...base, disposition: "bypass-policy", action, onLinkDown: "keep-bypass", reason };
  }
  if (action === "direct") {
    return { ...base, disposition: "capture", action, onLinkDown: "keep-direct", failClosed: false, reason };
  }
  if (!linkUp) {
    return {
      ...base,
      disposition: "fail-close",
      action: "proxy",
      onLinkDown: "fail-close",
      failClosed: true,
      reason: `${reason}；代理断链 fail-close，不回落 direct`,
    };
  }
  return { ...base, disposition: "capture", action: "proxy", onLinkDown: "fail-close", reason };
}

function flowKey(result) {
  if (!result?.originalDest || !result?.originalSrc) return "";
  return `${result.proto}|${result.originalSrc.host}:${result.originalSrc.port}|${result.originalDest.host}:${result.originalDest.port}`;
}

/** In-memory L3 adapter for tests and build-time simulation. It never opens a real Wintun session. */
export function createSimulatedWintunAdapter({ name = "lexis", context = {} } = {}) {
  const captured = new Map();
  const adapter = {
    name,
    state: "idle",
    lastReason: "",
    start() {
      if (adapter.state === "restored" || adapter.state === "idle") {
        adapter.state = "ready";
        adapter.lastReason = "";
      }
      return adapter.state;
    },
    push(packet) {
      if (adapter.state !== "ready") {
        return emptyResult({ disposition: "refuse", reason: "适配已停用或尚未启动，拒绝捕获" });
      }
      const got = classifyWintunPacket(packet, context);
      if (got.ok && got.disposition === "capture") captured.set(flowKey(got), got);
      return got;
    },
    outstanding() {
      return captured.size;
    },
    fail(reason) {
      captured.clear();
      adapter.state = "restored";
      adapter.lastReason = reason || "failed";
      return adapter.state;
    },
    stop() {
      captured.clear();
      adapter.state = "restored";
      if (!adapter.lastReason) adapter.lastReason = "stopped";
      return adapter.state;
    },
  };
  return adapter;
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function findWintunDll(searchDirs) {
  for (const dir of searchDirs || []) {
    const path = join(dir, "wintun.dll");
    if (existsSync(path)) return path;
  }
  return "";
}

function zipProvenanceOk(dir) {
  const sidecar = join(dir, "wintun-official-zip.sha256");
  if (!existsSync(sidecar)) return false;
  const text = readFileSync(sidecar, "utf8").trim().toLowerCase().replace(/[^0-9a-f]/g, "");
  return text === WINTUN_PIN.zipSha256;
}

function pinForArch(arch) {
  const key = String(arch || "amd64").toLowerCase();
  if (key === "amd64" || key === "x86_64" || key === "x64") return WINTUN_PIN.dllSha256.amd64;
  if (key === "arm64" || key === "aarch64") return WINTUN_PIN.dllSha256.arm64;
  if (key === "arm" || key === "arm32") return WINTUN_PIN.dllSha256.arm;
  if (key === "x86" || key === "i386") return WINTUN_PIN.dllSha256.x86;
  return "";
}

/** Assess official files and implementation status. Default path never LoadLibrary or CreateAdapter. */
export function assessWintunLoad({ platform = "unknown", searchDirs = [], arch = "amd64", isAdmin = false, files = null } = {}) {
  const reasons = [];
  const dllPath = files?.dll || findWintunDll(searchDirs);
  let filesVerified = false;
  const want = pinForArch(arch);
  if (!want) reasons.push(`unknown arch ${arch}`);
  if (!dllPath) {
    reasons.push("没有找到来自 wintun.net 官方 zip 的 wintun.dll；本仓库不附带驱动");
  } else {
    let hash = "";
    try {
      hash = sha256File(dllPath);
    } catch {
      hash = "";
    }
    const sidecar = zipProvenanceOk(join(dllPath, ".."));
    if (want && hash === want) {
      filesVerified = true;
      reasons.push(`DLL SHA-256 与官方 ${arch} pin ${want} 一致${sidecar ? "（zip 来源记录也在）" : ""}`);
    } else {
      reasons.push(`找到的 wintun.dll 来源未核验（哈希 ${hash || "不可读"} 不是官方 ${arch} ${want || "?"}），拒绝当作官方文件`);
    }
  }
  if (platform !== "win32") reasons.push(`当前平台是 ${platform}，LoadLibrary 绑定是 Windows 目标构建路径，本机不执行`);
  reasons.push("默认路径不调用 LoadLibrary、WintunCreateAdapter 或改路由；执行器已接线但默认关闭，且 Authenticode 发行者固定名未实现，ready 为 false");
  return {
    method: "wintun",
    platform,
    arch: arch || "amd64",
    canSimulate: true,
    canBuildUserspace: true,
    nativeBindImplemented: true,
    nativeLoaded: false,
    canLoadDriver: false,
    filesVerified,
    ready: false,
    wouldInstall: false,
    status: { ...WINTUN_STATUS },
    pin: WINTUN_PIN,
    reasons,
    dllPath: dllPath || "",
    isAdmin: Boolean(isAdmin),
  };
}

export function wintunTakeoverDecision(report) {
  const why = (report?.reasons || []).join("；") || "系统接管执行未实现";
  return {
    allow: false,
    pretendReady: false,
    message: `系统接管未启动（windows.method=wintun）：${why}。CreateAdapter 与路由 take/restore 执行器已接到产品启动计划，但默认关闭且缺必要条件时不执行，不会假装已经全局接管。PID 归属是 NOT_IMPLEMENTED，包不是 PID。Authenticode 发行者固定名是 NOT_IMPLEMENTED。真机 sys 会话/管理员权限/恢复没有运行证据（NOT_RUN/MOCK_ONLY），不是把证据列成未实现。`,
  };
}

function peerHosts(config) {
  const out = [];
  for (const peer of config.peers || []) {
    const text = String(peer.endpoint || "").trim();
    const host = (text.match(/^\[([^\]]+)\]:\d+$/) || text.match(/^([^:\s]+):\d+$/) || [])[1] || "";
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) out.push(host);
  }
  return [...new Set(out)];
}

/** PowerShell that records the Wintun plan and refuses to change traffic without official files. */
export function wintunForwardScript(config = {}, { socks = 1080, port = 0 } = {}) {
  const gateway = String(config.windows?.gateway || "10.7.0.1").replace(/[^0-9a-fA-F:.]/g, "") || "10.7.0.1";
  const peers = peerHosts(config);
  const peerList = peers.map((host) => `"${host}"`).join(", ");
  const body = `$ErrorActionPreference = "Stop"
$port = ${Number(socks) || 1080}
$proxy = ${Number(port) || 0}
$gateway = "${gateway}"
$pin = "${WINTUN_PIN.zipSha256}"
$official = "${WINTUN_PIN.url}"
$gates = @(${peerList})
# Wintun is the global capture path. Do not add a loopback fixed-port relay or start WinDivert.
# It must not install or load a driver. Loopback, this process, and peer addresses stay bypassed.
Write-Output "Wintun 系统接管可行性检查（官方 $official ，zip SHA-256 $pin）"
Write-Output "对端旁路：$($gates -join ', ')"
Write-Output "回环 127.0.0.0/8 与网关 $gateway 旁路；TCP/UDP/53 走同一管道，原始目的地址取自 IP 头。"
Write-Output "显式 direct 在代理断链时保持直连，不被 fail-close 覆盖。"
if (-not (Test-Path (Join-Path $PSScriptRoot "wintun-official-zip.sha256"))) {
  Write-Output "系统接管已拒绝：缺少与官方 zip SHA-256 一致的来源记录。没有改系统路由，也没有加载 wintun.dll。"
  exit 0
}
$got = (Get-Content (Join-Path $PSScriptRoot "wintun-official-zip.sha256") -Raw).Trim().ToLower()
if ($got -ne $pin) {
  Write-Output "系统接管已拒绝：来源记录未核验，不是官方 $pin。"
  exit 0
}
if (-not (Test-Path (Join-Path $PSScriptRoot "wintun.dll"))) {
  Write-Output "系统接管已拒绝：没有官方 wintun.dll。安装包不含驱动，本次不下载、不安装、不加载。"
  exit 0
}
Write-Output "系统接管未启动：产品启动已接线 helper 生命周期与路由执行器，但本脚本不启用 --allow-native/--create-adapter，也不改路由。缺官方 pin/绝对路径/发行者固定名时 ready 为 false。PID 归属是 NOT_IMPLEMENTED。"
`;
  return { file: "apply-forward.ps1", body };
}

export const WINTUN_UNTESTED = Object.freeze([]);
