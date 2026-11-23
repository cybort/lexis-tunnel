/** Platform-independent identity / policy contract for PR-005 first batch.
 *
 * This is a host-testable contract and entry wiring helper. It is not a
 * device, administrator, or system-takeover implementation.
 *
 * A packet is not a PID. Claimed packetMeta.pid is ignored. Same-UID
 * multi-package, permission, and race conditions are unknown — they are
 * never guessed into a match. Shared-resolver DNS queries use a single
 * conservative path; per-query attribution remains blocked and is not
 * full PR-005 acceptance.
 */
export const IDENTITY_STATUS = Object.freeze({
  matched: "matched",
  absent: "absent",
  unknown: "unknown",
  ambiguous: "ambiguous",
  raced: "raced",
  permission: "permission",
  unsupported: "unsupported",
  incomplete: "incomplete",
  notRun: "not-run",
  sharedResolver: "shared-resolver",
});

export const ATTRIBUTION_ACTIONS = Object.freeze(["proxy", "direct", "reject", "bypass"]);

const DEFAULT_PROCESS = "proxy";

export function ignoredPacketMetaPid(packetMeta) {
  // Always discarded. Callers must not treat a returned value as identity.
  void packetMeta?.pid;
  return null;
}

export function emptyIdentity(status, reason, extras = {}) {
  return {
    status,
    process: null,
    package: null,
    pid: null,
    uid: null,
    source: extras.source || "none",
    reason: reason || status,
    diagnoses: extras.diagnoses || [],
  };
}

export function matchedIdentity({ process = null, packageName = null, pid = null, uid = null, source, reason }) {
  const hasProcess = typeof process === "string" && process.trim() !== "";
  const hasPackage = typeof packageName === "string" && packageName.trim() !== "";
  if (!hasProcess && !hasPackage) {
    return emptyIdentity(IDENTITY_STATUS.incomplete, "matched identity requires a unique process or package", { source });
  }
  return {
    status: IDENTITY_STATUS.matched,
    process: hasProcess ? process.trim() : null,
    package: hasPackage ? packageName.trim() : null,
    pid: Number.isInteger(pid) && pid > 0 ? pid : null,
    uid: Number.isInteger(uid) ? uid : null,
    source: source || "injected-test",
    reason: reason || "unique identity from provider",
    diagnoses: [],
  };
}

function processHits(actual, want) {
  if (!want) return false;
  const bare = String(actual || "").toLowerCase().replace(/\.exe$/, "");
  const wantBare = String(want).toLowerCase().replace(/\.exe$/, "");
  return bare === wantBare || bare.includes(wantBare);
}

export function isSharedDnsQuery(query = {}) {
  const network = String(query.network || "").toLowerCase();
  const port = Number(query.port);
  if (network === "dns") return true;
  if ((network === "udp" || network === "") && port === 53) return true;
  return false;
}

function packageRulesOf(config = {}) {
  const android = config.android || {};
  const rows = android.packages || android.packageRules || config.packageRules || [];
  return Array.isArray(rows) ? rows : [];
}

/**
 * Apply processDefault and rules, using identity only when uniquely matched.
 * Shared DNS queries do not use per-app identity. Non-identity host/IP/port
 * rules still apply. diagnoseAbsent (default true) records attribution
 * absence without changing the action.
 */
export function applyPolicy(config = {}, query = {}, identity = null, helpers = {}) {
  const ident = identity && identity.status ? identity : emptyIdentity(IDENTITY_STATUS.absent, "no identity provided");
  const diagnoseAbsent = config.identity?.diagnoseAbsent !== false;
  const processDefault = ATTRIBUTION_ACTIONS.includes(config.processDefault) ? config.processDefault : DEFAULT_PROCESS;
  const diagnoses = [];
  if (ident.status !== IDENTITY_STATUS.matched) {
    if (diagnoseAbsent) {
      diagnoses.push({
        kind: "attribution-absent",
        status: ident.status,
        reason: ident.reason || ident.status,
      });
    }
  }

  const sharedDns = isSharedDnsQuery(query);
  if (sharedDns) {
    diagnoses.push({
      kind: "query-attribution-blocked",
      status: IDENTITY_STATUS.sharedResolver,
      reason: "shared-resolver DNS queries use a conservative unified path; per-query app attribution remains blocked and is not PR-005 full acceptance",
    });
  }

  const canUseIdentity = ident.status === IDENTITY_STATUS.matched && !sharedDns;
  const processName = canUseIdentity && ident.process ? ident.process.toLowerCase() : "";
  const packageName = canUseIdentity && ident.package ? ident.package.toLowerCase() : "";

  if (canUseIdentity && packageName) {
    const hit = packageRulesOf(config).find((row) => String(row?.name || "").toLowerCase() === packageName);
    if (hit && ATTRIBUTION_ACTIONS.includes(hit.action)) {
      return finish({ action: hit.action, reason: `package ${hit.name}`, rule: hit }, ident, diagnoses, sharedDns, true);
    }
  }

  if (canUseIdentity && processName) {
    const named = (config.processes || []).find((item) => processHits(processName, item.name));
    if (named && ATTRIBUTION_ACTIONS.includes(named.action)) {
      return finish({ action: named.action, reason: `程序 ${named.name}`, rule: named }, ident, diagnoses, sharedDns, true);
    }
  }

  const host = String(query.host || "").toLowerCase().replace(/\.$/, "");
  const ip = query.ip || (helpers.isIp && helpers.isIp(host) ? host : "") || "";
  for (const rule of config.rules || []) {
    const value = String(rule.value || "").trim().toLowerCase();
    let hit = false;
    if (rule.type === "MATCH") hit = true;
    else if (rule.type === "DOMAIN") hit = host === value;
    else if (rule.type === "DOMAIN-SUFFIX") hit = host === value || host.endsWith(`.${value}`);
    else if (rule.type === "DOMAIN-KEYWORD") hit = value && host.includes(value);
    else if (rule.type === "PROCESS-NAME") hit = Boolean(processName && processHits(processName, rule.value));
    else if (rule.type === "PORT") hit = String(query.port || "") === String(rule.value || "").trim();
    else if (rule.type === "NETWORK") hit = String(query.network || "tcp").toLowerCase() === value;
    else if (rule.type === "IP-CIDR") {
      hit = Boolean(helpers.cidrContains && ip && helpers.cidrContains(String(rule.value || "").trim(), ip));
    } else if (rule.type === "GEOIP") {
      const book = helpers.geoip || {};
      hit = Boolean(ip && helpers.cidrContains && (book[value] || []).some((cidr) => helpers.cidrContains(cidr, ip)));
    } else if (rule.type === "GEOSITE") {
      const book = helpers.geosite || {};
      hit = Boolean(host && (book[value] || []).some((domain) => host === domain || host.endsWith(`.${domain}`)));
    } else {
      continue;
    }
    if (hit && ATTRIBUTION_ACTIONS.includes(rule.action)) {
      return finish({ action: rule.action, reason: `${rule.type} ${rule.value}`, rule }, ident, diagnoses, sharedDns, canUseIdentity);
    }
  }

  return finish(
    { action: processDefault, reason: "默认", rule: null },
    ident,
    diagnoses,
    sharedDns,
    canUseIdentity,
  );
}

function finish(decision, ident, diagnoses, sharedDns, usedIdentity) {
  return {
    action: decision.action,
    reason: decision.reason,
    rule: decision.rule,
    identity: ident,
    usedIdentity: Boolean(usedIdentity && ident.status === IDENTITY_STATUS.matched && !sharedDns),
    sharedDns,
    queryAttribution: sharedDns ? "blocked-shared-resolver" : (ident.status === IDENTITY_STATUS.matched ? "matched" : ident.status),
    diagnoses,
  };
}

/**
 * Run a provider, always discarding packetMeta.pid, then apply policy.
 * Provider failures or missing providers become absent/not-run, not a guess.
 */
export async function decideWithProvider(config, query, provider, flow = {}, packetMeta = null) {
  ignoredPacketMetaPid(packetMeta);
  let identity;
  if (!provider || typeof provider.attribute !== "function") {
    identity = emptyIdentity(IDENTITY_STATUS.absent, "no identity provider wired for this entry");
  } else {
    try {
      identity = await provider.attribute({ ...flow, query, packetMeta });
    } catch (err) {
      identity = emptyIdentity(IDENTITY_STATUS.unknown, `provider threw: ${err?.message || err}`);
    }
    if (!identity || !identity.status) {
      identity = emptyIdentity(IDENTITY_STATUS.unknown, "provider returned no status; refusing to guess");
    }
    if (identity.status === IDENTITY_STATUS.matched && !identity.process && !identity.package) {
      identity = emptyIdentity(IDENTITY_STATUS.incomplete, "provider claimed a match without a unique process or package");
    }
  }
  return applyPolicy(config, query, identity);
}

/** Test / host provider. Never invented from packetMeta.pid. */
export function createInjectedProvider(identitiesByKey) {
  const map = identitiesByKey || new Map();
  return {
    name: "injected-test",
    runtimeEvidence: "host-injected",
    attribute({ key, packetMeta } = {}) {
      ignoredPacketMetaPid(packetMeta);
      const got = map.get(key);
      if (!got) return emptyIdentity(IDENTITY_STATUS.absent, `no injected identity for ${key}`, { source: "injected-test" });
      return got;
    },
  };
}

/**
 * Linux /proc inode walk expressed as a provider with injectable IO.
 * Multiple inode or pid hits are ambiguous. Permission holes are permission,
 * not a first-match guess. This is not cgroup/UID proof and not a device test.
 */
export function normalizeIp(addr) {
  if (addr == null) return "";
  let a = String(addr).trim().toLowerCase();
  if (a.startsWith("[") && a.endsWith("]")) a = a.slice(1, -1);
  if (a.startsWith("::ffff:")) {
    const v4 = a.slice(7);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(v4)) return v4;
  }
  return a;
}

export function isLoopbackAddress(addr) {
  const a = normalizeIp(addr);
  if (!a) return false;
  if (a === "::1") return true;
  if (/^127\.\d+\.\d+\.\d+$/.test(a)) return true;
  return false;
}

export function provenLocalPeer(peerAddress, localAddresses = []) {
  if (isLoopbackAddress(peerAddress)) return true;
  const n = normalizeIp(peerAddress);
  if (!n) return false;
  return (localAddresses || []).some((item) => normalizeIp(item) === n);
}

export function formatProcIpv4(ip, port) {
  const parts = String(ip).split(".").map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error("bad ipv4");
  }
  const ipHex = Buffer.from([parts[3], parts[2], parts[1], parts[0]]).toString("hex").toUpperCase();
  const portHex = Number(port).toString(16).toUpperCase().padStart(4, "0");
  return `${ipHex}:${portHex}`;
}

export function parseProcIpPort(field) {
  const [ipHex, portHex] = String(field || "").split(":");
  const port = parseInt(portHex, 16);
  if (!ipHex || !Number.isInteger(port)) return null;
  let raw;
  try { raw = Buffer.from(ipHex, "hex"); } catch { return null; }
  if (raw.length === 4) {
    return { ip: `${raw[3]}.${raw[2]}.${raw[1]}.${raw[0]}`, port };
  }
  if (raw.length === 16) {
    const parts = [];
    for (let i = 0; i < 16; i += 4) {
      parts.push(raw[i + 3], raw[i + 2], raw[i + 1], raw[i]);
    }
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((parts[i] << 8) | parts[i + 1]).toString(16));
    }
    return { ip: groups.join(":"), port };
  }
  return null;
}

function isV4(addr) {
  return /^\d+\.\d+\.\d+\.\d+$/.test(normalizeIp(addr));
}

function sameIp(left, right) {
  const a = normalizeIp(left);
  const b = normalizeIp(right);
  if (!a || !b) return false;
  if (a === b) return true;
  if (isV4(a) && isV4(b)) return a === b;
  const ba = v6Bytes(a);
  const bb = v6Bytes(b);
  return Boolean(ba && bb && ba.equals(bb));
}

function v6Bytes(addr) {
  const a = normalizeIp(addr);
  if (!a || isV4(a)) return null;
  const sides = a.split("::");
  if (sides.length > 2) return null;
  const head = sides[0] ? sides[0].split(":") : [];
  const tail = sides.length === 2 && sides[1] ? sides[1].split(":") : [];
  if (sides.length === 1 && head.length !== 8) return null;
  const miss = 8 - head.length - tail.length;
  if (sides.length === 2 && miss < 0) return null;
  const groups = sides.length === 2 ? [...head, ...Array(miss).fill("0"), ...tail] : head;
  if (groups.length !== 8) return null;
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const n = parseInt(groups[i] || "0", 16);
    if (!Number.isInteger(n) || n < 0 || n > 0xffff) return null;
    buf.writeUInt16BE(n, i * 2);
  }
  return buf;
}

export function acceptedSocketFlow(socket = {}, extras = {}) {
  const peerAddress = String(socket.remoteAddress || extras.peerAddress || "").replace(/^::ffff:/i, "");
  const peerPort = Number(socket.remotePort ?? extras.peerPort);
  const listenAddress = String(socket.localAddress || extras.listenAddress || "").replace(/^::ffff:/i, "");
  const listenPort = Number(socket.localPort ?? extras.listenPort);
  return {
    peerAddress,
    peerPort,
    listenAddress,
    listenPort,
    tables: extras.tables || ["tcp", "tcp6"],
    packetMeta: extras.packetMeta || null,
    network: extras.network || "tcp",
    localAddresses: extras.localAddresses,
  };
}

function collectLinuxProc(flow, io) {
  const readTable = io.readTable || (() => { throw new Error("readTable missing"); });
  const listPids = io.listPids || (() => { throw new Error("listPids missing"); });
  const listFds = io.listFds || (() => []);
  const readlinkFd = io.readlinkFd || (() => "");
  const readComm = io.readComm || (() => "");
  const tables = io.tables || flow.tables || ["tcp", "tcp6"];
  const peerAddress = flow.peerAddress || flow.remoteAddress || "";
  const peerPort = Number(flow.peerPort ?? flow.remotePort);
  const listenAddress = flow.listenAddress || flow.localAddress || "";
  const listenPort = Number(flow.listenPort);
  const localAddresses = io.localAddresses || flow.localAddresses || [];
  const inodes = new Set();
  const saw = { permission: false, unstable: false, tableUnknown: false };
  for (const table of tables) {
    let text = "";
    try { text = readTable(table) || ""; } catch (err) {
      if (isPermission(err)) {
        return { identity: emptyIdentity(IDENTITY_STATUS.permission, "proc net table permission denied; refusing to guess", { source: "linux-proc" }) };
      }
      if (err?.code === "ENOENT") continue;
      return { identity: emptyIdentity(IDENTITY_STATUS.unknown, `proc net table ${table} failed: ${err?.message || err}; refusing to guess from a partial walk`, { source: "linux-proc" }) };
    }
    for (const line of String(text).split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 10) continue;
      const local = parseProcIpPort(parts[1]);
      const rem = parseProcIpPort(parts[2]);
      const state = String(parts[3] || "").toUpperCase();
      if (!local || !rem) continue;
      if (local.port !== peerPort || !sameIp(local.ip, peerAddress)) continue;
      const wildcard = !listenAddress || listenAddress === "0.0.0.0" || listenAddress === "::" || listenAddress === "*";
      if (wildcard) {
        if (rem.port !== listenPort) continue;
        if (!provenLocalPeer(rem.ip, localAddresses)) continue;
      } else if (rem.port !== listenPort || !sameIp(rem.ip, listenAddress)) {
        continue;
      }
      if (state !== "01") continue;
      const inode = parts[9];
      if (inode && inode !== "0") inodes.add(inode);
    }
  }
  if (inodes.size === 0) {
    return { identity: emptyIdentity(IDENTITY_STATUS.absent, "no established local socket matches this endpoint tuple; refusing to guess", { source: "linux-proc" }) };
  }
  if (inodes.size > 1) {
    return { identity: emptyIdentity(IDENTITY_STATUS.ambiguous, "multiple inodes match this endpoint tuple; refusing to guess", { source: "linux-proc" }) };
  }
  const inode = [...inodes][0];
  const matches = [];
  let list;
  try { list = listPids(); } catch (err) {
    if (isPermission(err)) {
      return { identity: emptyIdentity(IDENTITY_STATUS.permission, "proc pid list permission denied; refusing to guess", { source: "linux-proc" }) };
    }
    return { identity: emptyIdentity(IDENTITY_STATUS.unknown, `proc pid list failed: ${err?.message || err}`, { source: "linux-proc" }) };
  }
  for (const pid of list) {
    let fds;
    try { fds = listFds(pid) || []; } catch (err) {
      if (isPermission(err)) { saw.permission = true; continue; }
      if (isUnstable(err)) { saw.unstable = true; continue; }
      continue;
    }
    for (const fd of fds) {
      let target = "";
      try { target = readlinkFd(pid, fd) || ""; } catch (err) {
        if (isPermission(err)) { saw.permission = true; continue; }
        if (isUnstable(err)) { saw.unstable = true; continue; }
        continue;
      }
      if (target === `socket:[${inode}]`) {
        let comm = "";
        try { comm = String(readComm(pid) || "").trim(); } catch (err) {
          if (isPermission(err)) { saw.permission = true; continue; }
          if (isUnstable(err)) { saw.unstable = true; continue; }
          continue;
        }
        matches.push({ pid: String(pid), comm });
        break;
      }
    }
  }
  return { inode, matches, sawPermission: saw.permission, sawUnstable: saw.unstable };
}

function isUnstable(err) {
  const code = err?.code;
  return code === "ENOENT" || code === "ESRCH";
}

export function attributeLinuxProcInode(flow = {}, io = {}) {
  ignoredPacketMetaPid(flow.packetMeta);
  const peerAddress = flow.peerAddress || flow.remoteAddress || "";
  const peerPort = Number(flow.peerPort ?? flow.remotePort);
  const listenPort = Number(flow.listenPort);
  const localAddresses = io.localAddresses || flow.localAddresses || [];
  if (!Number.isInteger(peerPort) || peerPort <= 0 || peerPort > 65535 || !peerAddress) {
    return emptyIdentity(IDENTITY_STATUS.incomplete, "flow endpoint is incomplete; refusing to attribute by a bare port", { source: "linux-proc" });
  }
  if (!provenLocalPeer(peerAddress, localAddresses)) {
    return emptyIdentity(IDENTITY_STATUS.incomplete, "peer is not a proven local endpoint; refusing to treat a unique host port as this flow's app", { source: "linux-proc" });
  }
  if (!Number.isInteger(listenPort) || listenPort <= 0 || listenPort > 65535) {
    return emptyIdentity(IDENTITY_STATUS.incomplete, "listen/destination port is missing; refusing to bind a flow by peer port alone", { source: "linux-proc" });
  }
  let first;
  try { first = collectLinuxProc(flow, io); } catch (err) {
    if (isPermission(err)) {
      return emptyIdentity(IDENTITY_STATUS.permission, "proc net walk permission denied; refusing to guess", { source: "linux-proc" });
    }
    return emptyIdentity(IDENTITY_STATUS.unknown, `proc net walk failed: ${err?.message || err}`, { source: "linux-proc" });
  }
  if (first.identity) return first.identity;
  if (first.sawPermission) {
    return emptyIdentity(IDENTITY_STATUS.permission, "partial permission visibility; unique owner is not proven; refusing to guess", { source: "linux-proc" });
  }
  if (first.sawUnstable) {
    return emptyIdentity(IDENTITY_STATUS.raced, "proc/fd view vanished during sampling; refusing to guess", { source: "linux-proc" });
  }
  if (!first.matches || first.matches.length === 0) {
    return emptyIdentity(IDENTITY_STATUS.absent, "inode has no visible owner process; refusing to guess", { source: "linux-proc" });
  }
  const unique = new Set(first.matches.map((m) => m.comm || m.pid));
  if (unique.size > 1 || first.matches.length > 1) {
    return emptyIdentity(IDENTITY_STATUS.ambiguous, "multiple processes own this inode or endpoint; refusing to guess", { source: "linux-proc" });
  }
  const one = first.matches[0];
  if (!one.comm) {
    return emptyIdentity(IDENTITY_STATUS.incomplete, "owner pid found without a process name; refusing to guess", { source: "linux-proc" });
  }
  let second;
  try { second = collectLinuxProc(flow, io); } catch (err) {
    if (isPermission(err)) {
      return emptyIdentity(IDENTITY_STATUS.permission, "recheck permission denied; refusing to guess", { source: "linux-proc" });
    }
    return emptyIdentity(IDENTITY_STATUS.raced, `recheck failed: ${err?.message || err}; refusing to guess`, { source: "linux-proc" });
  }
  if (second.identity) {
    return emptyIdentity(IDENTITY_STATUS.raced, `recheck did not confirm the first sample (${second.identity.reason}); refusing to guess`, { source: "linux-proc" });
  }
  if (second.sawPermission) {
    return emptyIdentity(IDENTITY_STATUS.permission, "recheck had partial permission visibility; refusing to guess", { source: "linux-proc" });
  }
  if (second.sawUnstable || second.inode !== first.inode) {
    return emptyIdentity(IDENTITY_STATUS.raced, "inode or fd view changed between samples; refusing to guess", { source: "linux-proc" });
  }
  const two = second.matches || [];
  if (two.length !== 1 || two[0].pid !== one.pid || two[0].comm !== one.comm) {
    return emptyIdentity(IDENTITY_STATUS.raced, "process identity changed between samples; refusing to guess", { source: "linux-proc" });
  }
  const pidNum = /^\d+$/.test(one.pid) ? Number(one.pid) : null;
  return matchedIdentity({ process: one.comm, pid: pidNum, source: "linux-proc", reason: `unique established endpoint owner ${one.comm}` });
}

function isPermission(err) {
  const code = err?.code;
  return code === "EACCES" || code === "EPERM";
}

export function createLinuxProcProvider(io = {}) {
  return {
    name: "linux-proc",
    runtimeEvidence: "host-contract-with-injectable-io",
    attribute(flow) {
      return attributeLinuxProcInode(flow, io);
    },
  };
}

/** Windows owner-table provider: never runs GetExtendedTcpTable here. */
export function createWindowsOwnerTableProvider({ lookup = null, platform = process.platform } = {}) {
  return {
    name: "windows-owner-table",
    runtimeEvidence: platform === "win32" && lookup ? "callable-if-lookup-provided" : "not-run",
    attribute(flow) {
      ignoredPacketMetaPid(flow?.packetMeta);
      if (typeof lookup !== "function") {
        const status = platform === "win32" ? IDENTITY_STATUS.notRun : IDENTITY_STATUS.unsupported;
        const reason = platform === "win32"
          ? "Windows owner-PID table lookup has not been run; refusing to guess a PID"
          : "owner-PID table lookup is Windows-only; this host will not guess a PID";
        return emptyIdentity(status, reason, { source: "windows-owner-table" });
      }
      return lookup(flow);
    },
  };
}

/** Android UID/package provider: no getConnectionOwnerUid on this host. */
export function createAndroidUidProvider({ lookup = null } = {}) {
  return {
    name: "android-uid",
    runtimeEvidence: lookup ? "host-injected" : "not-run",
    attribute(flow) {
      ignoredPacketMetaPid(flow?.packetMeta);
      if (typeof lookup !== "function") {
        return emptyIdentity(
          IDENTITY_STATUS.notRun,
          "Android getConnectionOwnerUid / UID-to-package lookup has not been run; same-UID multi-package is unknown; refusing to guess",
          { source: "android-uid" },
        );
      }
      const got = lookup(flow);
      const packages = Array.isArray(got?.packages) ? got.packages.filter(Boolean) : [];
      if (packages.length > 1) {
        return emptyIdentity(
          IDENTITY_STATUS.ambiguous,
          "same UID maps to multiple packages; a selected packageName is not evidence that resolves it; refusing to guess",
          { source: "android-uid" },
        );
      }
      return got;
    },
  };
}

export const PROVIDER_INVENTORY = Object.freeze({
  linux: {
    entry: "redirect/tproxy/TUN and SOCKS accept (existing findProcess /proc walk)",
    provider: "linux-proc",
    primitive: "/proc/net/tcp{,6} inode + /proc/<pid>/fd + comm",
    productWiredBefore: "SOCKS/redirect TCP accept only; TUN/engine dialTcp/dialUdp had no identity",
    notes: "SO_ORIGINAL_DST is the original destination, not an owner identity. Not cgroup/UID proof. First-inode/first-pid guessing is not used by this contract.",
    runtime: "host-contract; live /proc walk is not claimed as a device or policy-acceptance test",
  },
  windows: {
    entry: "Wintun/WinDivert/portproxy (planned / partial)",
    provider: "windows-owner-table",
    primitive: "GetExtendedTcpTable/GetExtendedUdpTable OWNER_PID (compiled helper)",
    productWiredBefore: "JS fail-closed contract exists; table lookup CALLABLE_COMPILED_UNVERIFIED_NOT_RUN; packetMeta.pid already ignored in lexis-wintun-pid.mjs; TUN decide had no identity",
    notes: "A packet is not a PID. Race/permission/unknown/ambiguous must not become a match.",
    runtime: "NOT_RUN on this host",
  },
  android: {
    entry: "VpnService TUN + 17891 bridge",
    provider: "android-uid",
    primitive: "ConnectivityManager.getConnectionOwnerUid / package map (not present in product source)",
    productWiredBefore: "capture vs action rules exist; no per-flow UID lookup into decide; same UID / multi-package must stay unknown",
    notes: "Termux /proc walk is not VpnService UID attribution and must not be used as a substitute.",
    runtime: "NOT_RUN / not implemented as a device lookup",
  },
  macos: {
    entry: "none in this product tree",
    provider: "none",
    primitive: "none",
    productWiredBefore: "no provider",
    notes: "Not in PR-005 first-batch scope.",
    runtime: "N/A — not created",
  },
});
