/** Android capture-mode contract (PR-004 / PR-002 r3).
 * Capture sets and package action rules are independent. A missing package
 * does not silently fall back to all. Excluding Termux is not protect().
 * Shared-resolver query-level attribution remains out of scope (PR-005).
 */

export const ANDROID_CAPTURE_MODES = Object.freeze(["all", "allow", "disallow"]);
export const ANDROID_PACKAGE_ACTIONS = Object.freeze(["direct", "bypass", "reject", "proxy"]);
export const DEFAULT_EXTERNAL_AGENT_PACKAGE = "com.termux";

function normPkg(value) {
  const text = String(value ?? "").trim();
  if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(text)) return "";
  return text;
}

function uniquePackages(list) {
  const out = [];
  const seen = new Set();
  for (const item of Array.isArray(list) ? list : []) {
    const pkg = normPkg(item);
    if (!pkg) continue;
    if (seen.has(pkg)) continue;
    seen.add(pkg);
    out.push(pkg);
  }
  return out;
}

export function describeAndroidTopology({ agentInVpnProcess = false, agentPackage = DEFAULT_EXTERNAL_AGENT_PACKAGE } = {}) {
  const agent = normPkg(agentPackage) || DEFAULT_EXTERNAL_AGENT_PACKAGE;
  if (agentInVpnProcess === true) {
    return {
      agentInVpnProcess: true,
      agentPackage: agent,
      packetBridge: "127.0.0.1:17891",
      protectScope: "only FDs owned by the VPN process; protect must run before connect",
      termuxExcludeSubstitutesProtect: false,
      note: "Agent is in the VPN process. protect() covers that process's own sockets only. No Termux exclude is implied.",
    };
  }
  return {
    agentInVpnProcess: false,
    agentPackage: agent,
    packetBridge: "127.0.0.1:17891",
    protectScope: "only FDs created by the VPN process; cannot protect the external agent's sockets, including across processes, without an explicit FD handoff (not provided here)",
    termuxExcludeSubstitutesProtect: false,
    note: "Agent remains external (default Termux/Node). protect() in the VPN process does not cover the agent's tunnel sockets. A documented capture exclude of the agent package may prevent outer-path loops; it is not a protect() substitute.",
  };
}

/** Validate capture vs action lists. Does not start a VPN or install an APK. */
export function evaluateAndroidCapture(config = {}, extras = {}) {
  const raw = config.android || {};
  const topology = describeAndroidTopology({
    agentInVpnProcess: raw.agentInVpnProcess === true,
    agentPackage: raw.agentPackage,
  });
  const mode = raw.capture == null || raw.capture === "" ? "disallow" : String(raw.capture);
  const reasons = [];
  if (!ANDROID_CAPTURE_MODES.includes(mode)) {
    reasons.push(`android.capture must be one of ${ANDROID_CAPTURE_MODES.join("|")}; got ${JSON.stringify(raw.capture)}`);
  }
  const capturePackages = uniquePackages(raw.capturePackages);
  const invalidCapture = (Array.isArray(raw.capturePackages) ? raw.capturePackages : []).filter((item) => item != null && item !== "" && !normPkg(item));
  if (invalidCapture.length) reasons.push(`invalid capturePackages: ${invalidCapture.map(String).join(",")}`);

  const packageRules = [];
  const rulesIn = Array.isArray(raw.packages) ? raw.packages : [];
  for (const rule of rulesIn) {
    const name = normPkg(rule?.name ?? rule?.package ?? rule?.pkg);
    const action = String(rule?.action ?? rule?.disposition ?? "").trim();
    if (!name || !ANDROID_PACKAGE_ACTIONS.includes(action)) {
      reasons.push(`invalid android.packages rule: ${JSON.stringify(rule)}`);
      continue;
    }
    packageRules.push({ name, action });
  }

  if (mode === "allow" && capturePackages.length === 0) {
    reasons.push("android.capture=allow requires a non-empty capturePackages list");
  }
  if (mode === "all" && capturePackages.length > 0) {
    reasons.push("android.capture=all cannot also carry capturePackages (would secretly narrow all)");
  }
  if (mode === "all" && topology.agentInVpnProcess !== true) {
    reasons.push("android.capture=all with an external agent is refused: the VPN process cannot protect the agent's sockets, and all-mode must not secretly exclude the agent package");
  }
  if ((mode === "allow" || mode === "disallow") && topology.agentInVpnProcess !== true) {
    const agent = topology.agentPackage;
    if (mode === "allow" && capturePackages.includes(agent)) {
      reasons.push(`android.capture=allow lists the external agent package ${agent}; that would capture the agent's outer path and loop`);
    }
    if (mode === "disallow" && !capturePackages.includes(agent)) {
      reasons.push(`android.capture=disallow with an external agent must explicitly list ${agent} in capturePackages; it will not be added in all-mode and is not a protect() substitute`);
    }
  }

  const installed = extras.installedPackages;
  if (Array.isArray(installed)) {
    const known = new Set(installed.map((p) => String(p)));
    const missing = capturePackages.filter((pkg) => !known.has(pkg));
    if (missing.length) {
      reasons.push(`capturePackages not installed, refusing rather than skipping or switching to all: ${missing.join(",")}`);
    }
  }

  const ok = reasons.length === 0;
  const builder = { allowedApplications: [], disallowedApplications: [] };
  if (ok && mode === "allow") builder.allowedApplications = [...capturePackages];
  if (ok && mode === "disallow") builder.disallowedApplications = [...capturePackages];
  return {
    ok,
    mode: ANDROID_CAPTURE_MODES.includes(mode) ? mode : "invalid",
    capturePackages,
    packageRules,
    builder,
    topology,
    reasons,
    ready: false,
    defaultedCapture: raw.capture == null || raw.capture === "",
  };
}

export function defaultAndroidCapturePackages(config = {}) {
  const raw = config.android || {};
  const agent = normPkg(raw.agentPackage) || DEFAULT_EXTERNAL_AGENT_PACKAGE;
  if (raw.agentInVpnProcess === true) return uniquePackages(raw.capturePackages);
  /* Only the absent field gets the documented default. An explicit list is
   * never secretly rewritten to insert the agent package. */
  if (!Array.isArray(raw.capturePackages)) return [agent];
  return uniquePackages(raw.capturePackages);
}

export function resolveAndroidCapture(config = {}, extras = {}) {
  const raw = { ...(config.android || {}) };
  if (raw.capture == null || raw.capture === "") raw.capture = "disallow";
  if (raw.capture === "disallow" && raw.agentInVpnProcess !== true && !Array.isArray(raw.capturePackages)) {
    raw.capturePackages = defaultAndroidCapturePackages({ android: { ...raw, capturePackages: undefined } });
  }
  return evaluateAndroidCapture({ ...config, android: raw }, extras);
}

export function buildAndroidVpnSession(config = {}, extras = {}) {
  const resolved = resolveAndroidCapture(config, extras);
  const address = config.android?.address || "10.7.0.2/32";
  const session = {
    method: "vpn",
    mtu: config.android?.mtu || 1500,
    address,
    dns: config.android?.dns || "1.1.1.1",
    routes: ["0.0.0.0/0"],
    packet: "127.0.0.1:17891",
    capture: resolved.mode,
    capturePackages: resolved.capturePackages,
    packageRules: resolved.packageRules,
    topology: resolved.topology,
    builder: resolved.builder,
    captureOk: resolved.ok,
    captureReasons: resolved.reasons,
    sharedDnsLimit: "interface DNS is unified (default 1.1.1.1); query-level attribution on a shared resolver remains blocked (PR-005). Connection-level TCP/UDP attribution is still required later and is not waived.",
    protect: {
      required: true,
      appliesTo: "sockets owned by the VPN process, including the 127.0.0.1:17891 bridge, before connect",
      notSubstitutedBy: "capture exclude of com.termux or any agent package",
    },
  };
  if (!resolved.ok) {
    session.ready = false;
    session.refused = resolved.reasons.join("; ");
  }
  return session;
}
