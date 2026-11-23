/**
 * PR-010 first-batch pure readiness aggregator and serializer.
 * Import has no I/O, no network, no agent main, and no config reads.
 * Query/evaluate never renews leaf observation times or TTL.
 */
export const SCHEMA = "pr010-readiness-v1";

export const REASON_CODES = Object.freeze([
  "process_handler_ok",
  "process_not_serving",
  "beats_stale",
  "clock_unavailable",
  "evidence_expired",
  "config_loaded",
  "role_missing",
  "config_version_invalid",
  "config_token_insufficient",
  "config_reload_failed",
  "static_evidence_missing",
  "preflight_ok_not_readiness",
  "preflight_invalid",
  "profile_issues_present",
  "session_established",
  "session_disconnected",
  "session_closed",
  "session_superseded",
  "session_never_started",
  "reconnect_in_backoff",
  "session_unknown",
  "mode_fixed_port",
  "listeners_bound",
  "listeners_missing",
  "listeners_unknown",
  "takeover_refused",
  "takeover_closed",
  "takeover_claimed_unproven",
  "takeover_applied",
  "takeover_not_requested",
  "takeover_no_transparent_entry",
  "dns_not_in_mode",
  "dns_listening_unproven",
  "dns_hijacked",
  "dns_not_hijacked",
  "dns_refused_with_takeover",
  "windows_portproxy_is_fixed_port_baseline",
  "wintun_official_assets_missing",
  "wintun_unverified_not_run",
  "android_vpn_not_requested",
  "android_vpn_not_ready",
  "android_bridge_refused",
  "capability_untested",
  "NOT_RUN",
  "no_independent_evidence",
  "fixture_bound_not_product",
  "reachability_unknown",
  "layer_not_ready",
  "layer_unknown",
  "all_required_ready",
  "unspecified",
  "owner_closed",
  "owner_required",
  "generation_retired",
  "negative_age",
  "cross_owner",
  "internal_error",
]);

const REASON_SET = new Set(REASON_CODES);
const STATUS_SET = new Set(["READY", "NOT_READY", "UNKNOWN"]);
const APPL_SET = new Set(["required", "not_applicable"]);
const SOURCE_SET = new Set(["in_process", "fixture", "not_run"]);
const CLASS_SET = new Set(["IN_PROCESS", "FIXTURE_ONLY"]);
const ROLES = new Set(["edge", "gate"]);
const MODES = new Set(["fixed-port", "system-forward"]);
const PLATFORMS = new Set(["linux", "windows", "android", "unknown"]);

const LEAF_KEYS = [
  "applicability",
  "status",
  "reasonCode",
  "observedAtMonoMs",
  "expiresAtMonoMs",
  "ownerGeneration",
  "generation",
  "source",
];

export function sanitizeReason(code) {
  return REASON_SET.has(code) ? code : "unspecified";
}

export function isSafeNonNegInt(n) {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

/**
 * TTL from existing heartbeatSec. Default h=15 → 30s.
 * Legal validated heartbeat is 5..120 → TTL 30s..240s (because of max(15,h)).
 * Unvalidated sources must not use the fallback to endorse static (B) readiness.
 */
export function ttlMsFromHeartbeatSec(heartbeatSec, { validated = false } = {}) {
  const ok =
    validated &&
    typeof heartbeatSec === "number" &&
    Number.isSafeInteger(heartbeatSec) &&
    heartbeatSec >= 5 &&
    heartbeatSec <= 120;
  const h = ok ? heartbeatSec : 15;
  return 2 * Math.max(15, h) * 1000;
}

export function heartbeatValidated(heartbeatSec) {
  return (
    typeof heartbeatSec === "number" &&
    Number.isSafeInteger(heartbeatSec) &&
    heartbeatSec >= 5 &&
    heartbeatSec <= 120
  );
}

export function computedApplicability(kind, { role, mode, platform } = {}) {
  const m = MODES.has(mode) ? mode : "fixed-port";
  const p = PLATFORMS.has(platform) ? platform : "unknown";
  switch (kind) {
    case "liveness":
    case "static":
    case "reachability":
      return "required";
    case "session":
      return role === "edge" || role === "gate" ? "required" : "required";
    case "listeners":
      return "required";
    case "takeover":
      return m === "system-forward" ? "required" : "not_applicable";
    case "dns":
      return m === "system-forward" && p === "linux" ? "required" : "not_applicable";
    case "windowsWintun":
      return m === "system-forward" && p === "windows" ? "required" : "not_applicable";
    case "androidVpn":
      return m === "system-forward" && p === "android" ? "required" : "not_applicable";
    default:
      return "required";
  }
}

function naReason(kind, mode) {
  if (kind === "takeover") {
    return mode === "system-forward" ? "takeover_not_requested" : "mode_fixed_port";
  }
  if (kind === "dns") return "dns_not_in_mode";
  if (kind === "windowsWintun") return "windows_portproxy_is_fixed_port_baseline";
  if (kind === "androidVpn") return "android_vpn_not_requested";
  return "unspecified";
}

function emptyLeaf(applicability, reasonCode) {
  return {
    applicability,
    status: "UNKNOWN",
    reasonCode: sanitizeReason(reasonCode),
    observedAtMonoMs: null,
    expiresAtMonoMs: null,
    ownerGeneration: null,
    generation: null,
    source: "not_run",
  };
}

function copyTimes(leaf) {
  return {
    observedAtMonoMs: isSafeNonNegInt(leaf?.observedAtMonoMs) ? leaf.observedAtMonoMs : null,
    expiresAtMonoMs: isSafeNonNegInt(leaf?.expiresAtMonoMs) ? leaf.expiresAtMonoMs : null,
    ownerGeneration: isSafeNonNegInt(leaf?.ownerGeneration) ? leaf.ownerGeneration : null,
    generation: isSafeNonNegInt(leaf?.generation) ? leaf.generation : null,
    source: SOURCE_SET.has(leaf?.source) ? leaf.source : "not_run",
  };
}

/**
 * Apply freshness, owner, and source rules to one leaf.
 * Does not rewrite observed/expires (no renewal).
 */
export function applyLeaf(raw, ctx, { kind, requiredOwner, retiredThroughGeneration } = {}) {
  const mode = MODES.has(ctx.mode) ? ctx.mode : "fixed-port";
  const applicability = computedApplicability(kind, ctx);
  const times = copyTimes(raw);
  const base = emptyLeaf(applicability, naReason(kind, mode));
  Object.assign(base, times);

  if (applicability === "not_applicable") {
    // Do not let a fixture hide a required refusal: applicability is computed,
    // so system-forward never becomes N/A here.
    base.status = "UNKNOWN";
    base.reasonCode = sanitizeReason(raw?.reasonCode && REASON_SET.has(raw.reasonCode) ? raw.reasonCode : naReason(kind, mode));
    if (base.reasonCode === "unspecified" || STATUS_SET.has(raw?.status) && raw.status === "NOT_READY") {
      // still N/A; keep na reason
      base.reasonCode = naReason(kind, mode);
    } else if (!["mode_fixed_port", "dns_not_in_mode", "windows_portproxy_is_fixed_port_baseline", "android_vpn_not_requested", "takeover_not_requested"].includes(base.reasonCode)) {
      base.reasonCode = naReason(kind, mode);
    }
    return base;
  }

  // Forced N/A override from input is ignored when computed required.
  const claimed = STATUS_SET.has(raw?.status) ? raw.status : "UNKNOWN";
  const claimedReason = sanitizeReason(raw?.reasonCode);
  base.status = "UNKNOWN";
  base.reasonCode = claimed === "UNKNOWN" && claimedReason !== "unspecified" ? claimedReason : "unspecified";

  if (!isSafeNonNegInt(ctx.nowMonoMs)) {
    base.status = "UNKNOWN";
    base.reasonCode = "clock_unavailable";
    return base;
  }

  // Owner is required for any accepted fact. null===null must not pass.
  if (!isSafeNonNegInt(requiredOwner) || !isSafeNonNegInt(times.ownerGeneration)) {
    base.status = "UNKNOWN";
    base.reasonCode = "owner_required";
    return base;
  }
  if (times.ownerGeneration !== requiredOwner) {
    base.status = "UNKNOWN";
    base.reasonCode = "cross_owner";
    return base;
  }

  if (claimed === "READY" && isSafeNonNegInt(retiredThroughGeneration)) {
    const gen = times.generation;
    if (!isSafeNonNegInt(gen) || gen <= retiredThroughGeneration) {
      base.status = "UNKNOWN";
      base.reasonCode = "generation_retired";
      return base;
    }
  }

  if (!isSafeNonNegInt(times.observedAtMonoMs) || !isSafeNonNegInt(times.expiresAtMonoMs)) {
    // Explicit current-owner close/refuse may still be NOT_READY without treating missing TTL as READY.
    if (claimed === "NOT_READY" && times.ownerGeneration === requiredOwner) {
      base.status = "NOT_READY";
      base.reasonCode = claimedReason === "unspecified" ? "layer_not_ready" : claimedReason;
      return base;
    }
    // Empty observation is not a clock failure when nowMonoMs itself is valid.
    // READY cannot be accepted without producer times.
    base.status = "UNKNOWN";
    base.reasonCode = claimed === "READY" ? "clock_unavailable" : (claimedReason === "unspecified" ? "unspecified" : claimedReason);
    return base;
  }

  if (times.observedAtMonoMs > ctx.nowMonoMs) {
    base.status = "UNKNOWN";
    base.reasonCode = "negative_age";
    return base;
  }

  if (ctx.nowMonoMs >= times.expiresAtMonoMs) {
    if (claimed === "NOT_READY") {
      // Fresh close should have been re-observed; expired close still stands if same owner
      // and the close is a negative fact. Review: 有新鲜关闭/拒绝事实必须 NOT_READY.
      // If the close evidence itself expired, we still prefer NOT_READY when reason is a
      // close/refuse code (failure remains a fact until a valid new generation).
      const closeCodes = new Set([
        "session_closed",
        "session_disconnected",
        "session_superseded",
        "session_never_started",
        "reconnect_in_backoff",
        "takeover_refused",
        "takeover_no_transparent_entry",
        "takeover_closed",
        "dns_not_hijacked",
        "dns_refused_with_takeover",
        "android_bridge_refused",
        "android_vpn_not_ready",
        "wintun_official_assets_missing",
        "listeners_missing",
        "process_not_serving",
        "preflight_invalid",
        "role_missing",
        "profile_issues_present",
      ]);
      if (closeCodes.has(claimedReason)) {
        base.status = "NOT_READY";
        base.reasonCode = claimedReason;
        return base;
      }
    }
    base.status = "UNKNOWN";
    base.reasonCode = "evidence_expired";
    return base;
  }

  if (claimed === "READY") {
    base.status = "READY";
    base.reasonCode = claimedReason === "unspecified" ? "unspecified" : claimedReason;
    return base;
  }
  if (claimed === "NOT_READY") {
    base.status = "NOT_READY";
    base.reasonCode = claimedReason === "unspecified" ? "layer_not_ready" : claimedReason;
    return base;
  }
  base.status = "UNKNOWN";
  base.reasonCode = claimedReason === "unspecified" ? "unspecified" : claimedReason;
  return base;
}

function pickAggregate(requiredLeaves) {
  const hasNotReady = requiredLeaves.some((l) => l.status === "NOT_READY");
  const hasUnknown = requiredLeaves.some((l) => l.status === "UNKNOWN");
  if (hasNotReady) return { status: "NOT_READY", reasonCode: "layer_not_ready" };
  if (hasUnknown) return { status: "UNKNOWN", reasonCode: "layer_unknown" };
  return { status: "READY", reasonCode: "all_required_ready" };
}

function fixtureContaminated(leaves) {
  return leaves.some((l) => l.applicability === "required" && l.status === "READY" && l.source === "fixture");
}

function pickCount(n) {
  return isSafeNonNegInt(n) ? n : 0;
}

/** Absent/null is not a failure. A present but illegal value is treated as failure (R10-P3b). */
function listenerFailureIndicated(value) {
  if (value === undefined || value === null) return false;
  if (isSafeNonNegInt(value)) return value > 0;
  return true;
}

function enumOr(value, allowed, fallback) {
  return allowed.has(value) ? value : fallback;
}

/**
 * Report role/mode come from the already-effective startup config.
 * A later live/hot-reloaded config must not change the report context.
 * Platform is not taken from config here (caller supplies OS platform).
 */
export function reportContextFromStartedConfig(started = {}, live = {}) {
  const src = started && typeof started === "object" ? started : {};
  // R8-G3: do not fall back to live/hot-reloaded role or mode.
  void live;
  return {
    role: enumOr(src.role, ROLES, "edge"),
    mode: enumOr(src.mode, MODES, "fixed-port"),
  };
}

/** Positive success marker that takeover scripts emit only after all rules are installed. */
export const TAKEOVER_APPLIED_MARK = "LEXIS-APPLIED";

/**
 * Parse takeover script execFile output. Does not run any script.
 * applied is true only when there is no LEXIS-REFUSE, no err, and stdout's last
 * non-empty line is exactly LEXIS-APPLIED (R10-P3a). Markers in stderr, err.message,
 * or any earlier line do not count.
 */
export function interpretTakeoverScriptResult({ err, stdout, stderr } = {}) {
  const stdoutText = stdout == null ? "" : String(stdout);
  const stderrText = stderr == null ? "" : String(stderr);
  const errText = err ? String(err.message || err) : "";
  const text = `${stdoutText}${stderrText}${errText}`.trim();
  const refusedMatch = /LEXIS-REFUSE: (.*)/.exec(text);
  const hasRefuseMarker = Boolean(refusedMatch);
  const hasError = Boolean(err);
  // R10-P3a: only the last non-empty stdout line may count as the applied marker.
  const stdoutLines = stdoutText.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0);
  const lastStdoutLine = stdoutLines.length ? stdoutLines[stdoutLines.length - 1] : "";
  const hasAppliedMarker = lastStdoutLine === TAKEOVER_APPLIED_MARK;
  const applied = !hasRefuseMarker && !hasError && hasAppliedMarker;
  // R12-P3a: hijack marker is recognized from stdout only.
  const hijack = /LEXIS-DNS-HIJACK: (nft|xt)( v6)?/.exec(stdoutText);

  let refuseReason = null;
  if (hasRefuseMarker) refuseReason = refusedMatch[1];
  else if (hasError) refuseReason = `转发脚本失败：${text}`;
  return {
    applied,
    hasAppliedMarker,
    hasRefuseMarker,
    hasError,
    refuseReason,
    hijack: hijack ? { backend: hijack[1], v6: Boolean(hijack[2]) } : null,
    text,
  };
}

/**
 * @param {object} input
 * @param {number} input.nowMonoMs
 * @param {string} [input.observedAtWall] display only
 * @param {string} [input.evidenceClass]
 * @param {number} input.ownerGeneration
 * @param {number} [input.configGeneration]
 * @param {string} [input.role]
 * @param {string} [input.mode]
 * @param {string} [input.platform]
 * @param {object} [input.liveness]
 * @param {object} [input.static]
 * @param {object} [input.session]
 * @param {object} [input.datapath]
 * @param {object} [input.reachability]
 */
export function evaluateReadiness(input = {}) {
  const nowMonoMs = input.nowMonoMs;
  const ownerGeneration = isSafeNonNegInt(input.ownerGeneration) ? input.ownerGeneration : null;
  const role = enumOr(input.role, ROLES, "edge");
  const mode = enumOr(input.mode, MODES, "fixed-port");
  const platform = enumOr(input.platform, PLATFORMS, "unknown");
  const ctx = { nowMonoMs, role, mode, platform };
  const reportMono = isSafeNonNegInt(nowMonoMs) ? nowMonoMs : null;

  const requestedClass = CLASS_SET.has(input.evidenceClass) ? input.evidenceClass : "IN_PROCESS";
  const barriers = input.barriers && typeof input.barriers === "object" ? input.barriers : {};
  const retiredOf = (kind) => {
    const value = barriers[kind]?.retiredThroughGeneration;
    return isSafeNonNegInt(value) ? value : undefined;
  };
  const leafOpts = (kind) => ({ kind, requiredOwner: ownerGeneration, retiredThroughGeneration: retiredOf(kind) });

  const liveness = applyLeaf(input.liveness, ctx, leafOpts("liveness"));
  let staticLeaf = applyLeaf(input.static, ctx, leafOpts("static"));
  // Unvalidated heartbeat must not endorse B READY via TTL fallback.
  if (input.heartbeatValidated !== true && staticLeaf.status === "READY") {
    staticLeaf = { ...staticLeaf, status: "UNKNOWN", reasonCode: "static_evidence_missing" };
  }
  const session = applyLeaf(input.session, ctx, leafOpts("session"));
  const dpIn = input.datapath && typeof input.datapath === "object" ? input.datapath : {};
  const listeners = applyLeaf(dpIn.listeners, ctx, leafOpts("listeners"));
  const takeover = applyLeaf(dpIn.takeover, ctx, leafOpts("takeover"));
  const dns = applyLeaf(dpIn.dns, ctx, leafOpts("dns"));
  const windowsWintun = applyLeaf(dpIn.windowsWintun, ctx, leafOpts("windowsWintun"));
  const androidVpn = applyLeaf(dpIn.androidVpn, ctx, leafOpts("androidVpn"));

  let reachability = applyLeaf(input.reachability, ctx, { kind: "reachability", requiredOwner: ownerGeneration });
  // Production: E is hard-fixed UNKNOWN/NOT_RUN. Fixture may supply E for logical tests only.
  const forceProductionE = requestedClass === "IN_PROCESS";
  if (forceProductionE) {
    reachability = {
      ...emptyLeaf("required", "NOT_RUN"),
      source: "not_run",
      observedAtMonoMs: isSafeNonNegInt(input.reachability?.observedAtMonoMs) ? input.reachability.observedAtMonoMs : null,
      expiresAtMonoMs: isSafeNonNegInt(input.reachability?.expiresAtMonoMs) ? input.reachability.expiresAtMonoMs : null,
      ownerGeneration: isSafeNonNegInt(input.reachability?.ownerGeneration) ? input.reachability.ownerGeneration : ownerGeneration,
      generation: isSafeNonNegInt(input.reachability?.generation) ? input.reachability.generation : 0,
      status: "UNKNOWN",
      reasonCode: "NOT_RUN",
    };
    // Still drop E if owner/time is invalid for consistency, but never READY.
    const eCheck = applyLeaf({ ...reachability, status: "UNKNOWN", reasonCode: "NOT_RUN", source: "not_run" }, ctx, leafOpts("reachability"));
    reachability = { ...eCheck, status: "UNKNOWN", reasonCode: eCheck.reasonCode === "NOT_RUN" || eCheck.reasonCode === "unspecified" ? "NOT_RUN" : eCheck.reasonCode, source: "not_run" };
    if (reachability.status === "READY") {
      reachability.status = "UNKNOWN";
      reachability.reasonCode = "NOT_RUN";
    }
  }

  const sessionOut = {
    ...session,
    outboundEstablishedCount: pickCount(input.session?.outboundEstablishedCount),
    outboundPendingCount: pickCount(input.session?.outboundPendingCount),
    inboundEstablishedCount: pickCount(input.session?.inboundEstablishedCount),
  };
  const listenersOut = {
    ...listeners,
    count: pickCount(dpIn.listeners?.count),
  };

  const required = [liveness, staticLeaf, session, listeners, takeover, dns, windowsWintun, androidVpn, reachability].filter(
    (l) => l.applicability === "required",
  );
  const layerAggregate = pickAggregate(required);

  const allLeaves = [liveness, staticLeaf, session, listeners, takeover, dns, windowsWintun, androidVpn, reachability];
  const contaminated = fixtureContaminated(allLeaves) || requestedClass === "FIXTURE_ONLY";
  const evidenceClass = contaminated ? "FIXTURE_ONLY" : "IN_PROCESS";
  // Trusted failures are in_process required NOT_READY that already passed owner/generation/freshness.
  // Fixture positives must not cover them. Fixture-only failures are not treated as real failures.
  const trustedNotReady = required.some((l) => l.status === "NOT_READY" && l.source === "in_process");

  let aggregate;
  if (trustedNotReady) {
    aggregate = { status: "NOT_READY", ready: false, reasonCode: "layer_not_ready" };
  } else if (evidenceClass === "FIXTURE_ONLY" || contaminated) {
    aggregate = { status: "UNKNOWN", ready: false, reasonCode: "fixture_bound_not_product" };
  } else if (layerAggregate.status === "READY") {
    // Production-valid READY only when IN_PROCESS, no fixture contribution, all required READY
    // (which production E prevents).
    aggregate = { status: "READY", ready: true, reasonCode: "all_required_ready" };
  } else if (layerAggregate.status === "NOT_READY") {
    // Untrusted (fixture) NOT_READY does not become a product failure.
    aggregate = { status: "UNKNOWN", ready: false, reasonCode: "fixture_bound_not_product" };
  } else {
    const reason = required.some((l) => l.reasonCode === "NOT_RUN" || l.reasonCode === "no_independent_evidence")
      ? "reachability_unknown"
      : "layer_unknown";
    aggregate = { status: "UNKNOWN", ready: false, reasonCode: reason };
  }

  const wall = typeof input.observedAtWall === "string" ? input.observedAtWall : undefined;

  const report = {
    schema: SCHEMA,
    evidenceClass,
    ownerGeneration: ownerGeneration,
    configGeneration: isSafeNonNegInt(input.configGeneration) ? input.configGeneration : null,
    reportAtMonoMs: reportMono,
    observedAtWall: wall,
    role,
    mode,
    platform,
    liveness,
    static: staticLeaf,
    session: sessionOut,
    datapath: {
      listeners: listenersOut,
      takeover,
      dns,
      windowsWintun,
      androidVpn,
    },
    reachability,
    layerAggregate,
    aggregate,
  };
  return sanitizeReport(report);
}

const REPORT_ALLOWED = new Set([
  "schema",
  "evidenceClass",
  "ownerGeneration",
  "configGeneration",
  "reportAtMonoMs",
  "observedAtWall",
  "role",
  "mode",
  "platform",
  "liveness",
  "static",
  "session",
  "datapath",
  "reachability",
  "layerAggregate",
  "aggregate",
]);

const AGG_ALLOWED = new Set(["status", "ready", "reasonCode"]);
const SESSION_EXTRA = new Set(["outboundEstablishedCount", "outboundPendingCount", "inboundEstablishedCount"]);
const LISTENER_EXTRA = new Set(["count"]);

function sanitizeLeaf(leaf, extras = new Set()) {
  const out = {};
  for (const k of LEAF_KEYS) {
    if (k in leaf) out[k] = leaf[k];
  }
  for (const k of extras) {
    if (k in leaf && isSafeNonNegInt(leaf[k])) out[k] = leaf[k];
  }
  out.reasonCode = sanitizeReason(out.reasonCode);
  if (!STATUS_SET.has(out.status)) out.status = "UNKNOWN";
  if (!APPL_SET.has(out.applicability)) out.applicability = "required";
  if (!SOURCE_SET.has(out.source)) out.source = "not_run";
  return out;
}

export function sanitizeReport(report) {
  const out = {};
  for (const k of REPORT_ALLOWED) {
    if (k in report) out[k] = report[k];
  }
  out.schema = SCHEMA;
  if (!CLASS_SET.has(out.evidenceClass)) out.evidenceClass = "IN_PROCESS";
  if (typeof out.observedAtWall !== "string") delete out.observedAtWall;
  out.liveness = sanitizeLeaf(report.liveness || emptyLeaf("required", "unspecified"));
  out.static = sanitizeLeaf(report.static || emptyLeaf("required", "static_evidence_missing"));
  out.session = sanitizeLeaf(report.session || emptyLeaf("required", "session_unknown"), SESSION_EXTRA);
  const dp = report.datapath || {};
  out.datapath = {
    listeners: sanitizeLeaf(dp.listeners || emptyLeaf("required", "listeners_unknown"), LISTENER_EXTRA),
    takeover: sanitizeLeaf(dp.takeover || emptyLeaf("not_applicable", "mode_fixed_port")),
    dns: sanitizeLeaf(dp.dns || emptyLeaf("not_applicable", "dns_not_in_mode")),
    windowsWintun: sanitizeLeaf(dp.windowsWintun || emptyLeaf("not_applicable", "windows_portproxy_is_fixed_port_baseline")),
    androidVpn: sanitizeLeaf(dp.androidVpn || emptyLeaf("not_applicable", "android_vpn_not_requested")),
  };
  out.reachability = sanitizeLeaf(report.reachability || emptyLeaf("required", "NOT_RUN"));
  const la = report.layerAggregate || { status: "UNKNOWN", reasonCode: "layer_unknown" };
  out.layerAggregate = {
    status: STATUS_SET.has(la.status) ? la.status : "UNKNOWN",
    reasonCode: sanitizeReason(la.reasonCode),
  };
  const ag = report.aggregate || { status: "UNKNOWN", ready: false, reasonCode: "unspecified" };
  const status = STATUS_SET.has(ag.status) ? ag.status : "UNKNOWN";
  const ready = status === "READY" && out.evidenceClass === "IN_PROCESS" && ag.ready === true;
  out.aggregate = {
    status: ready ? "READY" : status === "READY" ? "UNKNOWN" : status,
    ready,
    reasonCode: sanitizeReason(ag.reasonCode),
  };
  if (out.aggregate.ready && out.aggregate.status !== "READY") out.aggregate.ready = false;
  if (!out.aggregate.ready && out.aggregate.status === "READY") {
    out.aggregate.status = "UNKNOWN";
    out.aggregate.reasonCode = sanitizeReason(out.aggregate.reasonCode) === "all_required_ready" ? "fixture_bound_not_product" : out.aggregate.reasonCode;
  }
  // strip any leftover
  return out;
}

export function failClosedReport({ reasonCode = "internal_error" } = {}) {
  return sanitizeReport({
    schema: SCHEMA,
    evidenceClass: "IN_PROCESS",
    ownerGeneration: null,
    configGeneration: null,
    reportAtMonoMs: null,
    role: "edge",
    mode: "fixed-port",
    platform: "unknown",
    liveness: emptyLeaf("required", reasonCode),
    static: emptyLeaf("required", "static_evidence_missing"),
    session: emptyLeaf("required", "session_unknown"),
    datapath: {},
    reachability: emptyLeaf("required", "NOT_RUN"),
    layerAggregate: { status: "UNKNOWN", reasonCode },
    aggregate: { status: "UNKNOWN", ready: false, reasonCode },
  });
}

/** HTTP mapping: only production-valid READY is 200. */
export function httpReadyPayload(report) {
  const clean = sanitizeReport(report);
  const productReady =
    clean.schema === SCHEMA &&
    clean.evidenceClass === "IN_PROCESS" &&
    clean.aggregate.status === "READY" &&
    clean.aggregate.ready === true;
  return {
    status: productReady ? 200 : 503,
    body: clean,
  };
}

/**
 * Build a production in-process snapshot from already-loaded memory facts.
 * Does not accept fixture/E success. Does not read secrets or endpoints.
 */
export function buildInProcessSnapshot(facts = {}, nowMonoMs) {
  const ownerGeneration = isSafeNonNegInt(facts.ownerGeneration) ? facts.ownerGeneration : null;
  const ttl = ttlMsFromHeartbeatSec(facts.heartbeatSec, { validated: facts.heartbeatValidated === true });
  const observed = isSafeNonNegInt(nowMonoMs) ? nowMonoMs : null;
  const expires = observed != null ? observed + ttl : null;
  const producer = facts.producer && typeof facts.producer === "object" ? facts.producer : {};
  // A (liveness) may record the current handler observation. Other layers keep
  // producer times if supplied and are never re-signed from the query clock.
  const stampLive = (extra) => ({
    observedAtMonoMs: observed,
    expiresAtMonoMs: expires,
    ownerGeneration,
    generation: isSafeNonNegInt(extra.generation) ? extra.generation : 0,
    source: "in_process",
    ...extra,
  });
  const keepFact = (kind, extra) => {
    const prior = producer[kind] && typeof producer[kind] === "object" ? producer[kind] : null;
    const fromProducer = prior && isSafeNonNegInt(prior.observedAtMonoMs) && isSafeNonNegInt(prior.expiresAtMonoMs);
    return {
      observedAtMonoMs: fromProducer ? prior.observedAtMonoMs : null,
      expiresAtMonoMs: fromProducer ? prior.expiresAtMonoMs : null,
      ownerGeneration: fromProducer && isSafeNonNegInt(prior.ownerGeneration) ? prior.ownerGeneration : ownerGeneration,
      generation: isSafeNonNegInt(prior?.generation) ? prior.generation : (isSafeNonNegInt(extra.generation) ? extra.generation : 0),
      source: "in_process",
      ...extra,
    };
  };

  const role = enumOr(facts.role, ROLES, "edge");
  const mode = enumOr(facts.mode, MODES, "fixed-port");
  const platform = enumOr(facts.platform, PLATFORMS, "unknown");

  const inbound = pickCount(facts.inboundEstablishedCount);
  const outboundEstablished = pickCount(facts.outboundEstablishedCount);
  const outboundPending = pickCount(facts.outboundPendingCount);
  const requiredPeersDefined = facts.requiredPeersDefined === true;
  const requiredEstablished = facts.requiredPeersAllEstablished === true;
  const requiredAnyMissing = facts.requiredPeersAnyMissing === true;

  let session;
  if (role === "gate" && inbound === 0) {
    session = keepFact("session", {
      status: "NOT_READY",
      reasonCode: "session_never_started",
      inboundEstablishedCount: inbound,
      outboundEstablishedCount: outboundEstablished,
      outboundPendingCount: outboundPending,
    });
  } else if (requiredPeersDefined && requiredEstablished && (role === "edge" ? outboundEstablished > 0 : inbound > 0)) {
    session = keepFact("session", {
      status: "READY",
      reasonCode: "session_established",
      inboundEstablishedCount: inbound,
      outboundEstablishedCount: outboundEstablished,
      outboundPendingCount: outboundPending,
    });
  } else if (requiredPeersDefined && requiredAnyMissing) {
    session = keepFact("session", {
      status: "NOT_READY",
      reasonCode: "session_disconnected",
      inboundEstablishedCount: inbound,
      outboundEstablishedCount: outboundEstablished,
      outboundPendingCount: outboundPending,
    });
  } else {
    session = keepFact("session", {
      status: "UNKNOWN",
      reasonCode: "session_unknown",
      inboundEstablishedCount: inbound,
      outboundEstablishedCount: outboundEstablished,
      outboundPendingCount: outboundPending,
    });
  }

  let takeover;
  if (mode !== "system-forward") {
    takeover = keepFact("takeover", { status: "UNKNOWN", reasonCode: "mode_fixed_port" });
  } else if (facts.takeoverRefused === true) {
    takeover = keepFact("takeover", { status: "NOT_READY", reasonCode: "takeover_refused" });
  } else if (facts.takeoverNoTransparentEntry === true) {
    // R12-O1: agent already knows this method has no transparent entry.
    // Report NOT_READY without treating it as a product-level refusal.
    takeover = keepFact("takeover", { status: "NOT_READY", reasonCode: "takeover_no_transparent_entry" });
  } else if (facts.takeoverApplied === true) {
    // Stamp now: this is a current observation of an already-known in-process success fact.
    takeover = stampLive({ status: "READY", reasonCode: "takeover_applied" });
  } else {
    // Not refused is not proof of success (script may still be in flight).
    takeover = keepFact("takeover", { status: "UNKNOWN", reasonCode: "takeover_claimed_unproven" });
  }

  let dns;
  if (!(mode === "system-forward" && platform === "linux")) {
    dns = keepFact("dns", { status: "UNKNOWN", reasonCode: "dns_not_in_mode" });
  } else if (facts.takeoverRefused === true) {
    dns = keepFact("dns", { status: "NOT_READY", reasonCode: "dns_refused_with_takeover" });
  } else if (facts.dnsListening === true && facts.dnsHijacked === true) {
    dns = stampLive({ status: "READY", reasonCode: "dns_hijacked" });
  } else if (
    facts.dnsListening === true ||
    facts.dnsListening === false ||
    facts.dnsHijacked === true ||
    facts.dnsHijacked === false
  ) {
    dns = keepFact("dns", { status: "NOT_READY", reasonCode: "dns_not_hijacked" });
  } else {
    dns = keepFact("dns", { status: "UNKNOWN", reasonCode: "dns_listening_unproven" });
  }

  return {
    nowMonoMs: observed,
    observedAtWall: typeof facts.observedAtWall === "string" ? facts.observedAtWall : undefined,
    evidenceClass: "IN_PROCESS",
    ownerGeneration,
    configGeneration: isSafeNonNegInt(facts.configGeneration) ? facts.configGeneration : 0,
    role,
    mode,
    platform,
    heartbeatSec: facts.heartbeatSec,
    heartbeatValidated: facts.heartbeatValidated === true,
    liveness: stampLive({ status: "READY", reasonCode: "process_handler_ok" }),
    static: keepFact("static", {
      status: producer.static && STATUS_SET.has(producer.static.status) ? producer.static.status : "UNKNOWN",
      reasonCode: producer.static && producer.static.reasonCode ? sanitizeReason(producer.static.reasonCode) : "static_evidence_missing",
    }),
    session,
    datapath: {
      listeners: (listenerFailureIndicated(facts.listenerFailedCount)
        ? keepFact("listeners", { status: "NOT_READY", reasonCode: "listeners_missing", count: pickCount(facts.listenerCount) })
        : (isSafeNonNegInt(facts.listenerCount) && facts.listenerCount > 0
          ? stampLive({ status: "READY", reasonCode: "listeners_bound", count: facts.listenerCount })
          : keepFact("listeners", { status: "UNKNOWN", reasonCode: "listeners_unknown", count: pickCount(facts.listenerCount) }))),
      takeover,
      dns,
      windowsWintun: keepFact("windowsWintun",
        mode === "system-forward" && platform === "windows"
          ? { status: "UNKNOWN", reasonCode: "wintun_unverified_not_run" }
          : { status: "UNKNOWN", reasonCode: "windows_portproxy_is_fixed_port_baseline" },
      ),
      androidVpn: keepFact("androidVpn",
        mode === "system-forward" && platform === "android"
          ? { status: "UNKNOWN", reasonCode: "android_vpn_not_ready" }
          : { status: "UNKNOWN", reasonCode: "android_vpn_not_requested" },
      ),
    },
    // Production E: ignored even if facts try to pass success. No query-time stamp.
    reachability: {
      applicability: "required",
      status: "UNKNOWN",
      reasonCode: "NOT_RUN",
      source: "not_run",
      observedAtMonoMs: null,
      expiresAtMonoMs: null,
      ownerGeneration,
      generation: 0,
    },
    // Barriers are never invented here; GET only forwards producer-supplied watermarks.
    barriers: facts.barriers && typeof facts.barriers === "object" ? facts.barriers : undefined,
  };
}

/**
 * Classify outbound cache entries. Pending promises are not established.
 * @param {Array<{ state: string }>} entries
 */
export function summarizeOutbound(entries = []) {
  let outboundEstablishedCount = 0;
  let outboundPendingCount = 0;
  for (const item of entries) {
    if (item && item.state === "established") outboundEstablishedCount += 1;
    else if (item && item.state === "pending") outboundPendingCount += 1;
  }
  return { outboundEstablishedCount, outboundPendingCount };
}

/**
 * Minimal in-memory producer/reducer for owner + generation close barriers.
 * Records producer times only on observe/close, never on a later evaluate/GET.
 */
export function createMemoryProducer(opts = {}) {
  const state = {
    ownerGeneration: isSafeNonNegInt(opts.ownerGeneration) ? opts.ownerGeneration : null,
    configGeneration: isSafeNonNegInt(opts.configGeneration) ? opts.configGeneration : 0,
    nowMonoMs: isSafeNonNegInt(opts.nowMonoMs) ? opts.nowMonoMs : 0,
    ttlMs: isSafeNonNegInt(opts.ttlMs)
      ? opts.ttlMs
      : ttlMsFromHeartbeatSec(opts.heartbeatSec, { validated: opts.heartbeatValidated === true }),
    role: enumOr(opts.role, ROLES, "edge"),
    mode: enumOr(opts.mode, MODES, "fixed-port"),
    platform: enumOr(opts.platform, PLATFORMS, "unknown"),
    heartbeatSec: opts.heartbeatSec,
    heartbeatValidated: opts.heartbeatValidated === true,
    evidenceClass: CLASS_SET.has(opts.evidenceClass) ? opts.evidenceClass : "IN_PROCESS",
    retired: Object.create(null),
    leaves: Object.create(null),
  };

  function barriers() {
    const out = {};
    for (const [kind, rec] of Object.entries(state.retired)) {
      if (rec && rec.ownerGeneration === state.ownerGeneration && isSafeNonNegInt(rec.through)) {
        out[kind] = { retiredThroughGeneration: rec.through };
      }
    }
    return out;
  }

  function record(kind, rec = {}) {
    const leaf = {
      status: STATUS_SET.has(rec.status) ? rec.status : "UNKNOWN",
      reasonCode: sanitizeReason(rec.reasonCode),
      generation: isSafeNonNegInt(rec.generation) ? rec.generation : 0,
      ownerGeneration: state.ownerGeneration,
      source: SOURCE_SET.has(rec.source) ? rec.source : "in_process",
      observedAtMonoMs: state.nowMonoMs,
      expiresAtMonoMs: state.nowMonoMs + state.ttlMs,
    };
    for (const key of ["outboundEstablishedCount", "outboundPendingCount", "inboundEstablishedCount", "count"]) {
      if (isSafeNonNegInt(rec[key])) leaf[key] = rec[key];
    }
    state.leaves[kind] = leaf;
    return { ...leaf };
  }

  return {
    setNow(ms) {
      if (isSafeNonNegInt(ms)) state.nowMonoMs = ms;
      return state.nowMonoMs;
    },
    now() {
      return state.nowMonoMs;
    },
    owner() {
      return state.ownerGeneration;
    },
    observe(kind, rec = {}) {
      return record(kind, rec);
    },
    close(kind, rec = {}) {
      const prev = state.leaves[kind];
      const closedGen = isSafeNonNegInt(rec.generation)
        ? rec.generation
        : isSafeNonNegInt(prev?.generation)
          ? prev.generation
          : 0;
      const prior = state.retired[kind];
      const through =
        prior && prior.ownerGeneration === state.ownerGeneration && isSafeNonNegInt(prior.through)
          ? Math.max(prior.through, closedGen)
          : closedGen;
      state.retired[kind] = { through, ownerGeneration: state.ownerGeneration };
      const closeGen = isSafeNonNegInt(rec.closeGeneration) ? rec.closeGeneration : closedGen + 1;
      return record(kind, {
        status: "NOT_READY",
        reasonCode: rec.reasonCode || "session_closed",
        generation: closeGen,
        source: "in_process",
      });
    },
    changeOwner(nextOwner) {
      state.ownerGeneration = isSafeNonNegInt(nextOwner) ? nextOwner : null;
      state.retired = Object.create(null);
      return state.ownerGeneration;
    },
    clearLeaves() {
      state.leaves = Object.create(null);
    },
    setHeartbeat(sec, validated) {
      state.heartbeatSec = sec;
      state.heartbeatValidated = validated === true;
      state.ttlMs = ttlMsFromHeartbeatSec(sec, { validated: state.heartbeatValidated });
      return state.ttlMs;
    },
    replay(kind, leaf) {
      if (!leaf || typeof leaf !== "object") return null;
      const copy = { ...leaf };
      state.leaves[kind] = copy;
      return { ...copy };
    },
    barriers,
    snapshot(extra = {}) {
      return {
        nowMonoMs: state.nowMonoMs,
        evidenceClass: state.evidenceClass,
        ownerGeneration: state.ownerGeneration,
        configGeneration: state.configGeneration,
        role: state.role,
        mode: state.mode,
        platform: state.platform,
        heartbeatSec: state.heartbeatSec,
        heartbeatValidated: state.heartbeatValidated,
        barriers: barriers(),
        liveness: state.leaves.liveness,
        static: state.leaves.static,
        session: state.leaves.session,
        datapath: {
          listeners: state.leaves.listeners,
          takeover: state.leaves.takeover,
          dns: state.leaves.dns,
          windowsWintun: state.leaves.windowsWintun,
          androidVpn: state.leaves.androidVpn,
        },
        reachability: state.leaves.reachability,
        ...extra,
      };
    },
  };
}
