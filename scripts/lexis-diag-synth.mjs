/**
 * PR-011 optional pure-function diagnostic/alert synth.
 * No network, no filesystem, no timers, no real notifications.
 * Consumes PR-010 report-shaped objects and injected probe-outcome fixtures only.
 * The agent may call createAgentDiagWiring; this module itself performs no I/O.
 */
export const DIAG_SCHEMA = "lexis-diag-synth/v1";

export const DEFAULT_LIMITS = Object.freeze({
  eventLogLimit: 4096,
  maxAlerts: 256,
  maxSecrets: 32,
  maxSecretLength: 4096,
  probeWindow: 1024,
});

export const PROPOSED_SWITCHES = Object.freeze([
  { name: "diag.enabled", type: "boolean", defaultValue: false },
  { name: "diag.alerts.enabled", type: "boolean", defaultValue: false },
  { name: "diag.alerts.localReceiver", type: "enum", values: ["none", "memory"], defaultValue: "none" },
  { name: "diag.alerts.fireHoldMs", type: "integer", defaultValue: 30_000 },
  { name: "diag.alerts.clearHoldMs", type: "integer", defaultValue: 60_000 },
  { name: "diag.probes.enabled", type: "boolean", defaultValue: false, implemented: false },
  { name: "diag.notify.external", type: "boolean", defaultValue: false, implemented: false },
]);

export const PATH_IDS = Object.freeze(["service_behind_nat", "egress", "dns"]);
export const PROBE_CLASSES = Object.freeze(["observed_ok", "observed_failure", "missing_response", "invalid_probe"]);

/** Independent E evidence sources. fixture / not_run / missing are never members. */
export const INDEPENDENT_REACHABILITY_SOURCES = Object.freeze([
  "independent",
  "authorized_probe",
  "authorized_reachability",
]);

/** Whole-string (normalized) reason → class. No substring matching. */
export const PROBE_REASON_CLASS = Object.freeze({
  timeout: "missing_response",
  no_response: "missing_response",
  missing_response: "missing_response",
  timed_out: "missing_response",
  redial_failed: "invalid_probe",
  disconnect: "invalid_probe",
  enetunreach: "invalid_probe",
  enetdown: "invalid_probe",
  not_sent: "invalid_probe",
  no_route: "invalid_probe",
  host_unreachable: "invalid_probe",
  refused: "observed_failure",
  econnreset: "observed_failure",
  econnrefused: "observed_failure",
  observed_failure: "observed_failure",
  observed_ok: "observed_ok",
  ok: "observed_ok",
  success: "observed_ok",
  ready: "observed_ok",
});

const EVENT_FIELDS = Object.freeze([
  "schema", "eventId", "kind", "ruleId", "action", "path", "status", "reasonCode",
  "atMonoMs", "observedAtWall", "ownerGeneration", "generation", "ref", "probeClass", "counts",
]);

function isSafeNonNegInt(n) {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

export function capLimits(overrides = {}) {
  const out = { ...DEFAULT_LIMITS };
  if (!overrides || typeof overrides !== "object") return out;
  for (const key of Object.keys(DEFAULT_LIMITS)) {
    if (isSafeNonNegInt(overrides[key])) {
      out[key] = Math.min(overrides[key], DEFAULT_LIMITS[key]);
    }
  }
  return out;
}

export const PRODUCTION_EVIDENCE_CLASSES = Object.freeze(["IN_PROCESS"]);

export function isFixtureOnlyEvidenceClass(value) {
  return typeof value === "string" && value.trim().toUpperCase() === "FIXTURE_ONLY";
}

export function isNonProductionEvidenceClass(value) {
  if (typeof value !== "string") return true;
  if (isFixtureOnlyEvidenceClass(value)) return true;
  return !PRODUCTION_EVIDENCE_CLASSES.includes(value);
}

/** @deprecated Do not use for production wiring. healthVerdict and the alert engine
 *  read only evaluateEvidence(); this helper is kept for existing tests. */
export function isNonProductionReport(report) {
  return isNonProductionEvidenceClass(report == null ? undefined : report.evidenceClass);
}

/** @deprecated alias of isNonProductionReport. Do not use for production wiring. */
export function isFixtureOnlyReport(report) {
  return isNonProductionReport(report);
}

export function isIndependentReachabilitySource(source) {
  return typeof source === "string" && INDEPENDENT_REACHABILITY_SOURCES.includes(source);
}

/** @deprecated Do not use for production wiring. Leaf validity is computed only inside evaluateEvidence. */
export function isLegalApplicability(value) {
  return value === "required" || value === "not_applicable";
}

const LEGAL_STATUS = new Set(["READY", "NOT_READY", "UNKNOWN"]);

/** Same legal enumerations as PR010 (lexis-readiness.mjs ROLES/MODES/PLATFORMS). */
export const DIAG_ROLES = Object.freeze(["edge", "gate"]);
export const DIAG_MODES = Object.freeze(["fixed-port", "system-forward"]);
export const DIAG_PLATFORMS = Object.freeze(["linux", "windows", "android", "unknown"]);
export const DIAG_LEAF_KINDS = Object.freeze([
  "liveness", "static", "reachability", "session", "listeners",
  "takeover", "dns", "windowsWintun", "androidVpn",
]);
const ROLE_SET = new Set(DIAG_ROLES);
const MODE_SET = new Set(DIAG_MODES);
const PLATFORM_SET = new Set(DIAG_PLATFORMS);

export function isLegalReportContext(report) {
  return !!(
    report &&
    typeof report === "object" &&
    ROLE_SET.has(report.role) &&
    MODE_SET.has(report.mode) &&
    PLATFORM_SET.has(report.platform)
  );
}

/**
 * Same table as PR010 computedApplicability for a legal role/mode/platform.
 * Does not silently default illegal mode to fixed-port or platform to unknown;
 * evaluateEvidence rejects illegal context before consulting this table.
 */
export function expectedApplicability(kind, { role, mode, platform } = {}) {
  switch (kind) {
    case "liveness":
    case "static":
    case "reachability":
    case "session":
    case "listeners":
      return "required";
    case "takeover":
      return mode === "system-forward" ? "required" : "not_applicable";
    case "dns":
      return mode === "system-forward" && platform === "linux" ? "required" : "not_applicable";
    case "windowsWintun":
      return mode === "system-forward" && platform === "windows" ? "required" : "not_applicable";
    case "androidVpn":
      return mode === "system-forward" && platform === "android" ? "required" : "not_applicable";
    default:
      return "required";
  }
}

function preferInProcessLeaf(leaves, pred) {
  const hits = (leaves || []).filter((l) => l && pred(l));
  return hits.find((l) => l.source === "in_process") || hits[0] || null;
}

function leafOf(report, path) {
  if (!report || typeof report !== "object") return null;
  let cur = report;
  for (const p of path.split(".")) {
    if (!cur || typeof cur !== "object") return null;
    cur = cur[p];
  }
  return cur && typeof cur === "object" ? cur : null;
}

function isStandingUnverifiedPlatformUnknown(leaf) {
  if (!leaf || leaf.applicability !== "required" || leaf.status !== "UNKNOWN") return false;
  if (leaf.source !== "in_process") return false;
  const field = leaf.field || leaf.id || "";
  const isWintun = field === "datapath.windowsWintun" || field === "windowsWintun";
  const isAndroid = field === "datapath.androidVpn" || field === "androidVpn";
  if (isWintun && leaf.reasonCode === "wintun_unverified_not_run") return true;
  if (isAndroid && leaf.reasonCode === "android_vpn_not_ready") return true;
  return false;
}

function aggregateRequired(leaves) {
  const required = leaves.filter((l) => l && l.applicability === "required");
  if (required.length === 0) {
    return { status: "not_applicable", reasonCode: "path_not_applicable", applicability: "not_applicable" };
  }
  if (required.some((l) => l.status === "NOT_READY")) {
    const hit = preferInProcessLeaf(required, (l) => l.status === "NOT_READY");
    return { status: "NOT_READY", reasonCode: hit.reasonCode || "layer_not_ready", applicability: "required" };
  }
  if (required.some((l) => l.status !== "READY")) {
    const hit = preferInProcessLeaf(required, (l) => l.status !== "READY");
    return { status: "UNKNOWN", reasonCode: hit?.reasonCode || "layer_unknown", applicability: "required" };
  }
  return { status: "READY", reasonCode: "path_ready", applicability: "required" };
}

function aggregateServiceBehindNat(leaves) {
  // R8-O1: standing in-process UNKNOWN on the platform VPN leaves must not, by
  // itself, keep service_behind_nat from READY once the other required leaves
  // have recovered. Explicit NOT_READY on those leaves still fails the path.
  const required = (leaves || []).filter((l) => l && l.applicability === "required");
  const decisive = required.filter((l) => !isStandingUnverifiedPlatformUnknown(l));
  return aggregateRequired(decisive.length ? decisive : required);
}

function pickLeaf(report, field, extras = []) {
  const leaf = leafOf(report, field) || {};
  const out = {
    field,
    applicability: leaf.applicability,
    status: leaf.status,
    reasonCode: leaf.reasonCode,
    source: leaf.source,
    observedAtMonoMs: isSafeNonNegInt(leaf.observedAtMonoMs) ? leaf.observedAtMonoMs : null,
    expiresAtMonoMs: isSafeNonNegInt(leaf.expiresAtMonoMs) ? leaf.expiresAtMonoMs : null,
    ownerGeneration: isSafeNonNegInt(leaf.ownerGeneration) ? leaf.ownerGeneration : null,
    generation: isSafeNonNegInt(leaf.generation) ? leaf.generation : null,
  };
  for (const k of extras) {
    if (isSafeNonNegInt(leaf[k])) out[k] = leaf[k];
  }
  return out;
}

/**
 * Sole evidence-trust entry. Default-deny pure function.
 * Report production requires evidenceClass === "IN_PROCESS" exactly.
 * Illegal or missing role/mode/platform rejects the whole report (context_invalid).
 * Leaf valid: written applicability must equal expectedApplicability(kind, ctx);
 * status is READY/NOT_READY/UNKNOWN; not_applicable pairs only with UNKNOWN.
 * liveness/static (and any kind whose table value is required) must be required.
 * Trusted: required leaves need source === "in_process" (unchanged).
 * Computed not_applicable leaves in the legal {not_applicable, UNKNOWN} shape
 * accept in_process or not_run only when the report is anchored
 * (production && contextOk && isSafeNonNegInt(ownerGeneration) &&
 * liveness.source === "in_process"). Fixture and unanchored reports stay untrusted
 * for those leaves.
 * A path is UNKNOWN and untrusted if any of its leaves is not valid or not trusted.
 */
export function evaluateEvidence(report = {}) {
  const evidenceClass = report && typeof report === "object" ? report.evidenceClass : undefined;
  const production = evidenceClass === "IN_PROCESS";
  const contextOk = isLegalReportContext(report);
  const ownerGeneration = report && typeof report === "object" ? report.ownerGeneration : undefined;
  const livenessSource = ((report && typeof report === "object" && report.liveness) || {}).source;
  // Anchored reports are production, have a legal context, an integer ownerGeneration,
  // and an in_process liveness leaf. Only then may computed not_applicable leaves be trusted.
  const anchored = production && contextOk && isSafeNonNegInt(ownerGeneration) && livenessSource === "in_process";
  let reason = "context_invalid";
  if (contextOk && !production) reason = "non_production";
  else if (contextOk && production && !anchored) reason = "context_unanchored";
  else if (contextOk && production && anchored) reason = "IN_PROCESS";
  const reportEval = {
    production,
    trusted: production && contextOk,
    reason,
    evidenceClass,
    contextOk,
    anchored,
  };
  const ctx = contextOk ? { role: report.role, mode: report.mode, platform: report.platform } : null;

  function evalOne(id, field, extras = [], { kind } = {}) {
    const leafKind = kind || id;
    const raw = pickLeaf(report, field, extras);
    const expected = contextOk ? expectedApplicability(leafKind, ctx) : null;
    const statusOk = LEGAL_STATUS.has(raw.status);
    const shapeNa = raw.applicability === "not_applicable" && raw.status === "UNKNOWN";
    let valid = true;
    if (!contextOk) valid = false;
    else if (raw.applicability !== expected) valid = false;
    if (!statusOk) valid = false;
    if (expected === "not_applicable" && raw.status !== "UNKNOWN") valid = false;
    if (raw.applicability === "not_applicable" && raw.status !== "UNKNOWN") valid = false;
    let trusted = false;
    if (contextOk && expected === "not_applicable" && shapeNa) {
      trusted = anchored && (raw.source === "in_process" || raw.source === "not_run");
    } else if (contextOk && expected === "required") {
      trusted = raw.source === "in_process";
    }
    return { id, ...raw, valid, trusted, expectedApplicability: expected };
  }

  const liveness = evalOne("liveness", "liveness", [], { schemaRequired: true });
  const staticLeaf = evalOne("static", "static", [], { schemaRequired: true });
  const sessionForService = evalOne("session", "session", ["inboundEstablishedCount"]);
  const sessionForEgress = evalOne("session", "session", ["outboundEstablishedCount", "outboundPendingCount"]);
  const listeners = evalOne("listeners", "datapath.listeners", ["count"]);
  const takeover = evalOne("takeover", "datapath.takeover", []);
  const windowsWintun = evalOne("windowsWintun", "datapath.windowsWintun", []);
  const androidVpn = evalOne("androidVpn", "datapath.androidVpn", []);
  const dns = evalOne("dns", "datapath.dns", []);
  const reachRaw = evalOne("reachability", "reachability", []);
  const reachability = {
    ...reachRaw,
    independent: isIndependentReachabilitySource(reachRaw.source),
  };

  function evalPath(id, layers, leaves, aggregate = aggregateRequired) {
    const allValid = leaves.every((l) => l.valid);
    const allTrusted = leaves.every((l) => l.trusted);
    const trustedNotReady = leaves.some((l) => l.trusted && l.status === "NOT_READY");
    if (!allValid || !allTrusted) {
      return {
        id,
        layers,
        leaves,
        trusted: false,
        applicability: "required",
        status: "UNKNOWN",
        reasonCode: allValid ? "layer_evidence_not_in_process" : "applicability_invalid",
        trustedNotReady,
      };
    }
    return { id, layers, leaves, trusted: true, trustedNotReady, ...aggregate(leaves) };
  }

  const paths = {
    service_behind_nat: evalPath("service_behind_nat", ["C", "D"], [
      sessionForService, listeners, takeover, windowsWintun, androidVpn,
    ], aggregateServiceBehindNat),
    egress: evalPath("egress", ["C"], [sessionForEgress]),
    dns: evalPath("dns", ["D"], [dns]),
  };

  const layerLeaves = [
    liveness, staticLeaf, sessionForService, listeners, takeover, windowsWintun, androidVpn, dns,
  ];

  return {
    report: reportEval,
    leaves: {
      liveness,
      static: staticLeaf,
      session: sessionForService,
      listeners,
      takeover,
      dns,
      windowsWintun,
      androidVpn,
      reachability,
    },
    paths,
    layerLeaves,
  };
}

function classifyPathsFromEvidence(ev) {
  return {
    service_behind_nat: ev.paths.service_behind_nat,
    egress: ev.paths.egress,
    dns: ev.paths.dns,
    liveness: { layers: ["A"], ...ev.leaves.liveness },
    static: { layers: ["B"], ...ev.leaves.static },
    reachability: { layers: ["E"], ...ev.leaves.reachability },
  };
}

export function classifyPaths(report = {}) {
  return classifyPathsFromEvidence(evaluateEvidence(report));
}

function healthVerdictFromEvidence(ev) {
  if (!ev.report.contextOk) {
    return {
      healthy: false,
      status: "UNKNOWN",
      reasonCode: ev.report.reason || "context_invalid",
      endToEndHealthAllowed: false,
    };
  }
  const e = ev.leaves.reachability;
  const eReason = e.reasonCode || "NOT_RUN";
  if (e.status !== "READY") {
    return {
      healthy: false,
      status: "UNKNOWN",
      reasonCode: eReason === "NOT_RUN" || eReason === "no_independent_evidence" ? "reachability_unknown" : eReason || "reachability_unknown",
      endToEndHealthAllowed: false,
    };
  }
  if (!ev.report.production || !e.independent) {
    return {
      healthy: false,
      status: "UNKNOWN",
      reasonCode: "reachability_not_independent",
      endToEndHealthAllowed: false,
    };
  }
  const leaves = ev.layerLeaves;
  if (leaves.some((l) => !l.valid)) {
    return {
      healthy: false,
      status: "UNKNOWN",
      reasonCode: "applicability_invalid",
      endToEndHealthAllowed: false,
    };
  }
  if (leaves.some((l) => !l.trusted)) {
    return {
      healthy: false,
      status: "UNKNOWN",
      reasonCode: "layer_evidence_not_in_process",
      endToEndHealthAllowed: false,
    };
  }
  const requiredPaths = PATH_IDS.map((id) => ev.paths[id]).filter((p) => p.applicability === "required");
  if (requiredPaths.length === 0) {
    return {
      healthy: false,
      status: "UNKNOWN",
      reasonCode: "no_required_path",
      endToEndHealthAllowed: false,
    };
  }
  const globals = [ev.leaves.liveness, ev.leaves.static, ...requiredPaths];
  if (globals.some((l) => l.status === "NOT_READY")) {
    return { healthy: false, status: "NOT_READY", reasonCode: "layer_not_ready", endToEndHealthAllowed: true };
  }
  if (globals.some((l) => l.status !== "READY")) {
    return { healthy: false, status: "UNKNOWN", reasonCode: "layer_unknown", endToEndHealthAllowed: true };
  }
  return { healthy: true, status: "READY", reasonCode: "all_required_ready", endToEndHealthAllowed: true };
}

export function healthVerdict(report = {}) {
  return healthVerdictFromEvidence(evaluateEvidence(report));
}

function normalizeProbeReason(raw) {
  return String(raw == null ? "" : raw).trim().toLowerCase().replace(/[\s-]+/g, "_");
}

export function classifyProbeOutcome(rec = {}) {
  if (PROBE_CLASSES.includes(rec.probeClass)) return rec.probeClass;
  const raw = rec.kind != null ? rec.kind
    : rec.reason != null ? rec.reason
    : rec.reasonCode != null ? rec.reasonCode
    : "";
  const key = normalizeProbeReason(raw);
  if (!key) return "missing_response";
  if (Object.prototype.hasOwnProperty.call(PROBE_REASON_CLASS, key)) {
    return PROBE_REASON_CLASS[key];
  }
  return "missing_response";
}

export function emptyProbeCounts() {
  return { observed_ok: 0, observed_failure: 0, missing_response: 0, invalid_probe: 0 };
}

export function countProbeOutcomes(outcomes = []) {
  const counts = emptyProbeCounts();
  for (const rec of outcomes) {
    const cls = classifyProbeOutcome(rec);
    if (counts[cls] != null) counts[cls] += 1;
  }
  return counts;
}

export function displayNameFromPath(input) {
  const text = String(input == null ? "" : input);
  if (!text) return "[path]";
  if (/[\\/]$/.test(text)) return "[path]";
  const unc = /^[\\/]{2}/.test(text);
  const parts = text.replace(/\\/g, "/").split("/").filter((seg) => seg !== "");
  if (parts.length === 0) return "[path]";
  const last = parts[parts.length - 1];
  if (!last || last === "." || last === "..") return "[path]";
  if (unc && parts.length <= 2) return "[path]";
  if (/[\\/]/.test(last)) return "[path]";
  return last;
}

export function stripAbsolutePaths(text) {
  const src = String(text == null ? "" : text);
  const name = (p) => {
    const n = displayNameFromPath(p);
    return n || "[path]";
  };
  // Quoted paths first (POSIX, drive-letter, and UNC; spaces and non-ASCII allowed).
  let out = src.replace(/(['"])((?:\\\\[^'"]+)|(?:\/\/[^'"]+)|(?:[A-Za-z]:[\\/][^'"]+)|(?:\/[^'"]+))\1/g, (_, q, p) => `${q}${name(p)}${q}`);
  // Unquoted UNC (\\server\share\... or //server/share/...), segments may contain spaces or non-ASCII.
  out = out.replace(/\\\\[^\\\n'"]+(?:\\[^\\\n'"]+)+/g, name);
  out = out.replace(/\/\/[^\/\n'"]+(?:\/[^\/\n'"]+)+/g, name);
  // Unquoted drive-letter and POSIX absolute paths; segments may contain spaces or non-ASCII.
  out = out.replace(/[A-Za-z]:(?:[\\/][^\\/\n'"]+)+|(?:\/[^\/\n'"]+)+/g, name);
  return out;
}

function normalizeSecrets(tokens) {
  const raw = tokens == null ? [] : Array.isArray(tokens) ? tokens : [tokens];
  const out = [];
  for (const item of raw) {
    if (item == null) continue;
    let s = String(item);
    if (s.length > DEFAULT_LIMITS.maxSecretLength) s = s.slice(0, DEFAULT_LIMITS.maxSecretLength);
    if (s) out.push(s);
    if (out.length >= DEFAULT_LIMITS.maxSecrets) break;
  }
  return out;
}

export function redactTokenSubstrings(text, tokens) {
  const list = normalizeSecrets(tokens);
  const src = String(text == null ? "" : text);
  if (!list.length) return src;
  const ranges = [];
  for (const token of list) {
    const min = token.length < 4 ? token.length : 4;
    if (min <= 0) continue;
    for (let len = token.length; len >= min; len--) {
      for (let i = 0; i + len <= token.length; i++) {
        const piece = token.slice(i, i + len);
        let from = 0;
        while (from <= src.length) {
          const at = src.indexOf(piece, from);
          if (at < 0) break;
          ranges.push([at, at + piece.length]);
          from = at + 1;
        }
      }
    }
  }
  if (!ranges.length) return src;
  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [];
  for (const [s, e] of ranges) {
    const last = merged[merged.length - 1];
    if (!last || s > last[1]) merged.push([s, e]);
    else if (e > last[1]) last[1] = e;
  }
  let out = "";
  let cur = 0;
  for (const [s, e] of merged) {
    out += src.slice(cur, s);
    out += "[redacted]";
    cur = e;
  }
  return out + src.slice(cur);
}

export function redactDiagText(text, { tokens = [], peerRawKeys = [] } = {}) {
  const secrets = [...normalizeSecrets(tokens), ...normalizeSecrets(peerRawKeys)];
  return redactTokenSubstrings(stripAbsolutePaths(String(text == null ? "" : text)), secrets);
}

function mapPeerRef(raw, map) {
  if (raw == null) return null;
  const s = String(raw);
  if (/^p[0-9]+$/.test(s)) return s;
  if (map.has(s)) return map.get(s);
  const ref = `p${map.size + 1}`;
  map.set(s, ref);
  return ref;
}

export function sanitizeDiagEvent(event = {}, { tokens = [], peerRawKeys = [] } = {}, peerMap = new Map()) {
  const out = { schema: DIAG_SCHEMA };
  const secrets = [...normalizeSecrets(tokens), ...normalizeSecrets(peerRawKeys)];
  for (const key of EVENT_FIELDS) {
    if (key === "schema") continue;
    if (!(key in event) || event[key] == null) continue;
    if (key === "ref") {
      const ref = mapPeerRef(event.ref, peerMap);
      if (ref) out.ref = ref;
      continue;
    }
    if (key === "counts") {
      const c = event.counts && typeof event.counts === "object" ? event.counts : {};
      const counts = emptyProbeCounts();
      for (const k of PROBE_CLASSES) {
        if (isSafeNonNegInt(c[k])) counts[k] = c[k];
      }
      out.counts = counts;
      continue;
    }
    if (key === "atMonoMs" || key === "eventId" || key === "ownerGeneration" || key === "generation") {
      if (isSafeNonNegInt(event[key])) out[key] = event[key];
      continue;
    }
    out[key] = redactDiagText(String(event[key]), { tokens: secrets });
  }
  for (const [k, v] of Object.entries(out)) {
    if (typeof v === "string") out[k] = redactTokenSubstrings(v, secrets);
  }
  return out;
}

export function createMemoryReceiver({ limit = DEFAULT_LIMITS.eventLogLimit } = {}) {
  const cap = isSafeNonNegInt(limit) && limit > 0 ? Math.min(limit, DEFAULT_LIMITS.eventLogLimit) : DEFAULT_LIMITS.eventLogLimit;
  const events = [];
  let nextId = 1;
  return {
    kind: "memory",
    push(event) {
      const ev = { ...event, eventId: isSafeNonNegInt(event?.eventId) ? event.eventId : nextId++ };
      events.push(ev);
      while (events.length > cap) events.shift();
      return ev;
    },
    events() {
      return events.map((e) => ({ ...e }));
    },
    clear() {
      events.length = 0;
    },
    size() {
      return events.length;
    },
  };
}

function conditionKeyState(states, key, active, nowMonoMs, holdMs) {
  const prev = states.get(key) || { active: false, since: null, held: false };
  if (!isSafeNonNegInt(nowMonoMs)) return { ...prev, ready: false };
  if (!active) {
    const next = { active: false, since: null, held: false };
    states.set(key, next);
    return { ...next, ready: false };
  }
  const since = prev.active && isSafeNonNegInt(prev.since) ? prev.since : nowMonoMs;
  const held = nowMonoMs - since >= holdMs;
  const next = { active: true, since, held };
  states.set(key, next);
  return { ...next, ready: held };
}

export function createAlertEngine(opts = {}) {
  const enabled = opts.enabled === true && opts.alertsEnabled === true;
  const fireHoldMs = isSafeNonNegInt(opts.fireHoldMs) ? opts.fireHoldMs : 30_000;
  const clearHoldMs = isSafeNonNegInt(opts.clearHoldMs) ? opts.clearHoldMs : 60_000;
  if (!(clearHoldMs > fireHoldMs)) {
    return {
      enabled: false,
      rejected: "clearHoldMs_must_exceed_fireHoldMs",
      step() {
        return { rejected: "clearHoldMs_must_exceed_fireHoldMs", fired: [], cleared: [], verdict: null };
      },
    };
  }
  const limits = capLimits(opts.limits || {});
  const allowedRuleIds = Array.isArray(opts.allowedRuleIds) ? new Set(opts.allowedRuleIds) : null;
  const receiver = opts.receiver || createMemoryReceiver({ limit: limits.eventLogLimit });
  const fireState = new Map();
  const clearState = new Map();
  const firing = new Map();
  const peerMap = new Map();
  let probeHistory = [];

  function emit(action, rec, secrets, nowMonoMs, wall) {
    return receiver.push(sanitizeDiagEvent({
      schema: DIAG_SCHEMA,
      kind: action === "fire" ? "alert_fired" : "alert_cleared",
      action,
      ruleId: rec.ruleId,
      path: rec.path,
      status: rec.status,
      reasonCode: rec.reasonCode,
      atMonoMs: nowMonoMs,
      observedAtWall: wall,
      ownerGeneration: rec.ownerGeneration,
      generation: rec.generation,
      ref: rec.ref,
      probeClass: rec.probeClass,
      counts: rec.counts,
    }, secrets, peerMap));
  }

  return {
    enabled,
    fireHoldMs,
    clearHoldMs,
    step(input = {}) {
      const nowMonoMs = input.nowMonoMs;
      const wall = typeof input.observedAtWall === "string" ? input.observedAtWall : undefined;
      const secrets = { tokens: input.tokens || [], peerRawKeys: input.peerRawKeys || [] };
      const report = input.report || {};
      const ev = evaluateEvidence(report);
      const verdict = healthVerdictFromEvidence(ev);
      const paths = classifyPathsFromEvidence(ev);
      const incoming = Array.isArray(input.probeOutcomes) ? input.probeOutcomes : [];
      probeHistory = probeHistory.concat(incoming.map((r) => ({ ...r, probeClass: classifyProbeOutcome(r) })));
      if (probeHistory.length > limits.probeWindow) probeHistory = probeHistory.slice(-limits.probeWindow);
      const counts = countProbeOutcomes(probeHistory);

      if (!enabled || !isSafeNonNegInt(nowMonoMs)) {
        return { fired: [], cleared: [], verdict, counts, paths, skipped: !enabled ? "disabled" : "nowMonoMs_required" };
      }

      const fired = [];
      const cleared = [];
      const candidates = [];

      // Fire policy (conservative, documented in DESIGN): a production report
      // fires when any trusted leaf in the rule is NOT_READY, even if
      // applicability is invalid. Non-production reports never fire or clear.
      // Clear: every leaf in the rule is valid and trusted, and the path/layer
      // is READY or the path is legally not_applicable.
      for (const path of PATH_IDS) {
        const p = ev.paths[path];
        const wantFire = ev.report.production && p.leaves.some((l) => l.trusted && l.status === "NOT_READY");
        const wantClear = ev.report.production && p.trusted && (p.status === "READY" || p.applicability === "not_applicable");
        const hit = preferInProcessLeaf(p.leaves, (l) => l && l.trusted && l.status === "NOT_READY") || p;
        candidates.push({
          ruleId: `path_not_ready:${path}`,
          path,
          wantFire,
          wantClear,
          status: p.status,
          reasonCode: hit.reasonCode,
        });
      }
      const b = ev.leaves.static;
      candidates.push({
        ruleId: "static_not_ready",
        wantFire: ev.report.production && b.trusted && b.status === "NOT_READY",
        wantClear: ev.report.production && b.valid && b.trusted && b.status === "READY",
        status: b.status,
        reasonCode: b.reasonCode,
      });
      const a = ev.leaves.liveness;
      candidates.push({
        ruleId: "liveness_not_ready",
        wantFire: ev.report.production && a.trusted && a.status === "NOT_READY",
        wantClear: ev.report.production && a.valid && a.trusted && a.status === "READY",
        status: a.status,
        reasonCode: a.reasonCode,
      });
      const recent = incoming.map((r) => classifyProbeOutcome(r));
      const onlyMissing = recent.length > 0 && recent.every((c) => c === "missing_response");
      const anyInvalid = recent.some((c) => c === "invalid_probe");
      const anyOk = recent.some((c) => c === "observed_ok");
      candidates.push({
        ruleId: "probe_unknown",
        wantFire: onlyMissing,
        wantClear: !onlyMissing && (anyOk || recent.length === 0),
        status: "UNKNOWN",
        reasonCode: "missing_response",
        probeClass: "missing_response",
        counts,
      });
      candidates.push({
        ruleId: "probe_invalid",
        wantFire: anyInvalid,
        wantClear: !anyInvalid,
        status: "UNKNOWN",
        reasonCode: "invalid_probe",
        probeClass: "invalid_probe",
        counts,
      });

      const e2eAllowed = verdict.healthy === true && verdict.endToEndHealthAllowed === true;
      candidates.push({
        ruleId: "e2e_healthy",
        wantFire: e2eAllowed,
        wantClear: !e2eAllowed && firing.has("e2e_healthy"),
        status: e2eAllowed ? "READY" : verdict.status,
        reasonCode: e2eAllowed ? "all_required_ready" : verdict.reasonCode,
      });

      for (const rec of candidates) {
        if (allowedRuleIds && !allowedRuleIds.has(rec.ruleId)) continue;
        const isOn = firing.has(rec.ruleId);
        if (!isOn && rec.wantFire) {
          if (firing.size >= limits.maxAlerts) continue;
          const st = conditionKeyState(fireState, rec.ruleId, true, nowMonoMs, fireHoldMs);
          clearState.delete(rec.ruleId);
          if (st.ready) {
            firing.set(rec.ruleId, true);
            fireState.delete(rec.ruleId);
            fired.push(emit("fire", rec, secrets, nowMonoMs, wall));
          }
        } else if (!rec.wantFire) {
          fireState.delete(rec.ruleId);
        }
        if (isOn && rec.wantClear) {
          const st = conditionKeyState(clearState, rec.ruleId, true, nowMonoMs, clearHoldMs);
          if (st.ready) {
            firing.delete(rec.ruleId);
            clearState.delete(rec.ruleId);
            cleared.push(emit("clear", rec, secrets, nowMonoMs, wall));
          }
        } else if (isOn && !rec.wantClear) {
          clearState.delete(rec.ruleId);
        }
      }

      return { fired, cleared, verdict, counts, paths, firing: [...firing.keys()] };
    },
    receiver,
    firing() {
      return [...firing.keys()];
    },
  };
}

export function staticImportSurvey(sourceText) {
  const src = String(sourceText || "");
  const forbidden = ["net", "dgram", "dns", "http", "https", "http2", "tls", "child_process", "undici"];
  const imports = [];
  const addSpec = (spec) => {
    if (spec != null && spec !== "") imports.push(String(spec));
  };
  const fromRe = /\b(?:import|export)\s(?:[\s\S]*?\s)?from\s*["']([^"']+)["']/g;
  const sideRe = /\bimport\s*["']([^"']+)["']/g;
  const dynRe = /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;
  const dynTplRe = /\bimport\s*\(\s*`([^`$]+)`\s*\)/g;
  const reqRe = /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g;
  for (const re of [fromRe, sideRe, dynRe, dynTplRe, reqRe]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(src))) addSpec(m[1]);
  }
  const hits = [];
  for (const spec of imports) {
    const base = spec.replace(/^node:/, "").split("/")[0];
    if (forbidden.includes(base) || forbidden.includes(spec)) hits.push(spec);
  }
  const fetchHits = [];
  const call = ["fet", "ch"].join("");
  if (new RegExp("(^|[^.\\w])" + call + "\\s*\\(").test(src)) fetchHits.push(call + "(");
  if (new RegExp("(?:globalThis|global|window)\\s*\\.\\s*" + call + "\\b").test(src)) fetchHits.push("global." + call);
  if (new RegExp("\\b(?:const|let|var)\\s+\\w+\\s*=\\s*" + call + "\\b").test(src)) fetchHits.push(call + " alias");
  const brack = new RegExp(
    "(?:globalThis|global|window)\\s*\\[\\s*(?:['\"]" + call + "['\"]|['\"]fet['\"]\\s*\\+\\s*['\"]ch['\"])",
  );
  if (brack.test(src)) fetchHits.push("bracket " + call);
  const wordHit = (parts, label) => {
    const name = parts.join("");
    if (new RegExp("\\b" + name + "\\b").test(src)) fetchHits.push(label || name);
  };
  wordHit(["Web", "Socket"]);
  wordHit(["Event", "Source"]);
  wordHit(["XMLHttp", "Request"]);
  wordHit(["create", "Require"]);
  const nf = ["node-", call].join("");
  const nq = String.fromCharCode(34) + nf + String.fromCharCode(34);
  const nq2 = String.fromCharCode(39) + nf + String.fromCharCode(39);
  if (src.includes("from") && (src.includes(nq) || src.includes(nq2))) fetchHits.push(nf);
  if (src.includes("require") && (src.includes(nq) || src.includes(nq2))) fetchHits.push(nf);
  if (/\bfrom\s+["']undici["']/.test(src) || /\brequire\s*\(\s*["']undici["']\s*\)/.test(src) || /\bimport\s*\(\s*["']undici["']\s*\)/.test(src)) {
    fetchHits.push("undici");
  }
  return { imports, forbiddenHits: hits, fetchHits, ok: hits.length === 0 && fetchHits.length === 0 };
}


/** Alert rule ids that the production agent wiring may emit. Path-class rules are included; e2e_healthy is not. */
export const WIRED_ALERT_RULE_IDS = Object.freeze([
  "liveness_not_ready",
  "static_not_ready",
  "path_not_ready:egress",
  "path_not_ready:dns",
  "path_not_ready:service_behind_nat",
]);

function isExplicitTrue(value) {
  return value === true;
}

/**
 * Strict enablement for production wiring. Missing or illegal switches stay off.
 * probes.enabled / notify.external have no effect and never enable this path.
 */
export function diagWiringIntent(config = {}) {
  const diag = config && typeof config === "object" ? config.diag : undefined;
  if (!diag || typeof diag !== "object" || Array.isArray(diag)) {
    return { enabled: false, reason: "missing", fireHoldMs: 30_000, clearHoldMs: 60_000 };
  }
  const alerts = diag.alerts && typeof diag.alerts === "object" && !Array.isArray(diag.alerts) ? diag.alerts : {};
  if (!isExplicitTrue(diag.enabled)) {
    return { enabled: false, reason: "diag_disabled", fireHoldMs: 30_000, clearHoldMs: 60_000 };
  }
  if (!isExplicitTrue(alerts.enabled)) {
    return { enabled: false, reason: "alerts_disabled", fireHoldMs: 30_000, clearHoldMs: 60_000 };
  }
  if (alerts.localReceiver !== "memory") {
    return { enabled: false, reason: "receiver_not_memory", fireHoldMs: 30_000, clearHoldMs: 60_000 };
  }
  const fireHoldMs = alerts.fireHoldMs === undefined ? 30_000 : alerts.fireHoldMs;
  const clearHoldMs = alerts.clearHoldMs === undefined ? 60_000 : alerts.clearHoldMs;
  if (!isSafeNonNegInt(fireHoldMs) || !isSafeNonNegInt(clearHoldMs) || !(clearHoldMs > fireHoldMs)) {
    return { enabled: false, reason: "illegal_hold", fireHoldMs: 30_000, clearHoldMs: 60_000 };
  }
  return { enabled: true, reason: "enabled", fireHoldMs, clearHoldMs };
}

function emptyStep(reason) {
  return { skipped: reason, fired: [], cleared: [], firing: [] };
}

/**
 * In-process diagnostic session for the agent. No HTTP, no probes, no notify, no files.
 * When not explicitly enabled, observe is a no-op.
 */
export function createAgentDiagWiring(config = {}) {
  const intent = diagWiringIntent(config);
  if (!intent.enabled) {
    return {
      enabled: false,
      reason: intent.reason,
      observe() {
        return emptyStep(intent.reason);
      },
      events() {
        return [];
      },
      firing() {
        return [];
      },
    };
  }
  const receiver = createMemoryReceiver();
  const engine = createAlertEngine({
    enabled: true,
    alertsEnabled: true,
    fireHoldMs: intent.fireHoldMs,
    clearHoldMs: intent.clearHoldMs,
    receiver,
    allowedRuleIds: WIRED_ALERT_RULE_IDS,
  });
  return {
    enabled: true,
    reason: "enabled",
    fireHoldMs: intent.fireHoldMs,
    clearHoldMs: intent.clearHoldMs,
    observe(input = {}) {
      try {
        return engine.step({
          report: input.report || {},
          nowMonoMs: input.nowMonoMs,
          observedAtWall: input.observedAtWall,
          tokens: input.tokens || [],
          peerRawKeys: input.peerRawKeys || [],
        });
      } catch {
        return { ...emptyStep("observe_error"), error: true };
      }
    },
    events() {
      return receiver.events();
    },
    firing() {
      return engine.firing();
    },
  };
}
