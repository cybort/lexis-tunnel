/**
 * PR007 report-source (r39): fail-closed structured failure reports.
 * Whitelist fields only. Never copy assertion actual/expected, tokens,
 * private keys, raw config JSON, or arbitrary stderr fragments into
 * whitelist field values. file is a trusted inventory id/basename or "unknown".
 */
export const FAIL_REPORT_VERSION = "pr007-report-source-r39";

export const ALLOWED_FAIL_FIELDS = Object.freeze([
  "reportVersion",
  "file",
  "line",
  "column",
  "status",
  "signal",
  "errorCode",
  "stderrBytes",
  "stderrChars",
  "stderrLines",
  "stderrLinesOmitted",
  "assertionName",
  "redacted",
]);

/** Official lexis-ts paths the runner may spawn. file may only resolve to these. */
export const TRUSTED_FAIL_SOURCE_IDS = Object.freeze([
  "src/lib/lexis/admit.test.ts",
  "src/lib/lexis/honey.test.ts",
  "src/lib/lexis/ip.test.ts",
  "src/lib/lexis/kdf.test.ts",
  "src/lib/lexis/native.test.ts",
  "src/lib/lexis/profile.test.ts",
  "src/lib/lexis/roundtrip.test.ts",
  "src/lib/lexis/v2/bb.test.ts",
  "src/lib/lexis/v2/bbk.test.ts",
  "src/lib/lexis/v2/bbx.test.ts",
  "src/lib/lexis/v2/dte-handshake.test.ts",
  "src/lib/lexis/v2/dte-interop.test.ts",
  "src/lib/lexis/v2/elligator.test.ts",
  "src/lib/lexis/v2/frame2.test.ts",
  "src/lib/lexis/v2/gate-alloc-golden.test.ts",
  "src/lib/lexis/v2/handshake2.test.ts",
  "src/lib/lexis/v2/handshake3.test.ts",
  "src/lib/lexis/v2/hctr2.test.ts",
  "src/lib/lexis/v2/model.test.ts",
  "src/lib/lexis/v2/policy.test.ts",
  "src/lib/lexis/v2/v4s.test.ts",
  "src/lib/lexis/v2/x25519-native.test.ts",
  "src/agent/dte-silent.test.ts",
  "src/agent/halfopen.test.ts",
]);

const SAFE_BASENAME = /^[A-Za-z0-9._-]+\.test\.(?:ts|mjs|js)$/;
const SAFE_REL_ID = /^(?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]+\.test\.(?:ts|mjs|js)$/;

const BASENAME_TO_IDS = (() => {
  const map = new Map();
  for (const id of TRUSTED_FAIL_SOURCE_IDS) {
    const base = id.slice(id.lastIndexOf("/") + 1);
    const list = map.get(base) || [];
    list.push(id);
    map.set(base, list);
  }
  return map;
})();

/**
 * Resolve a caller-supplied filename to a trusted inventory entry.
 * Does not read stderr. Rejects URLs, queries, encodings, absolute paths, and lookalikes.
 * Returns { id, basename } or null.
 */
export function resolveTrustedSource(filename) {
  if (filename == null) return null;
  let s = String(filename);
  if (!s || s !== String(filename)) return null;
  if (/[\0\s?#%]/.test(s)) return null;
  if (/\\/.test(s)) return null;
  if (s.includes("..")) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)) return null; // scheme / Windows drive
  if (s.startsWith("/")) return null;
  while (s.startsWith("./")) s = s.slice(2);
  if (!s) return null;
  if (SAFE_BASENAME.test(s)) {
    const ids = BASENAME_TO_IDS.get(s);
    if (ids && ids.length === 1) return { id: ids[0], basename: s };
    return null;
  }
  if (SAFE_REL_ID.test(s) && TRUSTED_FAIL_SOURCE_IDS.includes(s)) {
    return { id: s, basename: s.slice(s.lastIndexOf("/") + 1) };
  }
  return null;
}

/**
 * Line/column only from a stack frame whose path ends at the trusted basename
 * with no query/hash/encoding in that path. Never returns a basename from stderr.
 */
export function lineColumnFromTrustedFrame(stderr, basename) {
  if (!basename || !SAFE_BASENAME.test(basename)) return { line: null, column: null };
  const raw = String(stderr || "");
  const escaped = basename.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const frame = new RegExp(
    String.raw`(^|[\s(])(?:file://)?/?(?:[A-Za-z0-9._-]+/)*` + escaped + String.raw`:(\d+)(?::(\d+))?(?=[\s)]|$)`,
    "m",
  );
  const m = raw.match(frame);
  if (!m) return { line: null, column: null };
  const line = Number(m[2]);
  const column = m[3] != null ? Number(m[3]) : null;
  if (!Number.isInteger(line) || line < 1) return { line: null, column: null };
  if (column != null && (!Number.isInteger(column) || column < 0)) return { line, column: null };
  return { line, column };
}

const ASSERT_FIXED = new Set([
  "strictEqual",
  "ok",
  "match",
  "AssertionError",
]);

function assertionNameFrom(stderr) {
  const s = String(stderr || "");
  if (/Expected values to be strictly equal/.test(s)) return "strictEqual";
  if (/The expression evaluated to a falsy value/.test(s)) return "ok";
  if (/did not match the regular expression/.test(s)) return "match";
  if (/AssertionError/.test(s)) return "AssertionError";
  return "";
}

export function byteLen(text) {
  return Buffer.byteLength(String(text || ""), "utf8");
}

export function countCategories(text) {
  const s = String(text || "");
  return {
    lower: (s.match(/[a-z]/g) || []).length,
    upper: (s.match(/[A-Z]/g) || []).length,
    digit: (s.match(/[0-9]/g) || []).length,
    other: (s.match(/[^a-zA-Z0-9]/g) || []).length,
    distinct: new Set(s).size,
    length: s.length,
  };
}

export function buildFailReport({ status = null, signal = null, errorCode = "", stderr = "", filename = "" } = {}) {
  const raw = String(stderr || "");
  const lines = raw.split("\n");
  const trusted = resolveTrustedSource(filename);
  const file = trusted ? trusted.basename : "unknown";
  const loc = trusted ? lineColumnFromTrustedFrame(raw, trusted.basename) : { line: null, column: null };
  const assertionName = assertionNameFrom(raw);
  const report = {
    reportVersion: FAIL_REPORT_VERSION,
    file,
    line: loc.line,
    column: loc.column,
    status: status == null ? null : status,
    signal: signal == null ? null : String(signal),
    errorCode: errorCode ? String(errorCode) : "",
    stderrBytes: byteLen(raw),
    stderrChars: raw.length,
    stderrLines: lines.length,
    stderrLinesOmitted: 0,
    assertionName: ASSERT_FIXED.has(assertionName) ? assertionName : "",
    redacted: true,
  };
  return report;
}

export function formatFailReport(report) {
  const keys = ALLOWED_FAIL_FIELDS;
  const parts = ["fail-report"];
  for (const k of keys) {
    if (!Object.prototype.hasOwnProperty.call(report, k)) continue;
    const v = report[k];
    if (v === "" || v == null) continue;
    /* Values are already restricted: file is inventory basename or "unknown";
       line/column/status/counts are numbers; assertionName is a fixed set;
       never interpolate raw stderr slices. */
    if (k === "file") {
      const ok = v === "unknown" || SAFE_BASENAME.test(String(v));
      parts.push(ok ? `file=${v}` : "file=unknown");
      continue;
    }
    if (k === "assertionName" && !ASSERT_FIXED.has(String(v))) continue;
    parts.push(`${k}=${String(v)}`);
  }
  return parts.join(" ");
}

/** Fail-closed leak check against explicit canaries and common secret markers. */
export function reportContainsForbidden(text, canaries = []) {
  const s = String(text || "");
  for (const c of canaries) {
    if (c && s.includes(c)) return { leaked: true, kind: "canary" };
  }
  if (/BEGIN [A-Z ]*PRIVATE KEY/.test(s)) return { leaked: true, kind: "private_key_marker" };
  if (/\bactual:\s*'/.test(s) || /\bexpected:\s*'/.test(s) || /\bactual:\s*"/.test(s)) {
    return { leaked: true, kind: "assertion_actual_expected" };
  }
  return { leaked: false, kind: null };
}
