/**
 * PR-010 r6 in-memory static (B) classification.
 * Operates only on a already-loaded config object. No filesystem, unlock, or preflight.
 * Results never include paths, tokens, or raw exception text.
 */
import { heartbeatValidated, sanitizeReason } from "./lexis-readiness.mjs";

const STATIC_FAIL = new Set([
  "role_missing",
  "config_version_invalid",
  "config_token_insufficient",
  "config_reload_failed",
  "static_evidence_missing",
]);

/** Same 128-bit charset heuristic as the agent requireToken gate. Not a cryptographic proof. */
export function estimateTokenBits(token) {
  if (!token) return 0;
  const text = String(token);
  const s = new Set(text);
  let alphabet = 0;
  if (/[a-z]/.test(text)) alphabet += 26;
  if (/[A-Z]/.test(text)) alphabet += 26;
  if (/[0-9]/.test(text)) alphabet += 10;
  if (/[^a-zA-Z0-9]/.test(text)) alphabet += 20;
  if (alphabet < 10) alphabet = Math.max(s.size, 2);
  return Math.floor(text.length * Math.log2(alphabet));
}

export function sanitizeStaticReason(code, { ok = false } = {}) {
  if (ok) return "config_loaded";
  return STATIC_FAIL.has(code) ? code : "config_reload_failed";
}

/**
 * Classify an in-memory config object. Never reads files or returns secrets.
 * Heartbeat unvalidated is not a configuration failure: status is UNKNOWN, not NOT_READY.
 * @param {object|null|undefined} config
 * @returns {{ ok: boolean, status: "READY"|"UNKNOWN"|"NOT_READY", reasonCode: string }}
 */
export function classifyStaticConfig(config) {
  if (!config || typeof config !== "object") {
    return { ok: false, status: "NOT_READY", reasonCode: "config_reload_failed" };
  }
  if (config.version !== 1) {
    return { ok: false, status: "NOT_READY", reasonCode: "config_version_invalid" };
  }
  if (config.role !== "edge" && config.role !== "gate") {
    return { ok: false, status: "NOT_READY", reasonCode: "role_missing" };
  }
  const token = String(config.link?.token || "").trim();
  if (estimateTokenBits(token) < 128) {
    return { ok: false, status: "NOT_READY", reasonCode: "config_token_insufficient" };
  }
  if (!heartbeatValidated(config.heartbeatSec)) {
    return { ok: true, status: "UNKNOWN", reasonCode: "static_evidence_missing" };
  }
  return { ok: true, status: "READY", reasonCode: "config_loaded" };
}

/**
 * Local-log text for a hot-reload failure. Message only: no stack, no config object.
 * JSON engine snippets and Unexpected token characters are discarded.
 * A config filename such as lexis.config.json may appear; absolute paths are reduced to the basename.
 * Optional tokens (current or candidate config) and every substring of length >= 4 are replaced with [redacted].
 */
export function formatStaticReloadLog(err, tokens = []) {
  if (err == null) return "unknown_reload_error";
  const text = String(err && err.message != null ? err.message : err).replace(/\s+/g, " ").trim() || "unknown_reload_error";
  const list = normalizeReloadTokens(tokens);
  let out;
  if (isJsonParseLogError(err, text)) {
    out = "lexis.config.json JSON 语法错误";
    const loc = extractJsonLocation(text);
    if (loc) out += loc;
  } else {
    out = stripAbsolutePathsToBasename(text);
  }
  return redactTokenSubstrings(out, list) || "unknown_reload_error";
}

function normalizeReloadTokens(tokens) {
  const raw = tokens == null ? [] : Array.isArray(tokens) ? tokens : [tokens];
  const out = [];
  for (const item of raw) {
    const s = item == null ? "" : String(item);
    if (s) out.push(s);
  }
  return out;
}

function isJsonParseLogError(err, text) {
  if (err && err.name === "SyntaxError") return true;
  if (typeof SyntaxError !== "undefined" && err instanceof SyntaxError) return true;
  return /is not valid JSON/.test(text) || /in JSON at position/.test(text);
}

function extractJsonLocation(text) {
  const m = text.match(/position\s+(\d+)(?:\s+\(line\s+(\d+)\s+column\s+(\d+)\))?/i);
  if (!m) return "";
  let loc = ` position ${m[1]}`;
  if (m[2] != null && m[3] != null) loc += ` (line ${m[2]} column ${m[3]})`;
  return loc;
}

/** Keep a filename such as lexis.config.json; drop directory prefixes including quoted absolute paths. */
function stripAbsolutePathsToBasename(text) {
  return text
    .replace(/(['"])((?:\/[A-Za-z0-9._-]+)+)\1/g, (_, q, p) => `${q}${p.slice(p.lastIndexOf("/") + 1)}${q}`)
    .replace(/((?:\/[A-Za-z0-9._-]+)+)/g, (p) => p.slice(p.lastIndexOf("/") + 1))
    .replace(/(['"])([A-Za-z]:\\(?:[^\\'"]+\\)+[^\\'"]+)\1/g, (_, q, p) => {
      const base = p.replace(/\\/g, "/");
      return `${q}${base.slice(base.lastIndexOf("/") + 1)}${q}`;
    });
}

function redactTokenSubstrings(text, tokens) {
  if (!tokens.length) return text;
  const ranges = [];
  for (const token of tokens) {
    if (token.length < 4) {
      let from = 0;
      while (from <= text.length) {
        const at = text.indexOf(token, from);
        if (at < 0) break;
        ranges.push([at, at + token.length]);
        from = at + 1;
      }
      continue;
    }
    for (let len = token.length; len >= 4; len--) {
      for (let i = 0; i + len <= token.length; i++) {
        const piece = token.slice(i, i + len);
        let from = 0;
        while (from <= text.length) {
          const at = text.indexOf(piece, from);
          if (at < 0) break;
          ranges.push([at, at + piece.length]);
          from = at + 1;
        }
      }
    }
  }
  if (!ranges.length) return text;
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
    out += text.slice(cur, s);
    out += "[redacted]";
    cur = e;
  }
  return out + text.slice(cur);
}

/** Synthetic fixture for tests. Not a real deployment token or path. */
export function syntheticStaticFixture(over = {}) {
  return {
    version: 1,
    role: "edge",
    mode: "fixed-port",
    heartbeatSec: 15,
    link: { token: "Aa1!" + "xY9q".repeat(20) },
    ...over,
    link: { token: "Aa1!" + "xY9q".repeat(20), ...(over.link || {}) },
  };
}

export { sanitizeReason };
