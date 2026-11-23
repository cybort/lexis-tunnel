/**
 * UNOFFICIAL DIAGNOSTIC. Not part of official npm (filename is not *.test.mjs).
 * Executes the predetermined plan in docs/DIAGNOSTIC-PLAN.md (written 2026-11-15 22:54:28 CST).
 * Whitelist metrics only. Does not print tokens, bytes, or config JSON.
 * Restores any getRandomValues injection. Does not change product defaults.
 */
import { webcrypto } from "node:crypto";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const require = createRequire(import.meta.url);

function loadProfile() {
  const jitiPath = join(root, "node_modules", "jiti", "lib", "jiti.cjs");
  const { createJiti } = require(jitiPath);
  const jiti = createJiti(join(root, "scripts/diag/pr007-profile-token-diag.mjs"));
  return jiti(join(root, "src/lib/lexis/profile.ts"));
}

const THRESHOLD = 128;
const MAX_CASES = 20;

/** Public synthetic strings (source only; reports use case-id). */
const STRINGS = {
  "S-EMPTY": "",
  "S-22-LOWER": "abcdefghijklmnopqrstuv",
  "S-22-UPPER": "ABCDEFGHIJKLMNOPQRSTUV",
  "S-22-MIXED": "AaBbCcDdEeFfGgHhIiJjKk",
  "S-22-ALNUM": "AaBbCcDdEeFfGgHhIiJjK0",
  "S-22-URL": "AaBbCcDdEeFfGgHhIiJj-_",
  "S-21-MIXED": "AaBbCcDdEeFfGgHhIiJjK",
  "S-23-MIXED": "AaBbCcDdEeFfGgHhIiJjKkL",
  "S-22-DIGIT": "0123456789012345678901",
  "S-1-A": "A",
  "S-22-OTHER": "----------------------",
  "S-22-MIXED-NUM-OTHER": "Aa0-Bb1_Cc2-Dd3_Ee4-Ff",
};

const BYTE_CASES = {
  "B-16-ZERO": new Uint8Array(16),
  "B-16-FF": new Uint8Array(16).fill(0xff),
  "B-16-INC": Uint8Array.from({ length: 16 }, (_, i) => i),
  "B-16-ASC": Uint8Array.from({ length: 16 }, (_, i) => 65 + (i % 26)),
  "B-16-ALT": Uint8Array.from({ length: 16 }, (_, i) => (i % 2 === 0 ? 0x00 : 0xff)),
  "B-16-A5": new Uint8Array(16).fill(0xa5),
  "B-16-5A": new Uint8Array(16).fill(0x5a),
  "B-16-SEQ2": Uint8Array.from({ length: 16 }, (_, i) => (i * 17) & 0xff),
};

function classesOf(s) {
  return {
    lower: (s.match(/[a-z]/g) || []).length,
    upper: (s.match(/[A-Z]/g) || []).length,
    digit: (s.match(/[0-9]/g) || []).length,
    other: (s.match(/[^a-zA-Z0-9]/g) || []).length,
    distinct: new Set(s).size,
    length: s.length,
  };
}

function alphabetOf(s) {
  if (!s) return 0;
  let alphabet = 0;
  if (/[a-z]/.test(s)) alphabet += 26;
  if (/[A-Z]/.test(s)) alphabet += 26;
  if (/[0-9]/.test(s)) alphabet += 10;
  if (/[^a-zA-Z0-9]/.test(s)) alphabet += 20;
  if (alphabet < 10) alphabet = Math.max(new Set(s).size, 2);
  return alphabet;
}

function encodeMint(raw) {
  let s = "";
  for (const b of raw) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function decodeMint(enc) {
  const pad = enc.length % 4 === 0 ? "" : "=".repeat(4 - (enc.length % 4));
  const b64 = enc.replaceAll("-", "+").replaceAll("_", "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function metricLine(row) {
  const keys = [
    "caseId", "kind", "requestBytes", "encodedLength", "b64urlOk", "decodedLength",
    "lower", "upper", "digit", "other", "distinct", "alphabet", "estimateBits",
    "thresholdBits", "cmp", "issuesHas128", "injectionRestored",
  ];
  return keys.filter((k) => row[k] !== undefined && row[k] !== "").map((k) => `${k}=${row[k]}`).join(" ");
}

function containsToken(text, token) {
  return token && token.length > 0 && String(text).includes(token);
}

console.log("UNOFFICIAL DIAGNOSTIC pr007-profile-token-diag");
console.log("plan=docs/DIAGNOSTIC-PLAN.md written 2026-11-15 22:54:28 CST");
console.log("not official; does not rewrite F-BB F-EQ F-TB; no token/config/private key output");

const { estimateTokenBits, mintHandshakeToken, profileIssues, normalizeProfile } = loadProfile();
const rows = [];
let leak = false;
let productChangeNeeded = false;

for (const [caseId, s] of Object.entries(STRINGS)) {
  if (rows.length >= MAX_CASES) break;
  const cat = classesOf(s);
  const alphabet = alphabetOf(s);
  const estimateBits = estimateTokenBits(s);
  const cmp = estimateBits < THRESHOLD ? "lt" : estimateBits === THRESHOLD ? "eq" : "gt";
  let issuesHas128 = null;
  if (s) {
    const p = normalizeProfile({ role: "gate", link: { token: s } });
    const issues = profileIssues(p);
    issuesHas128 = issues.some((item) => item.includes("128"));
    const dumped = JSON.stringify({ issues, link: p.link });
    if (containsToken(dumped, s) && false) {
      /* we do not print dumped; check our metric line instead */
    }
  }
  const row = {
    caseId, kind: "string", encodedLength: cat.length, b64urlOk: null, decodedLength: null,
    ...cat, alphabet, estimateBits, thresholdBits: THRESHOLD, cmp, issuesHas128,
  };
  const line = metricLine(row);
  if (s && containsToken(line, s) && s.length >= 8) {
    leak = true;
    console.log("STOP leak=string_in_metrics caseId=" + caseId);
    break;
  }
  rows.push(row);
  console.log(line);
}

function installBytes(bytes) {
  const g = globalThis.crypto && globalThis.crypto.getRandomValues ? globalThis.crypto : webcrypto;
  const orig = g.getRandomValues.bind(g);
  g.getRandomValues = (arr) => {
    if (arr.length !== bytes.length) throw new Error("diag unexpected length");
    arr.set(bytes);
    return arr;
  };
  return () => {
    g.getRandomValues = orig;
  };
}

for (const [caseId, bytes] of Object.entries(BYTE_CASES)) {
  if (rows.length >= MAX_CASES || leak) break;
  const restore = installBytes(bytes);
  let encoded = "";
  let restored = false;
  try {
    encoded = mintHandshakeToken();
  } finally {
    restore();
    restored = true;
  }
  let decodedLength = null;
  let b64urlOk = false;
  try {
    const dec = decodeMint(encoded);
    decodedLength = dec.length;
    b64urlOk = /^[A-Za-z0-9_-]+$/.test(encoded) && decodedLength === 16;
  } catch {
    b64urlOk = false;
  }
  const cat = classesOf(encoded);
  const alphabet = alphabetOf(encoded);
  const estimateBits = estimateTokenBits(encoded);
  const cmp = estimateBits < THRESHOLD ? "lt" : estimateBits === THRESHOLD ? "eq" : "gt";
  const row = {
    caseId, kind: "mock-bytes", requestBytes: 16, encodedLength: cat.length, b64urlOk, decodedLength,
    ...cat, alphabet, estimateBits, thresholdBits: THRESHOLD, cmp, injectionRestored: restored,
  };
  const line = metricLine(row);
  if (encoded && containsToken(line, encoded)) {
    leak = true;
    console.log("STOP leak=token_in_metrics caseId=" + caseId);
    break;
  }
  rows.push(row);
  console.log(line);
}

const letter22 = rows.filter((r) => r.caseId === "S-22-MIXED");
const hEst = letter22.length && letter22[0].estimateBits === 125 && letter22[0].cmp === "lt";
const mintLens = rows.filter((r) => r.kind === "mock-bytes");
const hMint = mintLens.every((r) => r.encodedLength === 22 && r.decodedLength === 16 && r.b64urlOk === true && r.injectionRestored === true);
const classLt = mintLens.filter((r) => r.lower + r.upper === r.length && r.digit === 0 && r.other === 0);
console.log("summary cases=" + rows.length + " max=" + MAX_CASES);
console.log("H-EST-LETTER22=" + (hEst ? "SUPPORTED" : "NOT_SUPPORTED_BY_THIS_SET"));
console.log("H-MINT-LEN=" + (hMint ? "SUPPORTED" : "NOT_SUPPORTED_BY_THIS_SET"));
console.log("H-ENC-CLASS_letter_only_mock_count=" + classLt.length + " (SUPPORTED_IF_ANY_LT=" + classLt.some((r) => r.cmp === "lt") + ")");
console.log("H-OFFICIAL-UNTRACEABLE=STANDS (no official input recovered; official failures stay UNKNOWN)");
console.log("leak=" + leak + " productChangePerformed=false");
console.log("stop=planned_set_complete");
if (leak) process.exit(2);
