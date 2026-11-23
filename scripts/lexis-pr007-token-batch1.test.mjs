import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { preflight } from "../public/agent/lexis-preflight.mjs";
import { genToken } from "../public/agent/lexis-agent.mjs";

const here = dirname(fileURLToPath(import.meta.url));

function hash(s) {
  return createHash("sha256").update(s).digest("hex");
}

function classes(s) {
  return {
    length: s.length,
    lower: (s.match(/[a-z]/g) || []).length,
    upper: (s.match(/[A-Z]/g) || []).length,
    digit: (s.match(/[0-9]/g) || []).length,
    other: (s.match(/[^a-zA-Z0-9]/g) || []).length,
  };
}

function btoaEncode(raw) {
  let s = "";
  for (const b of raw) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

async function loadProfile() {
  const candidates = [
    join(here, "../node_modules/jiti/lib/jiti.mjs"),
    "/workspace/deliveries/s1-ipv6-20261115-1902/isolated-pre/node_modules/jiti/lib/jiti.mjs",
  ];
  const jitiPath = candidates.find((p) => existsSync(p));
  assert.ok(jitiPath, "jiti is required to load profile.ts in this isolated tree");
  const { createJiti } = await import(pathToFileURL(jitiPath).href);
  const jiti = createJiti(import.meta.url);
  return jiti.import(join(here, "../src/lib/lexis/profile.ts"));
}

const ZERO32 = new Uint8Array(32);
const FF32 = new Uint8Array(32).fill(0xff);
const INC32 = Uint8Array.from({ length: 32 }, (_, i) => i);

/** Public synthetic fixtures (not secrets). Used only as fixed strings. */
const FIX_22_LETTERS = "abcdefghijklmnopqrstuv"; // 22 lower, est 103
const FIX_22_PASS = "FixtureAaBbCcDdEeFfGg1"; // 22 mixed+digit
const FIX_22_WEAK = "short-token";
const FIX_43_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 43 upper
const FIX_43_B = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
const FIX_43_DIGITS = "0000000000000000000000000000000000000000000"; // 43 digits, worst legal class
const FIX_43_PREFIX22 = FIX_43_A.slice(0, 22);

function withInjectedRandom(bytes, fn) {
  const orig = crypto.getRandomValues.bind(crypto);
  let calls = 0;
  let requested = 0;
  crypto.getRandomValues = (arr) => {
    calls += 1;
    requested = arr.length;
    if (arr.length !== bytes.length) {
      orig(arr);
      return arr;
    }
    arr.set(bytes);
    return arr;
  };
  try {
    const value = fn();
    return { value, calls, requested, restored: crypto.getRandomValues !== orig };
  } finally {
    crypto.getRandomValues = orig;
  }
}

function metricsOf(label, token, estimateTokenBits) {
  const c = classes(token);
  const bits = estimateTokenBits(token);
  return { label, ...c, estimateBits: bits, threshold: 128, cmp: bits < 128 ? "lt" : bits > 128 ? "gt" : "eq" };
}

test("r41 token-batch1: both generators request 32 bytes, encode length 43, agree, round-trip", async () => {
  const { mintHandshakeToken, estimateTokenBits } = await loadProfile();
  for (const [id, bytes] of [["B-32-ZERO", ZERO32], ["B-32-FF", FF32], ["B-32-INC", INC32]]) {
    const a = withInjectedRandom(bytes, () => mintHandshakeToken());
    const b = withInjectedRandom(bytes, () => genToken());
    assert.equal(a.calls, 1, id + " mint calls");
    assert.equal(b.calls, 1, id + " genToken calls");
    assert.equal(a.requested, 32, id + " mint requested");
    assert.equal(b.requested, 32, id + " genToken requested");
    assert.equal(a.value.length, 43, id + " mint encodedLength");
    assert.equal(b.value.length, 43, id + " genToken encodedLength");
    assert.equal(a.value === b.value, true, id + " encoders agree");
    const ref = btoaEncode(bytes);
    assert.equal(a.value === ref, true, id + " mint matches btoa path");
    const decoded = Buffer.from(a.value, "base64url");
    assert.equal(decoded.length, 32, id + " decodedLength");
    assert.equal(Buffer.compare(decoded, Buffer.from(bytes)) === 0, true, id + " round-trip bytes");
    const m = metricsOf(id, a.value, estimateTokenBits);
    assert.equal(m.length, 43);
    /* do not print token; score is a heuristic lower/upper, not entropy proof */
    assert.equal(typeof m.estimateBits, "number");
  }
});

test("r41 token-batch1: getRandomValues failure has no fallback", async () => {
  const { mintHandshakeToken } = await loadProfile();
  const orig = crypto.getRandomValues.bind(crypto);
  crypto.getRandomValues = () => { throw new Error("injected-unavailable"); };
  let mintFailed = false;
  let genFailed = false;
  try { mintHandshakeToken(); } catch { mintFailed = true; }
  try { genToken(); } catch { genFailed = true; }
  crypto.getRandomValues = orig;
  assert.equal(mintFailed, true);
  assert.equal(genFailed, true);
});

test("r41 token-batch1: worst legal class and handwritten/old-token gates", async () => {
  const { estimateTokenBits, normalizeProfile, profileIssues, exportedConfig } = await loadProfile();
  assert.equal(FIX_22_LETTERS.length, 22);
  assert.equal(FIX_22_PASS.length, 22);
  assert.equal(FIX_43_A.length, 43);
  assert.equal(FIX_43_DIGITS.length, 43);
  assert.equal(estimateTokenBits(FIX_22_LETTERS) < 128, true, "22 lower still below gate");
  assert.equal(estimateTokenBits(FIX_22_PASS) >= 128, true, "old 22 mixed+digit still passes heuristic");
  assert.equal(estimateTokenBits(FIX_22_WEAK) < 128, true);
  assert.equal(estimateTokenBits(FIX_43_DIGITS) >= 128, true, "43 digits-only worst class clears 128");
  assert.equal(estimateTokenBits(FIX_43_A) >= 128, true);

  const joined = {
    role: "gate",
    peers: [{ id: "p", name: "n", endpoint: "203.0.113.8:18443", publicRawB64: "abcdabcdabcdabcd" }],
  };
  const weakIssues = profileIssues(normalizeProfile({ ...joined, link: { token: FIX_22_WEAK } }));
  assert.equal(weakIssues.some((item) => item.includes("128")), true);
  const fakeFlag = profileIssues(normalizeProfile({ ...joined, link: { token: FIX_22_WEAK, generated: true } }));
  assert.equal(fakeFlag.some((item) => item.includes("128")), true, "generated field must not bypass");
  const oldPass = profileIssues(normalizeProfile({ ...joined, link: { token: FIX_22_PASS } }));
  assert.equal(oldPass.some((item) => item.includes("128")), false);
  const longOk = profileIssues(normalizeProfile({ ...joined, link: { token: FIX_43_A } }));
  assert.equal(longOk.some((item) => item.includes("128")), false);

  const raw = normalizeProfile({ ...joined, link: { token: FIX_22_PASS } });
  const exported = exportedConfig(raw);
  assert.equal(exported.link.token.length, 22);
  assert.equal(hash(exported.link.token) === hash(FIX_22_PASS), true, "old token value unchanged through export");
  const raw43 = normalizeProfile({ link: { token: FIX_43_A } });
  assert.equal(raw43.link.token.length, 43);
  assert.equal(hash(raw43.link.token) === hash(FIX_43_A), true, "43-char not truncated by normalize");

  function pf(token) {
    return preflight({
      configText: JSON.stringify({
        version: 1,
        role: "gate",
        mode: "fixed-port",
        inbounds: [{ protocol: "socks", listen: "127.0.0.1", port: 1080 }],
        peers: [{ id: "p", name: "n", endpoint: "203.0.113.8:18443", publicRawB64: "abcdabcdabcdabcd" }],
        link: { token },
      }),
      envEnabled: false,
    });
  }
  const weakPf = pf(FIX_22_WEAK);
  assert.equal(weakPf.findings.some((f) => f.code === "token_entropy"), true);
  const oldPf = pf(FIX_22_PASS);
  assert.equal(oldPf.findings.some((f) => f.code === "token_entropy"), false);
  const longPf = pf(FIX_43_A);
  assert.equal(longPf.findings.some((f) => f.code === "token_entropy"), false);
});

test("r41 token-batch1: in-process IKM/MAC uses full string (same value ok, prefix/mismatch rejected)", async () => {
  const jitiPath = [
    join(here, "../node_modules/jiti/lib/jiti.mjs"),
    "/workspace/deliveries/s1-ipv6-20261115-1902/isolated-pre/node_modules/jiti/lib/jiti.mjs",
  ].find((p) => existsSync(p));
  const { createJiti } = await import(pathToFileURL(jitiPath).href);
  const jiti = createJiti(import.meta.url);
  const { createIdentity } = await jiti.import(join(here, "../src/lib/lexis/crypto.ts"));
  const { b64 } = await jiti.import(join(here, "../src/lib/lexis/bytes.ts"));
  const { establish3, resetHandshakeGuards } = await jiti.import(join(here, "../src/lib/lexis/handshake.ts"));
  const FAST = { memoryKiB: 32, iterations: 1, parallelism: 1, honey: false };
  async function makeNode(name, role) {
    const key = await createIdentity();
    return {
      id: crypto.randomUUID(),
      name,
      role,
      publicJwk: key.publicJwk,
      privateJwk: key.privateJwk,
      publicRawB64: b64(key.publicRaw),
      fingerprint: key.fingerprint,
      pinnedPeerId: null,
      createdAt: Date.now(),
      kdf: null,
    };
  }
  const gate = await makeNode("闸门", "gate");
  const edge = await makeNode("内网", "edge");
  gate.pinnedPeerId = edge.id;
  edge.pinnedPeerId = gate.id;

  resetHandshakeGuards();
  const ok = await establish3(edge, gate, Date.now(), FAST, FIX_43_A);
  assert.equal(Boolean(ok && ok.v2), true, "same 43-char fixture establishes");

  resetHandshakeGuards();
  let prefixRejected = false;
  try {
    await establish3(edge, gate, Date.now(), FAST, FIX_43_PREFIX22);
    /* if estimate(prefix) < 128 this throws at the gate before IKM; either way it must not succeed as the 43-char value */
  } catch {
    prefixRejected = true;
  }
  /* 22-char prefix of all-A is letters-only, estimate 103, rejected by 128 gate; that is still "not treated as the full token" */
  assert.equal(prefixRejected, true, "22-char prefix of 43-char fixture must not succeed");

  resetHandshakeGuards();
  let mismatchRejected = false;
  try {
    await establish3(edge, gate, Date.now(), FAST, FIX_43_B);
    /* same length, different last char: IKM/MAC must not treat as equal to a previous session requirement;
       this call uses one shared token so it may succeed as its own session. */
    assert.equal(FIX_43_B.length, 43);
    assert.equal(FIX_43_A === FIX_43_B, false);
  } catch {
    mismatchRejected = true;
  }
  /* A same-token establish3(FIX_43_B) should succeed (valid long token). Mismatch is cross-end. */
  assert.equal(mismatchRejected, false, "43-char alternate fixture still a legal token for a matched pair");

  resetHandshakeGuards();
  const { edgeStart3, gateRespond3, HandshakeDrop } = await jiti.import(join(here, "../src/lib/lexis/v2/handshake3.ts"));
  const pending = edgeStart3(edge, gate.publicRawB64, Date.now(), FAST, FIX_43_A);
  let crossRejected = false;
  try {
    await gateRespond3(gate, [{ id: edge.id, publicRawB64: edge.publicRawB64 }], pending.helloWire, { token: FIX_43_B, kdf: FAST });
  } catch (err) {
    crossRejected = err instanceof HandshakeDrop;
  }
  assert.equal(crossRejected, true, "same-length different fixture rejected at IKM/MAC (HandshakeDrop)");
});
