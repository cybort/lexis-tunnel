/**
 * PR-009 A0 FIXTURE_ONLY identity material projection / publish.
 *
 * THIS IS NOT A COMPLETE RUNNABLE BACKUP.
 * Recoverability depends on external materials (passphrase, tokens, etc.)
 * and on independent public-identity verification. Real backup practice is
 * UNKNOWN. Splitting public projection and seal files, and mode 0600/0700,
 * are not authenticated encryption and do not prove confidentiality or
 * authenticity against a malicious editor of the bundle (layer 4: not proven).
 *
 * Does not invent cryptography, does not implement scheme B, does not
 * change unlockIdentity / agent main / online identity flow, does not read
 * real resident identity or environment secrets, does not default to HOME.
 *
 * exportedConfig is not a secret-free projection and is not used as a source.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, posix, resolve, sep } from "node:path";

export const SCHEMA = "pr009-a0-identity-projection-v1";
export const FIXTURE_ONLY = true;
export const COMPLETE_RUNNABLE_BACKUP = false;
export const AUTHENTICATED_ENCRYPTION = false;
export const CONFIDENTIALITY = "not_proven";
export const AUTHENTICITY_MALICIOUS = "not_proven";
export const SCHEME_B = "NOT_IMPLEMENTED";
export const READY_CLAIM = "not_product_ready";
export const CONFIG_SCHEMA = 1;

export const MAX_FILE_BYTES = 256 * 1024;
export const MAX_JSON_BYTES = 128 * 1024;
export const MAX_FILES = 8;
export const MAX_PEERS = 32;
export const MAX_NAME = 128;

export const BUNDLE_FILES = Object.freeze({
  manifest: "manifest.json",
  projection: "public-projection.json",
  seal: "sensitive/lexis.seal.json",
});

export const ALLOW_TOP = Object.freeze(["version", "name", "role", "peerEndpoint", "identity", "peers", "frame"]);
export const ALLOW_IDENTITY = Object.freeze(["id", "name", "publicJwk", "publicRawB64", "fingerprint"]);
export const ALLOW_PUBLIC_JWK = Object.freeze(["kty", "crv", "x", "ext"]);
export const ALLOW_PEER = Object.freeze([
  "id",
  "name",
  "endpoint",
  "transport",
  "publicRawB64",
  "wsPath",
  "wsHost",
  "relay",
  "exit",
  "targets",
]);
export const ALLOW_FRAME = Object.freeze(["dte", "dteCheck"]);
export const ALLOW_FRAME_OMITTED = Object.freeze(["maxExpansion", "smallFramePolicy", "coalesceTarget"]);

/** Known product fields that are not part of this identity projection. */
export const KNOWN_OMITTED_TOP = Object.freeze([
  "inbounds",
  "processDefault",
  "processes",
  "rules",
  "geositeUrl",
  "geoipUrl",
  "statusHost",
  "statusPort",
  "heartbeatSec",
  "linux",
  "windows",
  "android",
  "tun",
  "kdf",
  "honey",
  "honeyProgram",
  "zstd",
  "link",
  "egress",
  "outer",
  "socksAuth",
  "exposes",
  "reverses",
  "mode",
  "logLevel",
]);

const LINK_OMITTED = Object.freeze([
  "idleMs",
  "maxConns",
  "headerBytes",
  "allowLan",
  "handshakeMs",
  "dialMs",
  "maxHandshakes",
  "udpIdleMs",
  "udpAssociateIdleMs",
  "udpMax",
  "udpOpenQueuePackets",
  "udpOpenQueueBytes",
  "udpQueueTtlMs",
  "udpRebuildWaitMs",
  "maxHalfOpen",
  "maxHalfOpenPerIp",
  "halfOpenPrefixV4",
  "halfOpenPrefixV6",
  "maxSilent",
  "firstByteMs",
]);

const MANIFEST_WARNINGS = Object.freeze([
  "public projection is not a complete runnable backup",
  "recoverability depends on external materials and independent verification",
  "real backup practice is UNKNOWN",
  "file split is not authenticated encryption",
  "malicious tamper authenticity and package confidentiality are not proven",
]);

export class A0Error extends Error {
  /**
   * @param {string} code
   * @param {string} message safe category only; never include field values or secret material
   */
  constructor(code, message) {
    super(message);
    this.name = "A0Error";
    this.code = code;
  }
}

export function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

export function fingerprintOfRaw(raw) {
  const d = createHash("sha256").update(raw).digest();
  const h = Buffer.from(d.subarray(0, 8)).toString("hex");
  return (h.match(/.{1,4}/g) ?? [h]).join("-");
}

export function encodeStdB64(raw) {
  return Buffer.from(raw).toString("base64");
}

export function encodeB64url(raw) {
  return encodeStdB64(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

export function decodeCanonicalStdB64(s, code = "bad_public_raw") {
  if (typeof s !== "string" || !s) throw new A0Error(code, "base64 value is missing or not a string");
  if (/[\s]/.test(s)) throw new A0Error(code, "base64 value is not canonical");
  let buf;
  try {
    buf = Buffer.from(s, "base64");
  } catch {
    throw new A0Error(code, "base64 value is not valid");
  }
  if (buf.length === 0 || encodeStdB64(buf) !== s) {
    throw new A0Error(code, "base64 value is not canonical");
  }
  return new Uint8Array(buf);
}

export function decodeCanonicalB64url(s, code = "bad_public_jwk") {
  if (typeof s !== "string" || !s) throw new A0Error(code, "JWK.x is missing or not a string");
  if (/[\s=+/]/.test(s)) throw new A0Error(code, "JWK.x is not canonical base64url");
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  let buf;
  try {
    buf = Buffer.from(s.replaceAll("-", "+").replaceAll("_", "/") + pad, "base64");
  } catch {
    throw new A0Error(code, "JWK.x is not valid base64url");
  }
  if (buf.length === 0 || encodeB64url(buf) !== s) {
    throw new A0Error(code, "JWK.x is not canonical base64url");
  }
  return new Uint8Array(buf);
}

export function decodePublicRawB64(s) {
  return decodeCanonicalStdB64(s, "bad_public_raw");
}

export const A0_TEST_HOOKS = {
  beforeWrite: null,
  beforeRename: null,
  beforeCleanup: null,
};

export function resetA0TestHooks() {
  A0_TEST_HOOKS.beforeWrite = null;
  A0_TEST_HOOKS.beforeRename = null;
  A0_TEST_HOOKS.beforeCleanup = null;
}

export function assertPoint(raw) {
  if (raw.length === 32) return;
  if (raw.length === 65 && raw[0] === 0x04) {
    throw new A0Error("unsupported_curve", "public point is P-256; A0 requires 32-byte X25519");
  }
  throw new A0Error("bad_public_raw", "public point length is not 32-byte X25519");
}

function equal32(a, b) {
  if (a.length !== 32 || b.length !== 32) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function residentCandidates() {
  const out = [];
  const homes = [process.env.HOME, process.env.USERPROFILE].filter((x) => typeof x === "string" && x);
  for (const h of homes) {
    out.push(resolve(h, ".config", "lexis"));
    out.push(resolve(h, ".lexis"));
  }
  if (typeof process.env.XDG_CONFIG_HOME === "string" && process.env.XDG_CONFIG_HOME) {
    out.push(resolve(process.env.XDG_CONFIG_HOME, "lexis"));
  }
  if (typeof process.env.LOCALAPPDATA === "string" && process.env.LOCALAPPDATA) {
    out.push(resolve(process.env.LOCALAPPDATA, "Lexis"));
  }
  out.push("/root/.config/lexis");
  out.push("/root/.lexis");
  return [...new Set(out)];
}

export function isResidentRelated(absPath) {
  const r = resolve(absPath);
  for (const res of residentCandidates()) {
    if (r === res) return true;
    if (r.startsWith(res + sep)) return true;
    if (res.startsWith(r + sep)) return true;
  }
  return false;
}

function isInside(parent, child) {
  if (child === parent) return true;
  const p = parent.endsWith(sep) ? parent : parent + sep;
  return child.startsWith(p);
}

function walkComponents(abs) {
  const parts = resolve(abs).split(sep).filter(Boolean);
  const acc = [];
  let cur = abs.startsWith(sep) ? sep : "";
  for (const part of parts) {
    cur = cur === sep ? sep + part : cur ? join(cur, part) : part;
    acc.push(cur);
  }
  return acc;
}

function rejectSymlinkChain(abs, { mustExist }) {
  const resolved = resolve(abs);
  for (const p of walkComponents(resolved)) {
    if (!existsSync(p)) {
      if (p === resolved && !mustExist) continue;
      throw new A0Error("path_missing", "a path component does not exist");
    }
    const st = lstatSync(p);
    if (st.isSymbolicLink()) throw new A0Error("symlink_rejected", "symlink component is not allowed");
  }
  if (mustExist) {
    const st = lstatSync(resolved);
    if (st.isSymbolicLink()) throw new A0Error("symlink_rejected", "symlink path is not allowed");
  }
}

export function openSandboxParent(sandboxParent) {
  if (typeof sandboxParent !== "string" || !sandboxParent) {
    throw new A0Error("sandbox_required", "sandbox-parent is required");
  }
  const abs = resolve(sandboxParent);
  if (isResidentRelated(abs)) throw new A0Error("resident_path", "sandbox-parent is a real resident path or alias");
  if (!existsSync(abs)) throw new A0Error("sandbox_missing", "sandbox-parent does not exist");
  const st = lstatSync(abs);
  if (st.isSymbolicLink()) throw new A0Error("symlink_rejected", "sandbox-parent itself must not be a symlink");
  if (!st.isDirectory()) throw new A0Error("sandbox_not_dir", "sandbox-parent is not a directory");
  rejectSymlinkChain(abs, { mustExist: true });
  return abs;
}

export function assertUnderSandbox(sandboxParent, target, { mustExist } = { mustExist: true }) {
  const root = openSandboxParent(sandboxParent);
  const abs = resolve(target);
  if (isResidentRelated(abs) || isResidentRelated(root)) {
    throw new A0Error("resident_path", "path is a real resident path, ancestor, descendant, or alias");
  }
  if (!isInside(root, abs)) throw new A0Error("outside_sandbox", "path is not under sandbox-parent");
  rejectSymlinkChain(abs, { mustExist });
  return abs;
}

export function assertNewChildName(name) {
  if (typeof name !== "string" || !name || name.length > MAX_NAME) {
    throw new A0Error("bad_name", "child name is missing or too long");
  }
  if (name === "." || name === ".." || name.includes("/") || name.includes("\\") || name.includes("\0")) {
    throw new A0Error("bad_name", "child name must be a single path component");
  }
  if (isAbsolute(name)) throw new A0Error("bad_name", "child name must not be absolute");
  if (name.startsWith(".")) throw new A0Error("bad_name", "child name must not be reserved or hidden");
  return name;
}

function endpointUnsafe(value) {
  if (typeof value !== "string") return true;
  const s = value.trim();
  if (!s) return false;
  const asUrl = s.includes("://") ? s : null;
  if (asUrl) {
    let u;
    try {
      u = new URL(asUrl);
    } catch {
      return true;
    }
    if (u.username || u.password) return true;
    if (u.search || u.hash) return true;
    return false;
  }
  if (s.includes("@")) return true;
  if (s.includes("?") || s.includes("#")) return true;
  return false;
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function takeString(v, code) {
  if (typeof v !== "string") throw new A0Error(code, "expected a string field");
  return v;
}

function projectPublicJwk(jwk) {
  if (!isPlainObject(jwk)) throw new A0Error("bad_public_jwk", "publicJwk is not an object");
  for (const k of Object.keys(jwk)) {
    if (k === "d") {
      // Constructed only from allowed public fields; d is never copied.
      continue;
    }
    if (!ALLOW_PUBLIC_JWK.includes(k)) {
      throw new A0Error("unknown_field", "publicJwk has a field outside the public allowlist");
    }
  }
  if (jwk.kty !== "OKP" || jwk.crv !== "X25519" || typeof jwk.x !== "string" || !jwk.x) {
    throw new A0Error("bad_public_jwk", "publicJwk is not a public X25519 OKP");
  }
  const xBytes = decodeCanonicalB64url(jwk.x);
  assertPoint(xBytes);
  if (Object.prototype.hasOwnProperty.call(jwk, "ext") && typeof jwk.ext !== "boolean") {
    throw new A0Error("bad_public_jwk", "publicJwk.ext must be a boolean when present");
  }
  const out = { kty: "OKP", crv: "X25519", x: encodeB64url(xBytes) };
  if (typeof jwk.ext === "boolean") out.ext = jwk.ext;
  return { jwk: out, xBytes, excludedPrivateScalar: Object.prototype.hasOwnProperty.call(jwk, "d") };
}

function projectIdentity(raw, externalSecrets) {
  if (raw == null) return null;
  if (!isPlainObject(raw)) throw new A0Error("bad_identity", "identity is not an object");
  for (const k of Object.keys(raw)) {
    if (k === "privateJwk") {
      externalSecrets.push({ id: "identity.privateJwk", kind: "operator_held", presentInProjection: false });
      continue;
    }
    if (!ALLOW_IDENTITY.includes(k)) throw new A0Error("unknown_field", "identity has a field outside the allowlist");
  }
  if (!raw.publicJwk) throw new A0Error("missing_public_identity", "identity.publicJwk is required");
  const { jwk, xBytes, excludedPrivateScalar } = projectPublicJwk(raw.publicJwk);
  if (excludedPrivateScalar) {
    externalSecrets.push({ id: "identity.publicJwk.d", kind: "operator_held", presentInProjection: false });
  }
  const publicRawB64 = takeString(raw.publicRawB64, "bad_public_raw");
  const rawBytes = decodePublicRawB64(publicRawB64);
  assertPoint(rawBytes);
  if (!equal32(rawBytes, xBytes)) {
    throw new A0Error("identity_mismatch", "publicJwk.x does not match publicRawB64");
  }
  const derivedFp = fingerprintOfRaw(rawBytes);
  const givenFp = typeof raw.fingerprint === "string" ? raw.fingerprint : "";
  // Self-described fingerprint is not a trust anchor; we still require it to
  // match independently derived fingerprint when present, as accidental damage.
  if (givenFp && givenFp !== derivedFp) {
    throw new A0Error("fingerprint_mismatch", "identity.fingerprint does not match independently derived fingerprint");
  }
  return {
    id: typeof raw.id === "string" ? raw.id : "",
    name: typeof raw.name === "string" ? raw.name : "",
    publicJwk: jwk,
    publicRawB64: encodeStdB64(rawBytes),
    fingerprint: derivedFp,
  };
}

function projectPeer(raw) {
  if (!isPlainObject(raw)) throw new A0Error("bad_peer", "peer is not an object");
  for (const k of Object.keys(raw)) {
    if (!ALLOW_PEER.includes(k)) throw new A0Error("unknown_field", "peer has a field outside the allowlist");
  }
  assertPeerLeafTypes(raw);
  const publicRawB64 = takeString(raw.publicRawB64, "bad_public_raw");
  const peerRaw = decodePublicRawB64(publicRawB64);
  assertPoint(peerRaw);
  if (typeof raw.id !== "string" || !raw.id) throw new A0Error("bad_peer", "peer id must be a non-empty string");
  return {
    id: raw.id,
    name: typeof raw.name === "string" ? raw.name : "",
    endpoint: typeof raw.endpoint === "string" ? raw.endpoint : "",
    transport: raw.transport === "tcp" || raw.transport === "tls" || raw.transport === "ws" || raw.transport === "wss" ? raw.transport : "tcp",
    publicRawB64: encodeStdB64(peerRaw),
    wsPath: typeof raw.wsPath === "string" ? raw.wsPath : "/lexis",
    wsHost: typeof raw.wsHost === "string" ? raw.wsHost : "",
    relay: raw.relay === true,
    exit: raw.exit === true,
    targets: Array.isArray(raw.targets) ? raw.targets.slice() : [],
  };
}

export function assertUniquePeerIds(peers) {
  const seen = new Set();
  for (const p of peers) {
    if (!p || typeof p.id !== "string" || !p.id) throw new A0Error("bad_peer", "peer id must be a non-empty string");
    if (seen.has(p.id)) throw new A0Error("duplicate_peer_id", "peer id is not unique");
    seen.add(p.id);
  }
}

function peerRawMap(list, code) {
  if (!Array.isArray(list)) throw new A0Error(code, "peer list is not an array");
  assertUniquePeerIds(list);
  const map = new Map();
  for (const p of list) {
    const raw = decodePublicRawB64(p.publicRawB64);
    assertPoint(raw);
    map.set(p.id, raw);
  }
  return map;
}

export function assertCompletePeerBinding(projectionPeers, expectPeers) {
  if (!Array.isArray(expectPeers)) {
    throw new A0Error("missing_peer_expect", "verified identity+peer binding requires a complete independent peer list");
  }
  const got = peerRawMap(projectionPeers || [], "peer_mismatch");
  const exp = peerRawMap(expectPeers, "bad_expect");
  if (got.size !== exp.size) throw new A0Error("peer_mismatch", "peer set does not match the independent expect");
  for (const [id, raw] of exp) {
    const have = got.get(id);
    if (!have) throw new A0Error("peer_mismatch", "expected peer is missing from the projection");
    if (!equal32(have, raw)) throw new A0Error("peer_mismatch", "peer public material does not match the independent expect");
  }
}


const PEER_TRANSPORTS = Object.freeze(["tcp", "tls", "ws", "wss"]);

export function assertPublicJwkLeaves(jwk) {
  if (!isPlainObject(jwk)) throw new A0Error("bad_public_jwk", "publicJwk is not an object");
  for (const k of Object.keys(jwk)) {
    if (!ALLOW_PUBLIC_JWK.includes(k)) throw new A0Error("unknown_field", "publicJwk has a field outside the public allowlist");
  }
  if (Object.prototype.hasOwnProperty.call(jwk, "ext") && typeof jwk.ext !== "boolean") {
    throw new A0Error("bad_public_jwk", "publicJwk.ext must be a boolean when present");
  }
}

export function assertPeerLeafTypes(raw) {
  if (!isPlainObject(raw)) throw new A0Error("bad_peer", "peer is not an object");
  for (const k of Object.keys(raw)) {
    if (!ALLOW_PEER.includes(k)) throw new A0Error("unknown_field", "peer has a field outside the allowlist");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "name") && typeof raw.name !== "string") {
    throw new A0Error("bad_peer", "peer.name must be a string when present");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "endpoint")) {
    if (typeof raw.endpoint !== "string") throw new A0Error("bad_peer", "peer.endpoint must be a string when present");
    if (endpointUnsafe(raw.endpoint)) throw new A0Error("unsafe_endpoint", "peer endpoint has userinfo or a query/fragment");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "transport") && !PEER_TRANSPORTS.includes(raw.transport)) {
    throw new A0Error("bad_peer", "peer.transport must be a known transport when present");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "wsPath") && typeof raw.wsPath !== "string") {
    throw new A0Error("bad_peer", "peer.wsPath must be a string when present");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "wsHost") && typeof raw.wsHost !== "string") {
    throw new A0Error("bad_peer", "peer.wsHost must be a string when present");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "relay") && typeof raw.relay !== "boolean") {
    throw new A0Error("bad_peer", "peer.relay must be a boolean when present");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "exit") && typeof raw.exit !== "boolean") {
    throw new A0Error("bad_peer", "peer.exit must be a boolean when present");
  }
  if (Object.prototype.hasOwnProperty.call(raw, "targets")) {
    if (!Array.isArray(raw.targets) || raw.targets.some((x) => typeof x !== "string")) {
      throw new A0Error("bad_peer", "peer.targets must be an array of strings when present");
    }
  }
}

/**
 * Shared finite projection validator used by project, readBundle, publish, and verify.
 * Type-checks allowlisted values; does not treat a self-hash as authenticity.
 */
export function assertProjectionSchema(projection) {
  if (!isPlainObject(projection)) throw new A0Error("bad_projection", "projection is not an object");
  for (const k of Object.keys(projection)) {
    if (!ALLOW_TOP.includes(k)) throw new A0Error("unknown_field", "projection has a field outside the allowlist");
  }
  if (projection.version !== CONFIG_SCHEMA) throw new A0Error("unsupported_schema", "projection schema is not version 1");
  if (typeof projection.name !== "string") throw new A0Error("bad_projection", "projection.name must be a string");
  if (projection.role !== "edge" && projection.role !== "gate" && projection.role !== "") {
    throw new A0Error("bad_role", "projection.role is not a known value");
  }
  if (typeof projection.peerEndpoint !== "string" || endpointUnsafe(projection.peerEndpoint)) {
    throw new A0Error("unsafe_endpoint", "projection.peerEndpoint is unsafe or not a string");
  }
  if (projection.frame != null) {
    if (!isPlainObject(projection.frame)) throw new A0Error("bad_frame", "frame is not an object");
    for (const fk of Object.keys(projection.frame)) {
      if (fk === "dte") {
        if (typeof projection.frame.dte !== "string") throw new A0Error("bad_frame", "frame.dte must be a string");
      } else if (fk === "dteCheck") {
        if (typeof projection.frame.dteCheck !== "boolean") throw new A0Error("bad_frame", "frame.dteCheck must be a boolean");
      } else {
        throw new A0Error("unknown_field", "frame has a field outside the allowlist");
      }
    }
  }
  if (projection.identity != null) {
    if (!isPlainObject(projection.identity)) throw new A0Error("bad_identity", "identity is not an object");
    for (const k of Object.keys(projection.identity)) {
      if (!ALLOW_IDENTITY.includes(k)) throw new A0Error("unknown_field", "identity has a field outside the allowlist");
    }
    assertPublicJwkLeaves(projection.identity.publicJwk);
    const xBytes = decodeCanonicalB64url(projection.identity.publicJwk.x);
    assertPoint(xBytes);
    const rawBytes = decodePublicRawB64(projection.identity.publicRawB64);
    assertPoint(rawBytes);
    if (!equal32(xBytes, rawBytes)) throw new A0Error("identity_mismatch", "publicJwk.x does not match publicRawB64");
    const derivedFp = fingerprintOfRaw(rawBytes);
    if (typeof projection.identity.fingerprint !== "string" || projection.identity.fingerprint !== derivedFp) {
      throw new A0Error("fingerprint_mismatch", "identity.fingerprint does not match independently derived fingerprint");
    }
    if (typeof projection.identity.id !== "string" || typeof projection.identity.name !== "string") {
      throw new A0Error("bad_identity", "identity id and name must be strings");
    }
    if (projection.identity.publicJwk.kty !== "OKP" || projection.identity.publicJwk.crv !== "X25519") {
      throw new A0Error("bad_public_jwk", "publicJwk is not a public X25519 OKP");
    }
  }
  if (projection.peers != null && !Array.isArray(projection.peers)) throw new A0Error("bad_peers", "peers is not an array");
  if (Array.isArray(projection.peers)) {
    if (projection.peers.length > MAX_PEERS) throw new A0Error("too_many_peers", "peers exceed the A0 bound");
    for (const raw of projection.peers) {
      assertPeerLeafTypes(raw);
      if (typeof raw.id !== "string" || !raw.id) throw new A0Error("bad_peer", "peer id must be a non-empty string");
      assertPoint(decodePublicRawB64(raw.publicRawB64));
    }
    assertUniquePeerIds(projection.peers);
  }
}

/**
 * Strict allowlist projection. Unknown fields are rejected, not guessed as secrets.
 * Known forbidden secrets are excluded and listed as external dependencies.
 */
export function projectConfig(source) {
  if (!isPlainObject(source)) throw new A0Error("bad_source", "source is not a JSON object");
  const externalSecrets = [];
  const omittedKnownNonSecret = [];

  for (const k of Object.keys(source)) {
    if (k === "statusToken") {
      externalSecrets.push({ id: "statusToken", kind: "operator_held", presentInProjection: false });
      continue;
    }
    if (k === "seal") {
      externalSecrets.push({ id: "seal", kind: "sensitive_sealed_material", presentInProjection: false, inPublicProjection: false });
      continue;
    }
    if (k === "extras") {
      if (typeof source.extras !== "string") {
        throw new A0Error("opaque_extras", "extras must be a string or omitted; unclassified values are rejected");
      }
      if (source.extras.length > 0) {
        throw new A0Error("opaque_extras", "non-empty extras are unclassified and are rejected");
      }
      omittedKnownNonSecret.push("extras");
      continue;
    }
    if (k === "link") {
      omittedKnownNonSecret.push("link");
      if (isPlainObject(source.link)) {
        for (const lk of Object.keys(source.link)) {
          if (lk === "token") {
            externalSecrets.push({ id: "link.token", kind: "operator_held", presentInProjection: false });
          } else if (LINK_OMITTED.includes(lk)) {
            omittedKnownNonSecret.push(`link.${lk}`);
          } else {
            throw new A0Error("unknown_field", "link has a field outside the known product set");
          }
        }
      }
      continue;
    }
    if (k === "socksAuth") {
      omittedKnownNonSecret.push("socksAuth");
      if (isPlainObject(source.socksAuth)) {
        for (const sk of Object.keys(source.socksAuth)) {
          if (sk === "pass") {
            externalSecrets.push({ id: "socksAuth.pass", kind: "operator_held", presentInProjection: false });
          } else if (sk === "user") {
            omittedKnownNonSecret.push("socksAuth.user");
          } else {
            throw new A0Error("unknown_field", "socksAuth has a field outside the known product set");
          }
        }
      }
      continue;
    }
    if (KNOWN_OMITTED_TOP.includes(k)) {
      omittedKnownNonSecret.push(k);
      continue;
    }
    if (!ALLOW_TOP.includes(k)) {
      throw new A0Error("unknown_field", "source has a top-level field outside the allowlist and known product set");
    }
  }

  if (source.version !== CONFIG_SCHEMA) {
    throw new A0Error("unsupported_schema", "config schema is not version 1");
  }
  if (endpointUnsafe(source.peerEndpoint || "")) {
    throw new A0Error("unsafe_endpoint", "peerEndpoint has userinfo or a query/fragment");
  }
  if (source.role !== "edge" && source.role !== "gate" && source.role !== "" && source.role != null) {
    throw new A0Error("bad_role", "role is not a known value");
  }

  let frame = undefined;
  if (source.frame != null) {
    if (!isPlainObject(source.frame)) throw new A0Error("bad_frame", "frame is not an object");
    const f = {};
    for (const fk of Object.keys(source.frame)) {
      if (fk === "dte") {
        if (typeof source.frame.dte !== "string") throw new A0Error("bad_frame", "frame.dte must be a string");
        f.dte = source.frame.dte;
      } else if (fk === "dteCheck") {
        if (typeof source.frame.dteCheck !== "boolean") throw new A0Error("bad_frame", "frame.dteCheck must be a boolean");
        f.dteCheck = source.frame.dteCheck;
      } else if (ALLOW_FRAME_OMITTED.includes(fk)) {
        omittedKnownNonSecret.push(`frame.${fk}`);
      } else {
        throw new A0Error("unknown_field", "frame has a field outside the allowlist");
      }
    }
    frame = f;
  }

  if (source.peers != null && !Array.isArray(source.peers)) throw new A0Error("bad_peers", "peers is not an array");
  if (Array.isArray(source.peers) && source.peers.length > MAX_PEERS) {
    throw new A0Error("too_many_peers", "peers exceed the A0 bound");
  }
  const peers = Array.isArray(source.peers) ? source.peers.map((p) => projectPeer(p)) : [];
  assertUniquePeerIds(peers);

  const projection = {
    version: CONFIG_SCHEMA,
    name: typeof source.name === "string" ? source.name : "",
    role: source.role === "gate" || source.role === "edge" ? source.role : "",
    peerEndpoint: typeof source.peerEndpoint === "string" ? source.peerEndpoint : "",
    identity: projectIdentity(source.identity, externalSecrets),
    peers,
  };
  if (frame && Object.keys(frame).length) projection.frame = frame;
  assertProjectionSchema(projection);

  const needsExternalSecrets = externalSecrets.length > 0;
  return {
    projection,
    externalSecrets,
    omittedKnownNonSecret: [...new Set(omittedKnownNonSecret)],
    needsExternalSecrets,
  };
}

export function readJsonFile(abs, max = MAX_JSON_BYTES) {
  const st = lstatSync(abs);
  if (st.isSymbolicLink()) throw new A0Error("symlink_rejected", "JSON path must not be a symlink");
  if (!st.isFile()) throw new A0Error("not_file", "path is not a regular file");
  if (st.nlink > 1) throw new A0Error("hardlink_rejected", "hardlink payload is not allowed");
  if (st.size > max) throw new A0Error("file_too_large", "file exceeds the A0 size bound");
  const buf = readFileSync(abs);
  if (buf.length > max) throw new A0Error("file_too_large", "file exceeds the A0 size bound");
  let parsed;
  try {
    parsed = JSON.parse(buf.toString("utf8"));
  } catch {
    throw new A0Error("bad_json", "file is not valid JSON");
  }
  return { parsed, buf, sha256: sha256Hex(buf), bytes: buf.length };
}

function writeFile0600(abs, buf) {
  if (typeof A0_TEST_HOOKS.beforeWrite === "function") A0_TEST_HOOKS.beforeWrite(abs);
  const fd = openSync(abs, "wx", 0o600);
  try {
    writeSync(fd, buf);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function mkdir0700(abs) {
  mkdirSync(abs, { recursive: false, mode: 0o700 });
}

function uniqueTmp(parent, destName) {
  const id = randomBytes(8).toString("hex");
  return join(parent, `.pr009-tmp-${destName}-${id}`);
}

function cleanupOwnTree(tmp, started) {
  if (!started || !tmp) return { cleanupIncomplete: false, residualPath: null };
  try {
    if (typeof A0_TEST_HOOKS.beforeCleanup === "function") A0_TEST_HOOKS.beforeCleanup(tmp);
    if (existsSync(tmp)) rmSync(tmp, { recursive: true, force: true });
  } catch {
    const left = existsSync(tmp);
    return { cleanupIncomplete: left, residualPath: left ? tmp : null };
  }
  const left = existsSync(tmp);
  return { cleanupIncomplete: left, residualPath: left ? tmp : null };
}

function stableStringify(obj) {
  return `${JSON.stringify(obj, null, 2)}\n`;
}

export function buildManifest({ projectionBuf, seal, externalSecrets, omittedKnownNonSecret, needsExternalSecrets }) {
  const files = [{ relpath: BUNDLE_FILES.projection, sha256: sha256Hex(projectionBuf), bytes: projectionBuf.length }];
  const ext = externalSecrets.map((e) => ({ ...e }));
  if (seal) {
    files.push({ relpath: BUNDLE_FILES.seal, sha256: seal.sha256, bytes: seal.bytes, sensitive: true });
    const idx = ext.findIndex((e) => e.id === "seal");
    const rec = {
      id: "seal",
      kind: "sensitive_sealed_material",
      presentInProjection: false,
      relpath: BUNDLE_FILES.seal,
      sha256: seal.sha256,
    };
    if (idx >= 0) ext[idx] = rec;
    else ext.push(rec);
  }
  return {
    schema: SCHEMA,
    fixtureOnly: true,
    completeRunnableBackup: false,
    authenticatedEncryption: false,
    confidentiality: CONFIDENTIALITY,
    authenticityMalicious: AUTHENTICITY_MALICIOUS,
    schemeB: SCHEME_B,
    needsExternalSecrets: needsExternalSecrets || ext.length > 0,
    externalSecrets: ext,
    omittedKnownNonSecret,
    files,
    version: { configSchema: CONFIG_SCHEMA, packaging: SCHEMA },
    warnings: [...MANIFEST_WARNINGS],
  };
}

/**
 * Write a new bundle as a new child name under sandboxParent (must not already exist).
 */
export function projectToSandbox(opts) {
  const root = openSandboxParent(opts.sandboxParent);
  const name = assertNewChildName(opts.rootName);
  const dest = join(root, name);
  if (existsSync(dest)) throw new A0Error("dest_exists", "project dest already exists; A0 only publishes a new name");
  const sourceAbs = assertUnderSandbox(root, opts.sourceProfilePath, { mustExist: true });
  const { parsed } = readJsonFile(sourceAbs);
  const { projection, externalSecrets, omittedKnownNonSecret, needsExternalSecrets } = projectConfig(parsed);

  let seal = null;
  if (opts.sourceSealPath) {
    const sealAbs = assertUnderSandbox(root, opts.sourceSealPath, { mustExist: true });
    const st = lstatSync(sealAbs);
    if (st.isSymbolicLink()) throw new A0Error("symlink_rejected", "seal path must not be a symlink");
    if (!st.isFile()) throw new A0Error("not_file", "seal path is not a regular file");
    if (st.nlink > 1) throw new A0Error("hardlink_rejected", "seal hardlink payload is not allowed");
    if (st.size > MAX_FILE_BYTES) throw new A0Error("file_too_large", "seal exceeds the A0 size bound");
    const buf = readFileSync(sealAbs);
    // bytes only; not treated as a public file; contents are not interpreted as secrets to log
    seal = { buf, sha256: sha256Hex(buf), bytes: buf.length };
  }

  const projectionText = stableStringify(projection);
  const projectionBuf = Buffer.from(projectionText, "utf8");
  const manifest = buildManifest({
    projectionBuf,
    seal,
    externalSecrets,
    omittedKnownNonSecret,
    needsExternalSecrets: needsExternalSecrets || Boolean(seal),
  });
  const manifestBuf = Buffer.from(stableStringify(manifest), "utf8");

  const tmp = uniqueTmp(root, name);
  let started = false;
  try {
    mkdir0700(tmp);
    started = true;
    writeFile0600(join(tmp, BUNDLE_FILES.projection), projectionBuf);
    writeFile0600(join(tmp, BUNDLE_FILES.manifest), manifestBuf);
    if (seal) {
      mkdirSync(join(tmp, "sensitive"), { recursive: false, mode: 0o700 });
      writeFile0600(join(tmp, BUNDLE_FILES.seal), seal.buf);
    }
    if (typeof A0_TEST_HOOKS.beforeRename === "function") A0_TEST_HOOKS.beforeRename(tmp, dest);
    renameSync(tmp, dest);
    started = false;
  } catch (err) {
    const { cleanupIncomplete, residualPath } = cleanupOwnTree(tmp, started);
    if (cleanupIncomplete) {
      const e = new A0Error("cleanup_incomplete", "failed to publish and failed to remove the private temp tree");
      e.causeCode = err instanceof A0Error ? err.code : "publish_failed";
      e.residualPath = residualPath;
      e.cleanupIncomplete = true;
      throw e;
    }
    if (err instanceof A0Error) throw err;
    if (err && err.code === "EXDEV") throw new A0Error("exdev", "rename would cross devices; copy fallback is refused");
    throw err;
  }
  return {
    outcome: "published_materialized",
    dest,
    restored: false,
    verifiedIdentity: false,
    needsExternalSecrets: manifest.needsExternalSecrets,
    completeRunnableBackup: false,
    manifestSha256: sha256Hex(manifestBuf),
    projectionSha256: sha256Hex(projectionBuf),
  };
}

export function readBundle(sandboxParent, fromPath) {
  const abs = assertUnderSandbox(sandboxParent, fromPath, { mustExist: true });
  const st = lstatSync(abs);
  if (st.isSymbolicLink()) throw new A0Error("symlink_rejected", "bundle path must not be a symlink");
  if (!st.isDirectory()) throw new A0Error("not_dir", "bundle path is not a directory");
  const entries = readdirSync(abs, { withFileTypes: true });
  if (entries.length > MAX_FILES) throw new A0Error("too_many_files", "bundle has too many entries");
  const manifestAbs = join(abs, BUNDLE_FILES.manifest);
  const { parsed: manifest, sha256: manifestSha256, buf: manifestBuf } = readJsonFile(manifestAbs);
  if (!manifest || manifest.schema !== SCHEMA) throw new A0Error("unsupported_schema", "manifest schema is not A0 v1");
  if (manifest.version?.configSchema !== CONFIG_SCHEMA) {
    throw new A0Error("unsupported_schema", "manifest config schema is not version 1");
  }
  if (!Array.isArray(manifest.files)) throw new A0Error("bad_manifest", "manifest.files is missing");
  const allowed = new Set([BUNDLE_FILES.manifest, BUNDLE_FILES.projection, BUNDLE_FILES.seal]);
  const fileBufs = {};
  for (const f of manifest.files) {
    if (!f || typeof f.relpath !== "string") throw new A0Error("bad_manifest", "manifest file entry is invalid");
    const rel = posix.normalize(f.relpath);
    if (rel !== f.relpath || rel.startsWith("/") || rel.includes("..") || !allowed.has(rel) || rel === BUNDLE_FILES.manifest) {
      throw new A0Error("bad_relpath", "manifest relpath is outside the bundle allowlist");
    }
    const fp = join(abs, ...rel.split("/"));
    assertUnderSandbox(sandboxParent, fp, { mustExist: true });
    const stf = lstatSync(fp);
    if (stf.isSymbolicLink()) throw new A0Error("symlink_rejected", "bundle member must not be a symlink");
    if (!stf.isFile()) throw new A0Error("not_file", "bundle member is not a regular file");
    if (stf.nlink > 1) throw new A0Error("hardlink_rejected", "bundle member must not be a hardlink");
    if (stf.size > MAX_FILE_BYTES) throw new A0Error("file_too_large", "bundle member exceeds the A0 size bound");
    const buf = readFileSync(fp);
    const hx = sha256Hex(buf);
    if (hx !== f.sha256) throw new A0Error("digest_mismatch", "bundle member digest does not match the manifest");
    if (typeof f.bytes === "number" && f.bytes !== buf.length) {
      throw new A0Error("digest_mismatch", "bundle member size does not match the manifest");
    }
    fileBufs[rel] = buf;
  }
  const projectionBuf = fileBufs[BUNDLE_FILES.projection];
  if (!projectionBuf) throw new A0Error("bad_manifest", "manifest is missing the public projection");
  const listedProj = manifest.files.find((f) => f.relpath === BUNDLE_FILES.projection);
  const projectionSha256 = sha256Hex(projectionBuf);
  if (!listedProj || listedProj.sha256 !== projectionSha256) {
    throw new A0Error("digest_mismatch", "public-projection digest does not match the manifest");
  }
  let projection;
  try {
    projection = JSON.parse(projectionBuf.toString("utf8"));
  } catch {
    throw new A0Error("bad_json", "public projection is not valid JSON");
  }
  assertProjectionSchema(projection);
  let seal = null;
  const sealListed = manifest.files.find((f) => f.relpath === BUNDLE_FILES.seal);
  if (sealListed) {
    const buf = fileBufs[BUNDLE_FILES.seal];
    if (!buf) throw new A0Error("missing_dependency", "manifest lists a seal file that is absent");
    let parsed;
    try {
      parsed = JSON.parse(buf.toString("utf8"));
    } catch {
      throw new A0Error("bad_seal", "seal is not valid JSON");
    }
    seal = { buf, sha256: sha256Hex(buf), bytes: buf.length, parsed };
  }
  return {
    abs,
    manifest,
    manifestSha256,
    manifestBuf,
    projection,
    projectionSha256,
    projectionBuf,
    seal,
  };
}

async function loadHoney() {
  return import("../src/lib/lexis/honey.ts");
}

/**
 * Independently derive the public point/fingerprint from fixture expect material
 * and, when a synthetic passphrase is supplied, from openIdentityVault(seal).
 * Missing pass or expect → not verified. Wrong pass or mismatch → throw (caller must not publish).
 */
export async function verifyBundleIdentity({ sandboxParent, bundle, expectPath, passFile }) {
  if (!expectPath && !passFile) {
    return { verifiedIdentity: false, status: "MATERIALIZED", reason: "no_expect_or_pass" };
  }
  if (!expectPath || !passFile) {
    throw new A0Error("missing_dependency", "verified identity requires both an independent expect file and a synthetic pass file");
  }
  const expectAbs = assertUnderSandbox(sandboxParent, expectPath, { mustExist: true });
  const passAbs = assertUnderSandbox(sandboxParent, passFile, { mustExist: true });
  const { parsed: expectObj } = readJsonFile(expectAbs);
  if (!isPlainObject(expectObj) || typeof expectObj.publicRawB64 !== "string") {
    throw new A0Error("bad_expect", "independent expect must hold publicRawB64");
  }
  const expectRaw = decodePublicRawB64(expectObj.publicRawB64);
  assertPoint(expectRaw);
  const expectFp = fingerprintOfRaw(expectRaw);
  if (typeof expectObj.fingerprint === "string" && expectObj.fingerprint && expectObj.fingerprint !== expectFp) {
    throw new A0Error("fingerprint_mismatch", "independent expect fingerprint does not match derivation");
  }
  if (!bundle.seal) throw new A0Error("missing_dependency", "seal material is required to verify identity");
  const passSt = lstatSync(passAbs);
  if (passSt.nlink > 1) throw new A0Error("hardlink_rejected", "pass file must not be a hardlink");
  const passText = readFileSync(passAbs, "utf8").replace(/^\uFEFF/, "").replace(/\n+$/, "");
  if (!passText) throw new A0Error("missing_dependency", "synthetic pass file is empty");

  const honey = await loadHoney();
  const vault = honey.vaultFromStored(bundle.seal.parsed);
  if (!vault) throw new A0Error("bad_seal", "seal could not be parsed as a stored vault");
  assertProjectionSchema(bundle.projection);
  const km = await honey.openIdentityVault(vault, passText);
  const openedRaw = km.publicRaw instanceof Uint8Array ? km.publicRaw : new Uint8Array(km.publicRaw);
  if (!equal32(openedRaw, expectRaw)) {
    throw new A0Error("identity_mismatch", "opened public point does not match the independent expect");
  }
  if (km.fingerprint !== expectFp) {
    throw new A0Error("identity_mismatch", "opened fingerprint does not match independently derived expect");
  }
  const projRaw = decodePublicRawB64(bundle.projection.identity?.publicRawB64 || "");
  if (!equal32(projRaw, expectRaw)) {
    throw new A0Error("identity_mismatch", "projection public point does not match the independent expect");
  }
  const projX = decodeCanonicalB64url(bundle.projection.identity?.publicJwk?.x || "");
  if (!equal32(projX, expectRaw) || !equal32(projX, openedRaw) || !equal32(projX, projRaw)) {
    throw new A0Error("identity_mismatch", "projection publicJwk.x does not match the opened point or independent expect");
  }
  if (!Array.isArray(expectObj.peers)) {
    throw new A0Error("missing_peer_expect", "verified identity+peer binding requires a complete independent peer list");
  }
  assertCompletePeerBinding(bundle.projection.peers || [], expectObj.peers);
  return { verifiedIdentity: true, status: "VERIFIED_IDENTITY", fingerprint: expectFp };
}

/**
 * Publish a previously projected bundle to a brand-new dest name under the same sandbox.
 * Any existing dest is rejected. Verification, when requested, runs before rename.
 */
export async function publishToSandbox(opts) {
  const root = openSandboxParent(opts.sandboxParent);
  const name = assertNewChildName(opts.destName);
  const dest = join(root, name);
  if (existsSync(dest)) throw new A0Error("dest_exists", "publish dest already exists; any non-empty or pre-existing target is rejected");
  const bundle = readBundle(root, opts.fromPath);

  let verified = { verifiedIdentity: false, status: "MATERIALIZED", reason: "no_expect_or_pass" };
  if (opts.expectPath || opts.passFile) {
    verified = await verifyBundleIdentity({
      sandboxParent: root,
      bundle,
      expectPath: opts.expectPath,
      passFile: opts.passFile,
    });
  }

  const tmp = uniqueTmp(root, name);
  let started = false;
  try {
    mkdir0700(tmp);
    started = true;
    // Publish only the already-validated byte snapshots. Do not re-read the
    // mutable source path after await. Re-check schema and digests on the same buffers.
    if (sha256Hex(bundle.projectionBuf) !== bundle.projectionSha256) {
      throw new A0Error("digest_mismatch", "in-memory projection snapshot digest changed");
    }
    if (sha256Hex(bundle.manifestBuf) !== bundle.manifestSha256) {
      throw new A0Error("digest_mismatch", "in-memory manifest snapshot digest changed");
    }
    assertProjectionSchema(JSON.parse(bundle.projectionBuf.toString("utf8")));
    if (bundle.seal) {
      if (sha256Hex(bundle.seal.buf) !== bundle.seal.sha256) {
        throw new A0Error("digest_mismatch", "in-memory seal snapshot digest changed");
      }
    }
    mkdirSync(join(tmp, "sensitive"), { recursive: false, mode: 0o700 });
    writeFile0600(join(tmp, BUNDLE_FILES.manifest), bundle.manifestBuf);
    writeFile0600(join(tmp, BUNDLE_FILES.projection), bundle.projectionBuf);
    if (bundle.seal) {
      writeFile0600(join(tmp, BUNDLE_FILES.seal), bundle.seal.buf);
    } else {
      try {
        rmSync(join(tmp, "sensitive"), { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
    if (typeof A0_TEST_HOOKS.beforeRename === "function") A0_TEST_HOOKS.beforeRename(tmp, dest);
    renameSync(tmp, dest);
    started = false;
  } catch (err) {
    const { cleanupIncomplete, residualPath } = cleanupOwnTree(tmp, started);
    if (cleanupIncomplete) {
      const e = new A0Error("cleanup_incomplete", "failed to publish and failed to remove the private temp tree");
      e.causeCode = err instanceof A0Error ? err.code : "publish_failed";
      e.residualPath = residualPath;
      e.cleanupIncomplete = true;
      throw e;
    }
    if (err instanceof A0Error) throw err;
    if (err && err.code === "EXDEV") throw new A0Error("exdev", "rename would cross devices; copy fallback is refused");
    throw err;
  }
  return {
    outcome: verified.verifiedIdentity ? "published_verified" : "published_materialized",
    dest,
    restored: Boolean(verified.verifiedIdentity),
    verifiedIdentity: Boolean(verified.verifiedIdentity),
    status: verified.status,
    needsExternalSecrets: Boolean(bundle.manifest.needsExternalSecrets),
    completeRunnableBackup: false,
    cleanupIncomplete: false,
  };
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) throw new A0Error("bad_args", "arguments must be explicit --flags");
    const key = a.slice(2);
    const val = argv[i + 1];
    if (val == null || val.startsWith("--")) throw new A0Error("bad_args", "flag is missing a value");
    out[key] = val;
    i++;
  }
  return out;
}

function report(obj) {
  const safe = {
    outcome: obj.outcome,
    dest: obj.dest,
    restored: obj.restored,
    verifiedIdentity: obj.verifiedIdentity,
    status: obj.status,
    needsExternalSecrets: obj.needsExternalSecrets,
    completeRunnableBackup: false,
    authenticatedEncryption: false,
    manifestSha256: obj.manifestSha256,
    projectionSha256: obj.projectionSha256,
    code: obj.code,
  };
  process.stdout.write(`${JSON.stringify(safe)}\n`);
}

export async function main(argv = process.argv) {
  const cmd = argv[2];
  if (cmd !== "project" && cmd !== "publish" && cmd !== "verify") {
    process.stderr.write(
      "usage: node scripts/lexis-identity-backup.mjs {project|publish|verify} --sandbox-parent DIR ...\n" +
        "FIXTURE_ONLY. Not a complete runnable backup. No default home or env secret lookup.\n",
    );
    process.exitCode = 2;
    return;
  }
  try {
    const args = parseArgs(argv.slice(3));
    if (!args["sandbox-parent"]) throw new A0Error("sandbox_required", "sandbox-parent is required");
    if (cmd === "project") {
      const r = projectToSandbox({
        sandboxParent: args["sandbox-parent"],
        rootName: args["root-name"],
        sourceProfilePath: args.from,
        sourceSealPath: args.seal,
      });
      report(r);
      return;
    }
    if (cmd === "publish") {
      const r = await publishToSandbox({
        sandboxParent: args["sandbox-parent"],
        destName: args["dest-name"],
        fromPath: args.from,
        expectPath: args.expect,
        passFile: args["pass-file"],
      });
      report(r);
      return;
    }
    const bundle = readBundle(args["sandbox-parent"], args.from);
    const r = await verifyBundleIdentity({
      sandboxParent: args["sandbox-parent"],
      bundle,
      expectPath: args.expect,
      passFile: args["pass-file"],
    });
    report({
      outcome: r.verifiedIdentity ? "verified" : "materialized",
      restored: false,
      verifiedIdentity: r.verifiedIdentity,
      status: r.status,
      needsExternalSecrets: Boolean(bundle.manifest.needsExternalSecrets),
      dest: null,
    });
  } catch (err) {
    const code = err instanceof A0Error ? err.code : "internal";
    report({ outcome: "rejected", restored: false, verifiedIdentity: false, completeRunnableBackup: false, code });
    process.exitCode = 1;
  }
}

const entry = process.argv[1] && resolve(process.argv[1]);
if (entry && import.meta.url === `file://${entry}`) {
  await main();
}
