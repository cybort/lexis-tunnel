/**
 * PR-009 A0 FIXTURE_ONLY tests. Synthetic sandbox only.
 * Failures report codes/booleans/hashes, never secret or token values.
 * Does not call agent main, loadConfig, unlockIdentity, or real CLI secret output.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { after, afterEach, test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  A0Error,
  A0_TEST_HOOKS,
  COMPLETE_RUNNABLE_BACKUP,
  AUTHENTICATED_ENCRYPTION,
  SCHEMA,
  fingerprintOfRaw,
  isResidentRelated,
  projectConfig,
  projectToSandbox,
  publishToSandbox,
  readBundle,
  resetA0TestHooks,
  sha256Hex,
  verifyBundleIdentity,
} from "./lexis-identity-backup.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const sandboxes = [];

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), "pr009-a0-"));
  chmodSync(dir, 0o700);
  sandboxes.push(dir);
  return dir;
}

after(() => {
  for (const d of sandboxes) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      /* leftover reported by delivery cleanup, not asserted here */
    }
  }
});

afterEach(() => {
  resetA0TestHooks();
});

const TOKEN = "SYNTHETIC_LINK_TOKEN_FIXTURE";
const STATUS = "SYNTHETIC_STATUS_TOKEN_FIXTURE";
const SOCKS_PASS = "SYNTHETIC_SOCKS_PASS_FIXTURE";
const PASS_OK = "SYNTHETIC_PASSPHRASE_OK";
const PASS_BAD = "SYNTHETIC_PASSPHRASE_BAD";

async function loadCrypto() {
  const honey = await import("../src/lib/lexis/honey.ts");
  const crypto = await import("../src/lib/lexis/crypto.ts");
  const bytes = await import("../src/lib/lexis/bytes.ts");
  return { honey, crypto, bytes };
}

function b64(u8) {
  return Buffer.from(u8).toString("base64");
}

function b64urlDecode(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return new Uint8Array(Buffer.from(s.replaceAll("-", "+").replaceAll("_", "/") + pad, "base64"));
}

async function sealedFixture() {
  const { honey, crypto, bytes } = await loadCrypto();
  const km = await crypto.createIdentity();
  const scalar = b64urlDecode(km.privateJwk.d);
  const saltBuf = new Uint8Array(16);
  globalThis.crypto.getRandomValues(saltBuf);
  const vault = await honey.sealIdentityVault(
    [{ passphrase: PASS_OK, scalar }],
    saltBuf,
    { memoryKiB: 8, iterations: 1, parallelism: 1 },
  );
  const stored = honey.vaultToStored(vault);
  const publicRawB64 = bytes.b64(km.publicRaw);
  const fingerprint = km.fingerprint;
  const peerKm = await crypto.createIdentity();
  const peerRaw = bytes.b64(peerKm.publicRaw);
  const source = {
    version: 1,
    name: "synth-a0",
    role: "edge",
    mode: "fixed-port",
    logLevel: "info",
    peerEndpoint: "127.0.0.1:4443",
    statusToken: STATUS,
    extras: "",
    link: { token: TOKEN, idleMs: 60_000 },
    socksAuth: { user: "synth", pass: SOCKS_PASS },
    identity: {
      id: "n1",
      name: "me",
      publicJwk: { kty: km.publicJwk.kty, crv: km.publicJwk.crv, x: km.publicJwk.x, ext: true },
      privateJwk: km.privateJwk,
      publicRawB64,
      fingerprint,
    },
    peers: [
      {
        id: "p1",
        name: "peer",
        endpoint: "127.0.0.1:5555",
        transport: "tcp",
        publicRawB64: peerRaw,
        wsPath: "/lexis",
        wsHost: "",
        relay: false,
        exit: false,
        targets: [],
      },
    ],
    frame: { dte: "bb-k-v4s", dteCheck: true, maxExpansion: 2 },
    inbounds: [],
    rules: [],
  };
  return { source, stored, publicRawB64, fingerprint, peerRaw, km };
}

function writeJson(path, obj) {
  writeFileSync(path, `${JSON.stringify(obj, null, 2)}\n`, { mode: 0o600 });
}

function textHasPlanted(text) {
  return text.includes(TOKEN) || text.includes(STATUS) || text.includes(SOCKS_PASS);
}

function projectionLeak(projection, sourcePrivateD) {
  const text = JSON.stringify(projection);
  const leakedPlanted = textHasPlanted(text);
  const leakedD = typeof sourcePrivateD === "string" && sourcePrivateD.length > 8 && text.includes(sourcePrivateD);
  const hasPrivateJwk = Object.prototype.hasOwnProperty.call(projection.identity || {}, "privateJwk");
  const hasD = projection.identity?.publicJwk && Object.prototype.hasOwnProperty.call(projection.identity.publicJwk, "d");
  return { leaked: leakedPlanted || leakedD || hasPrivateJwk || hasD, leakedPlanted, leakedD, hasPrivateJwk, hasD };
}

test("module flags refuse complete-backup and AEAD claims", () => {
  assert.equal(COMPLETE_RUNNABLE_BACKUP, false);
  assert.equal(AUTHENTICATED_ENCRYPTION, false);
  assert.equal(SCHEMA, "pr009-a0-identity-projection-v1");
});

test("allowlist drops token, statusToken, socks pass, and private JWK; marks external secrets", async () => {
  const { source } = await sealedFixture();
  const r = projectConfig(source);
  assert.equal(r.needsExternalSecrets, true);
  const ids = r.externalSecrets.map((e) => e.id).sort();
  assert.ok(ids.includes("link.token"));
  assert.ok(ids.includes("statusToken"));
  assert.ok(ids.includes("socksAuth.pass"));
  assert.ok(ids.includes("identity.privateJwk"));
  assert.ok(r.omittedKnownNonSecret.includes("inbounds"));
  assert.ok(r.omittedKnownNonSecret.includes("frame.maxExpansion"));
  const leak = projectionLeak(r.projection, source.identity.privateJwk.d);
  assert.equal(leak.leaked, false);
  assert.equal(r.projection.identity.publicJwk.kty, "OKP");
  assert.equal(r.projection.identity.publicJwk.crv, "X25519");
  assert.equal(typeof r.projection.identity.publicRawB64, "string");
  assert.equal(r.projection.frame.dte, "bb-k-v4s");
  assert.equal(r.projection.frame.maxExpansion, undefined);
  assert.equal(r.projection.link, undefined);
  assert.equal(r.projection.statusToken, undefined);
  assert.equal(r.projection.socksAuth, undefined);
});

test("unknown nested field is rejected, not silently dropped", async () => {
  const { source } = await sealedFixture();
  source.identity.nestedUnknown = { maybeSecret: "x" };
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "unknown_field");
});

test("non-empty opaque extras are rejected", async () => {
  const { source } = await sealedFixture();
  source.extras = "opaque-unclassified";
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "opaque_extras");
});

test("endpoint with userinfo is rejected", async () => {
  const { source } = await sealedFixture();
  source.peerEndpoint = "tcp://user:pass@127.0.0.1:4443";
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "unsafe_endpoint");
});

test("unknown top-level field is rejected (no secret-guessing blacklist)", async () => {
  const { source } = await sealedFixture();
  source.brandNewExtension = "??";
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "unknown_field");
});

test("project + publish without expect/pass is MATERIALIZED, not verified, and dest is a new empty name", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle1",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  assert.equal(projected.verifiedIdentity, false);
  assert.equal(projected.restored, false);
  assert.equal(projected.needsExternalSecrets, true);
  const bundleText = `${readFileSync(join(projected.dest, "public-projection.json"), "utf8")}${readFileSync(join(projected.dest, "manifest.json"), "utf8")}`;
  assert.equal(textHasPlanted(bundleText), false);
  const manifest = JSON.parse(readFileSync(join(projected.dest, "manifest.json"), "utf8"));
  assert.equal(manifest.completeRunnableBackup, false);
  assert.equal(manifest.authenticatedEncryption, false);
  assert.equal(manifest.needsExternalSecrets, true);
  assert.ok(manifest.warnings.some((w) => /not a complete runnable backup/.test(w)));
  const published = await publishToSandbox({
    sandboxParent: dir,
    destName: "restored1",
    fromPath: projected.dest,
  });
  assert.equal(published.status, "MATERIALIZED");
  assert.equal(published.verifiedIdentity, false);
  assert.equal(published.restored, false);
  assert.ok(existsSync(published.dest));
  // independent fingerprint still derives from the public fixture
  const proj = JSON.parse(readFileSync(join(published.dest, "public-projection.json"), "utf8"));
  const raw = Buffer.from(proj.identity.publicRawB64, "base64");
  assert.equal(fingerprintOfRaw(raw), fingerprint);
  assert.equal(proj.identity.publicRawB64, publicRawB64);
});

test("publish rejects a dest that already exists (including empty dir)", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle2",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  mkdirSync(join(dir, "already"), { mode: 0o700 });
  let code = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "already", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "dest_exists");
});

test("publish rejects a symlink ancestor / dest alias", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle3",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  mkdirSync(join(dir, "real-child"), { mode: 0o700 });
  symlinkSync(join(dir, "real-child"), join(dir, "link-child"));
  let code = null;
  try {
    // dest name cannot be a symlink pre-existing; also reject using a symlinked sandbox
    await publishToSandbox({ sandboxParent: join(dir, "link-child"), destName: "out", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "symlink_rejected");
});

test("sandbox or dest on a real resident path is rejected", () => {
  const home = process.env.HOME;
  assert.ok(typeof home === "string" && home);
  assert.equal(isResidentRelated(join(home, ".config", "lexis")), true);
  assert.equal(isResidentRelated(join(home, ".config", "lexis", "subdir")), true);
  let code = null;
  try {
    projectToSandbox({
      sandboxParent: join(home, ".config", "lexis"),
      rootName: "nope",
      sourceProfilePath: join(home, ".config", "lexis", "x.json"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "resident_path");
});

test("independent expect mismatch rejects and does not publish", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  const other = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), { publicRawB64: other.publicRawB64, fingerprint: other.fingerprint });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle4",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  let code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-mismatch",
      fromPath: projected.dest,
      expectPath: join(dir, "expect.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "identity_mismatch");
  assert.equal(existsSync(join(dir, "restored-mismatch")), false);
});

test("wrong passphrase rejects and does not publish (honey may not throw)", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), { publicRawB64, fingerprint, peers: [{ id: "p1", publicRawB64: source.peers[0].publicRawB64 }] });
  writeFileSync(join(dir, "pass.txt"), `${PASS_BAD}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle5",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  let code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-badpass",
      fromPath: projected.dest,
      expectPath: join(dir, "expect.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "identity_mismatch");
  assert.equal(existsSync(join(dir, "restored-badpass")), false);
});

test("missing seal listed as required for verify is missing_dependency", async () => {
  const dir = sandbox();
  const { source, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "expect.json"), { publicRawB64, fingerprint });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle6",
    sourceProfilePath: join(dir, "source.json"),
  });
  let code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-noseal",
      fromPath: projected.dest,
      expectPath: join(dir, "expect.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "missing_dependency");
  assert.equal(existsSync(join(dir, "restored-noseal")), false);
});

test("peer binding mismatch against independent expect rejects", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  const other = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), {
    publicRawB64,
    fingerprint,
    peers: [{ id: "p1", publicRawB64: other.peerRaw }],
  });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle7",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  let code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-peer",
      fromPath: projected.dest,
      expectPath: join(dir, "expect.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "peer_mismatch");
  assert.equal(existsSync(join(dir, "restored-peer")), false);
});

test("digest mismatch rejects and does not publish", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle8",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  const projPath = join(projected.dest, "public-projection.json");
  const cur = JSON.parse(readFileSync(projPath, "utf8"));
  cur.name = "tampered-name";
  writeFileSync(projPath, `${JSON.stringify(cur)}\n`);
  let code = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "restored-digest", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "digest_mismatch");
  assert.equal(existsSync(join(dir, "restored-digest")), false);
});

test("hardlink payload in the bundle is rejected", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle9",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  const victim = join(dir, "outside-dup.json");
  writeJson(victim, { x: 1 });
  rmSync(join(projected.dest, "public-projection.json"));
  linkSync(victim, join(projected.dest, "public-projection.json"));
  // also repair manifest hash would still fail hardlink first
  let code = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "restored-hl", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "hardlink_rejected");
});

test("correct pass plus independent expect verifies and publishes restored=true", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), {
    publicRawB64,
    fingerprint,
    peers: [{ id: "p1", publicRawB64: source.peers[0].publicRawB64 }],
  });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle10",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  const published = await publishToSandbox({
    sandboxParent: dir,
    destName: "restored-ok",
    fromPath: projected.dest,
    expectPath: join(dir, "expect.json"),
    passFile: join(dir, "pass.txt"),
  });
  assert.equal(published.verifiedIdentity, true);
  assert.equal(published.restored, true);
  assert.equal(published.status, "VERIFIED_IDENTITY");
  assert.equal(published.completeRunnableBackup, false);
  assert.ok(existsSync(published.dest));
  const outText = `${readFileSync(join(published.dest, "public-projection.json"), "utf8")}${readFileSync(join(published.dest, "manifest.json"), "utf8")}`;
  assert.equal(textHasPlanted(outText), false);
});

test("CLI requires an explicit subcommand and sandbox-parent; does not default to HOME", () => {
  const cli = join(HERE, "lexis-identity-backup.mjs");
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--import", new URL("./lexis-pr009-ts-register.mjs", import.meta.url).pathname, cli], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /FIXTURE_ONLY|sandbox-parent|usage/);
  assert.doesNotMatch(r.stderr, /LEXIS_PASSPHRASE/);
  assert.equal((r.stdout || "").includes(TOKEN), false);
});

test("verify without dest still distinguishes MATERIALIZED vs verified; no agent main", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), { publicRawB64, fingerprint, peers: [{ id: "p1", publicRawB64: source.peers[0].publicRawB64 }] });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle11",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  const bundle = readBundle(dir, projected.dest);
  const none = await verifyBundleIdentity({ sandboxParent: dir, bundle });
  assert.equal(none.verifiedIdentity, false);
  assert.equal(none.status, "MATERIALIZED");
  const ok = await verifyBundleIdentity({
    sandboxParent: dir,
    bundle,
    expectPath: join(dir, "expect.json"),
    passFile: join(dir, "pass.txt"),
  });
  assert.equal(ok.verifiedIdentity, true);
  assert.equal(ok.status, "VERIFIED_IDENTITY");
  assert.equal(typeof sha256Hex(Buffer.from("x")), "string");
});


test("frame allowlisted fields reject nested object canaries", async () => {
  const { source } = await sealedFixture();
  source.frame.dte = { token: "SYNTHETIC_CANARY" };
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "bad_frame");
  source.frame.dte = "bb-k-v4s";
  source.frame.dteCheck = { unknown: "SYNTHETIC_CANARY" };
  code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "bad_frame");
});

test("non-string extras object is rejected, not silently omitted", async () => {
  const { source } = await sealedFixture();
  source.extras = { nested: "SYNTHETIC_CANARY" };
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "opaque_extras");
});

test("illegal projection with a self-consistent manifest hash is still rejected on publish", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-f1-schema",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  const projPath = join(projected.dest, "public-projection.json");
  const manifestPath = join(projected.dest, "manifest.json");
  const cur = JSON.parse(readFileSync(projPath, "utf8"));
  cur.frame = { dte: { token: "SYNTHETIC_CANARY" }, dteCheck: true };
  const projBuf = Buffer.from(`${JSON.stringify(cur, null, 2)}\n`);
  writeFileSync(projPath, projBuf);
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const entry = manifest.files.find((f) => f.relpath === "public-projection.json");
  entry.sha256 = sha256Hex(projBuf);
  entry.bytes = projBuf.length;
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  let code = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "restored-bad-schema", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "bad_frame");
  assert.equal(existsSync(join(dir, "restored-bad-schema")), false);
});

test("publicJwk.x from a different identity is rejected and never verified", async () => {
  const { source } = await sealedFixture();
  const other = await sealedFixture();
  source.identity.publicJwk = {
    kty: "OKP",
    crv: "X25519",
    x: other.km.publicJwk.x,
    ext: true,
  };
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "identity_mismatch");
});

test("verified restore requires a complete independent peer expect; missing peers is not success", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), { publicRawB64, fingerprint });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-f2-nopeer",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  let code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-nopeer",
      fromPath: projected.dest,
      expectPath: join(dir, "expect.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "missing_peer_expect");
  assert.equal(existsSync(join(dir, "restored-nopeer")), false);
});

test("duplicate, extra, or missing peers versus the complete expect are rejected", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  const other = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-f2-set",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });

  writeJson(join(dir, "expect-dup.json"), {
    publicRawB64,
    fingerprint,
    peers: [
      { id: "p1", publicRawB64: source.peers[0].publicRawB64 },
      { id: "p1", publicRawB64: source.peers[0].publicRawB64 },
    ],
  });
  let code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-dup",
      fromPath: projected.dest,
      expectPath: join(dir, "expect-dup.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "duplicate_peer_id");
  assert.equal(existsSync(join(dir, "restored-dup")), false);

  writeJson(join(dir, "expect-extra.json"), {
    publicRawB64,
    fingerprint,
    peers: [
      { id: "p1", publicRawB64: source.peers[0].publicRawB64 },
      { id: "p2", publicRawB64: other.peerRaw },
    ],
  });
  code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-extra",
      fromPath: projected.dest,
      expectPath: join(dir, "expect-extra.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "peer_mismatch");
  assert.equal(existsSync(join(dir, "restored-extra")), false);

  writeJson(join(dir, "expect-empty.json"), { publicRawB64, fingerprint, peers: [] });
  code = null;
  try {
    await publishToSandbox({
      sandboxParent: dir,
      destName: "restored-removed",
      fromPath: projected.dest,
      expectPath: join(dir, "expect-empty.json"),
      passFile: join(dir, "pass.txt"),
    });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "peer_mismatch");
  assert.equal(existsSync(join(dir, "restored-removed")), false);
});

test("publish uses the verified snapshot if the source is replaced during await", async () => {
  const dir = sandbox();
  const { source, stored, publicRawB64, fingerprint } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  writeJson(join(dir, "expect.json"), {
    publicRawB64,
    fingerprint,
    peers: [{ id: "p1", publicRawB64: source.peers[0].publicRawB64 }],
  });
  writeFileSync(join(dir, "pass.txt"), `${PASS_OK}\n`, { mode: 0o600 });
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-f3",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  const origProj = readFileSync(join(projected.dest, "public-projection.json"));
  const origMan = readFileSync(join(projected.dest, "manifest.json"));
  const pending = publishToSandbox({
    sandboxParent: dir,
    destName: "restored-snap",
    fromPath: projected.dest,
    expectPath: join(dir, "expect.json"),
    passFile: join(dir, "pass.txt"),
  });
  const tampered = JSON.parse(origProj.toString("utf8"));
  tampered.name = "tampered-during-verify";
  writeFileSync(join(projected.dest, "public-projection.json"), `${JSON.stringify(tampered)}\n`);
  const published = await pending;
  assert.equal(published.verifiedIdentity, true);
  assert.equal(published.restored, true);
  assert.ok(existsSync(published.dest));
  const outProj = readFileSync(join(published.dest, "public-projection.json"));
  const outMan = readFileSync(join(published.dest, "manifest.json"));
  assert.equal(sha256Hex(outProj), sha256Hex(origProj));
  assert.equal(sha256Hex(outMan), sha256Hex(origMan));
  assert.equal(JSON.parse(outProj.toString("utf8")).name, "synth-a0");
});

test("write failure does not publish a dest or report restored", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-e1-write",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  mkdirSync(join(dir, "keep-me"), { mode: 0o700 });
  writeFileSync(join(dir, "keep-me", "marker.txt"), "own\n", { mode: 0o600 });
  A0_TEST_HOOKS.beforeWrite = () => {
    throw new A0Error("write_failed", "injected write failure");
  };
  let code = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "restored-writefail", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "write_failed");
  assert.equal(existsSync(join(dir, "restored-writefail")), false);
  assert.equal(existsSync(join(dir, "keep-me", "marker.txt")), true);
  const leftovers = [];
  for (const name of requireList(dir)) {
    if (name.startsWith(".pr009-tmp-")) leftovers.push(name);
  }
  assert.equal(leftovers.length, 0);
});

test("rename EXDEV does not publish or copy-fallback, and own tmp is cleaned", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-e1-ren",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  mkdirSync(join(dir, "keep-me-ren"), { mode: 0o700 });
  A0_TEST_HOOKS.beforeRename = () => {
    const err = new Error("cross-device");
    err.code = "EXDEV";
    throw err;
  };
  let code = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "restored-exdev", fromPath: projected.dest });
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "exdev");
  assert.equal(existsSync(join(dir, "restored-exdev")), false);
  assert.equal(existsSync(join(dir, "keep-me-ren")), true);
  const leftovers = requireList(dir).filter((n) => n.startsWith(".pr009-tmp-"));
  assert.equal(leftovers.length, 0);
});

test("cleanup failure is marked incomplete, residual is only the own tmp, dest is not restored", async () => {
  const dir = sandbox();
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  const projected = projectToSandbox({
    sandboxParent: dir,
    rootName: "bundle-e1-cu",
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
  mkdirSync(join(dir, "keep-me-cu"), { mode: 0o700 });
  writeFileSync(join(dir, "keep-me-cu", "marker.txt"), "own\n", { mode: 0o600 });
  A0_TEST_HOOKS.beforeRename = () => {
    const err = new Error("cross-device");
    err.code = "EXDEV";
    throw err;
  };
  A0_TEST_HOOKS.beforeCleanup = () => {
    throw new Error("injected cleanup failure");
  };
  let err = null;
  try {
    await publishToSandbox({ sandboxParent: dir, destName: "restored-cu", fromPath: projected.dest });
  } catch (e) {
    err = e;
  }
  assert.equal(err instanceof A0Error, true);
  assert.equal(err.code, "cleanup_incomplete");
  assert.equal(err.cleanupIncomplete, true);
  assert.equal(existsSync(join(dir, "restored-cu")), false);
  assert.equal(existsSync(join(dir, "keep-me-cu", "marker.txt")), true);
  assert.equal(typeof err.residualPath, "string");
  assert.equal(dirname(err.residualPath), dir);
  assert.equal(basename(err.residualPath).startsWith(".pr009-tmp-"), true);
  assert.equal(existsSync(err.residualPath), true);
  rmSync(err.residualPath, { recursive: true, force: true });
});

function requireList(dir) {
  return readdirSync(dir);
}

function writeSelfConsistentProjection(bundleDir, mutate) {
  const projPath = join(bundleDir, "public-projection.json");
  const manifestPath = join(bundleDir, "manifest.json");
  const cur = JSON.parse(readFileSync(projPath, "utf8"));
  mutate(cur);
  const projBuf = Buffer.from(`${JSON.stringify(cur, null, 2)}\n`);
  writeFileSync(projPath, projBuf);
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const entry = manifest.files.find((f) => f.relpath === "public-projection.json");
  entry.sha256 = sha256Hex(projBuf);
  entry.bytes = projBuf.length;
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
}

async function projectFreshBundle(dir, rootName) {
  const { source, stored } = await sealedFixture();
  writeJson(join(dir, "source.json"), source);
  writeJson(join(dir, "seal.json"), stored);
  return projectToSandbox({
    sandboxParent: dir,
    rootName,
    sourceProfilePath: join(dir, "source.json"),
    sourceSealPath: join(dir, "seal.json"),
  });
}

test("project rejects a peer name object instead of coercing it to an empty string", async () => {
  const { source } = await sealedFixture();
  source.peers[0].name = { token: "SYNTHETIC_CANARY" };
  let code = null;
  try {
    projectConfig(source);
  } catch (err) {
    code = err instanceof A0Error ? err.code : "other";
  }
  assert.equal(code, "bad_peer");
});

test("self-consistent illegal leaf types are rejected on publish and leave no dest", async () => {
  const cases = [
    {
      id: "peer-name-object",
      dest: "r4-peer-name",
      code: "bad_peer",
      mutate: (p) => {
        p.peers[0].name = { token: "SYNTHETIC_CANARY" };
      },
    },
    {
      id: "jwk-ext-object",
      dest: "r4-jwk-ext",
      code: "bad_public_jwk",
      mutate: (p) => {
        p.identity.publicJwk.ext = { unknown: "SYNTHETIC_CANARY" };
      },
    },
    {
      id: "peer-relay-object",
      dest: "r4-relay",
      code: "bad_peer",
      mutate: (p) => {
        p.peers[0].relay = { token: "SYNTHETIC_CANARY" };
      },
    },
    {
      id: "peer-exit-object",
      dest: "r4-exit",
      code: "bad_peer",
      mutate: (p) => {
        p.peers[0].exit = { token: "SYNTHETIC_CANARY" };
      },
    },
    {
      id: "peer-targets-object-member",
      dest: "r4-targets",
      code: "bad_peer",
      mutate: (p) => {
        p.peers[0].targets = [{ token: "SYNTHETIC_CANARY" }];
      },
    },
    {
      id: "peer-transport-object",
      dest: "r4-transport",
      code: "bad_peer",
      mutate: (p) => {
        p.peers[0].transport = { token: "SYNTHETIC_CANARY" };
      },
    },
    {
      id: "peer-wspath-object",
      dest: "r4-wspath",
      code: "bad_peer",
      mutate: (p) => {
        p.peers[0].wsPath = { token: "SYNTHETIC_CANARY" };
      },
    },
  ];
  for (const c of cases) {
    const dir = sandbox();
    const projected = await projectFreshBundle(dir, `bundle-${c.id}`);
    writeSelfConsistentProjection(projected.dest, c.mutate);
    let code = null;
    try {
      await publishToSandbox({ sandboxParent: dir, destName: c.dest, fromPath: projected.dest });
    } catch (err) {
      code = err instanceof A0Error ? err.code : "other";
    }
    assert.equal(code, c.code, c.id);
    assert.equal(existsSync(join(dir, c.dest)), false, c.id);
  }
});
