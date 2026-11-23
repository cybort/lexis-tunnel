import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, rmSync, writeFileSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { preflight, runCli, formatReport, FIRST_BATCH_RULES, parseHostPort, strictBase64 } from "../public/agent/lexis-preflight.mjs";


const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const preflightBin = join(root, "public/agent/lexis-preflight.mjs");
const tripwire = join(here, "lexis-pr007-import-tripwire.mjs");

const CANARY_TOKEN = "CANARY_TOKEN_r32_7f3a9c1e_DO_NOT_ECHO";
const CANARY_STATUS = "CANARY_STATUS_r32_b81d_DO_NOT_ECHO";
const CANARY_PASS = "CANARY_SOCKS_r32_aa91_DO_NOT_ECHO";
const CANARY_D = "CANARYPRIVATEJWKD_r32_xx";

function validBase(extra = {}) {
  return {
    version: 1,
    role: "edge",
    mode: "fixed-port",
    inbounds: [{ protocol: "socks", listen: "127.0.0.1", port: 1080 }],
    ...extra,
  };
}

function reportOf(obj, opts = {}) {
  return preflight({ configText: JSON.stringify(obj), ...opts });
}

function noCanary(text) {
  const s = String(text);
  assert.equal(s.includes(CANARY_TOKEN), false);
  assert.equal(s.includes(CANARY_STATUS), false);
  assert.equal(s.includes(CANARY_PASS), false);
  assert.equal(s.includes(CANARY_D), false);
}

function codes(r) {
  return r.findings.map((f) => f.code);
}

test("A1 valid fixed-port edge exits 0, ready is never true, not READY in text", () => {
  const r = reportOf(validBase());
  assert.equal(r.exit, 0);
  assert.equal(r.ok, true);
  assert.equal(r.ready, false);
  assert.equal(r.verifiedSecrets, false);
  const text = formatReport(r, "text");
  const json = formatReport(r, "json");
  assert.equal(/ready=true/i.test(text), false);
  assert.equal(/ready\s*=\s*true/i.test(text), false);
  assert.match(text, /not READY/);
  assert.equal(/install(?:ation)? available|secrets? (?:already )?verif/i.test(text), false);
  assert.equal(JSON.parse(json).ready, false);
});

test("A2 old valid config missing new keys uses documented defaults and still exits 0", () => {
  const r = reportOf(validBase());
  assert.equal(r.exit, 0);
  const paths = r.defaultsApplied.map((d) => d.path);
  assert.ok(paths.includes("link.udpMax"));
  assert.ok(paths.includes("tun.ip6FragMaxDatagrams"));
  const udp = r.defaultsApplied.find((d) => d.path === "link.udpMax");
  assert.equal(udp.value, 64);
});

test("A4 env off does not force exit 3", () => {
  const r = reportOf(validBase());
  assert.equal(r.envProbe, "off");
  assert.equal(r.exit, 0);
  assert.equal(r.findings.some((f) => f.class === "UNKNOWN" && String(f.code).startsWith("listeners")), false);
});

test("B1 missing role and typo role are INVALID", () => {
  const missing = reportOf({ version: 1, mode: "fixed-port", inbounds: [{ protocol: "socks", listen: "127.0.0.1", port: 1080 }] });
  assert.equal(missing.exit, 1);
  assert.ok(codes(missing).includes("role"));
  const typo = reportOf(validBase({ role: "edg" }));
  assert.equal(typo.exit, 1);
  assert.ok(codes(typo).includes("role"));
});

test("B2 missing file and bad JSON are exit 4", () => {
  const missing = preflight({ configPath: join(root, "this-file-does-not-exist-pr007.json") });
  assert.equal(missing.exit, 4);
  const bad = preflight({ configPath: "x", configText: "{ not json" });
  assert.equal(bad.exit, 4);
  assert.ok(codes(bad).includes("json_syntax"));
  noCanary(formatReport(bad, "text") + formatReport(bad, "json"));
});

test("B3 mode typo is INVALID; omitted mode defaults to fixed-port", () => {
  const typo = reportOf(validBase({ mode: "sistem-forward" }));
  assert.equal(typo.exit, 1);
  assert.ok(codes(typo).includes("mode"));
  const { mode: _m, ...rest } = validBase();
  const omitted = reportOf(rest);
  assert.equal(omitted.exit, 0);
  assert.ok(omitted.defaultsApplied.some((d) => d.path === "mode" && d.value === "fixed-port"));
});

test("B4 duplicate inbound listen:port is INVALID", () => {
  const r = reportOf(validBase({
    inbounds: [
      { protocol: "socks", listen: "127.0.0.1", port: 1080 },
      { protocol: "http", listen: "127.0.0.1", port: 1080 },
    ],
  }));
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("port_collision"));
});

test("B5 fixed-port with empty inbounds is INVALID", () => {
  const r = reportOf({ version: 1, role: "edge", mode: "fixed-port", inbounds: [] });
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("no_inbound"));
});

test("B6 peer endpoint and public key format", () => {
  const raw = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; // 32 zero bytes, strict std b64
  assert.equal(strictBase64(raw, "std").length, 32);
  const goodEp = reportOf(validBase({
    role: "edge",
    peers: [{ endpoint: "203.0.113.8:443", publicRawB64: raw, exit: true }],
    link: { token: "A".repeat(22) + "a1!" },
  }));
  /* token may still be weak; just check endpoint parser first */
  assert.ok(parseHostPort("203.0.113.8:443"));
  assert.ok(parseHostPort("[2001:db8::1]:443"));
  assert.equal(parseHostPort("2001:db8::1:443"), null);
  const badKey = reportOf(validBase({
    peers: [{ endpoint: "203.0.113.8:443", publicRawB64: "abc!====not-base64" }],
    link: { token: "abcdefghijklmnopqrstuvwxyzABCDEF0123456789+/" },
  }));
  assert.equal(badKey.exit, 1);
  assert.ok(codes(badKey).includes("peer_pubkey"));
  const lax = "abc!AAAA"; // illegal char that Buffer.from would ignore
  const badLax = reportOf(validBase({
    peers: [{ endpoint: "203.0.113.8:443", publicRawB64: "@@@@" }],
    link: { token: "abcdefghijklmnopqrstuvwxyzABCDEF0123456789+/" },
  }));
  assert.equal(badLax.exit, 1);
});

test("B7 weak or missing token when joined is INVALID and never echoes canaries", () => {
  const r = reportOf(validBase({
    peers: [{ endpoint: "203.0.113.8:443", publicRawB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", exit: true }],
    link: { token: "short" },
    statusToken: CANARY_TOKEN,
    socksAuth: { user: "u", pass: CANARY_PASS },
  }));
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("token_entropy"));
  noCanary(JSON.stringify(r) + formatReport(r, "text") + formatReport(r, "json"));
});

test("B8 explicit out-of-range udpMax is INVALID; typo-adjacent extension is WARN not hard error", () => {
  const oor = reportOf(validBase({ link: { udpMax: 99999 } }));
  assert.equal(oor.exit, 1);
  assert.ok(codes(oor).includes("out_of_range"));
  const ext = reportOf(validBase({ link: { udpMaxx: 16 } }));
  assert.equal(ext.exit, 0);
  assert.ok(ext.findings.some((f) => f.code === "unknown_extension" && f.class === "WARN" && f.path === "link.udpMaxx"));
  assert.ok(ext.defaultsApplied.some((d) => d.path === "link.udpMax" && d.value === 64));
});

test("B9 unknown windows.method is INVALID", () => {
  const r = reportOf(validBase({ windows: { method: "socks" } }));
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("windows_method"));
});

test("B10 android capture all with packages is INVALID", () => {
  const r = reportOf(validBase({
    android: { capture: "all", capturePackages: ["com.example.app"], agentInVpnProcess: false },
  }));
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("android_capture"));
});

test("B11 illegal processDefault is INVALID", () => {
  const r = reportOf(validBase({ processDefault: "permit" }));
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("process_default"));
});

test("C3 env-json missing listeners is UNKNOWN 3 when static is valid", () => {
  const r = preflight({ configText: JSON.stringify(validBase()), envEnabled: true, envSnapshot: {} });
  assert.equal(r.exit, 3);
  assert.ok(codes(r).includes("listeners_missing"));
});

test("C4 TCP LISTEN does not count as UDP occupancy; UDP table does", () => {
  const cfg = validBase();
  const tcpOnly = preflight({
    configText: JSON.stringify(cfg),
    envEnabled: true,
    envSnapshot: {
      listeners: [{ transport: "tcp", address: "127.0.0.1", port: 1080, state: "LISTEN" }],
      tunDev: { ok: true },
      euid: 0,
      caps: { netAdmin: true },
      commands: { ip: true },
    },
  });
  /* SOCKS listens TCP on the configured port only; UDP associate binds an ephemeral port (udp.bind(0)). */
  assert.equal(tcpOnly.exit, 2);
  assert.ok(tcpOnly.findings.some((f) => f.code === "port_occupied" && f.message.includes("tcp")));
  assert.equal(tcpOnly.findings.some((f) => f.code === "port_occupied" && f.message.includes("udp")), false);

  const udpOcc = preflight({
    configText: JSON.stringify(cfg),
    envEnabled: true,
    envSnapshot: {
      listeners: [{ transport: "udp", address: "127.0.0.1", port: 1080 }],
      tunDev: { ok: true },
      euid: 0,
      caps: { netAdmin: true },
      commands: { ip: true },
    },
  });
  /* A UDP 1080 sample must not be treated as a SOCKS fixed-port bind. */
  assert.equal(udpOcc.exit, 0, JSON.stringify(udpOcc.findings));
  assert.equal(udpOcc.findings.some((f) => f.code === "port_occupied"), false);
});

test("injection isolation: env-json does not fall back to host, missing field stays UNKNOWN", () => {
  const r = preflight({
    configText: JSON.stringify(validBase({ mode: "system-forward", linux: { method: "tun" } })),
    envEnabled: true,
    envSnapshot: {
      listeners: [],
      /* tunDev omitted on purpose */
      euid: 0,
      caps: { netAdmin: true },
      commands: { ip: true },
    },
  });
  assert.equal(r.exit, 3);
  assert.ok(codes(r).includes("tun_missing"));
});

test("C1 tunDev.ok false is CAPABILITY 2", () => {
  const r = preflight({
    configText: JSON.stringify(validBase({ mode: "system-forward", role: "edge", linux: { method: "tun" } })),
    envEnabled: true,
    envSnapshot: {
      listeners: [],
      tunDev: { ok: false },
      euid: 0,
      caps: { netAdmin: true },
      commands: { ip: true },
    },
  });
  assert.equal(r.exit, 2);
  assert.ok(codes(r).includes("tun_missing_dev"));
});

test("mixed priority: INVALID wins over UNKNOWN, both findings kept", () => {
  const r = preflight({
    configText: JSON.stringify(validBase({ role: "nope" })),
    envEnabled: true,
    envSnapshot: {},
  });
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("role"));
  assert.ok(codes(r).includes("listeners_missing"));
});

test("seal-only required identity exits 3 without unlock", () => {
  const r = preflight({
    configText: JSON.stringify({
      version: 1,
      role: "gate",
      mode: "fixed-port",
      inbounds: [{ protocol: "tunnel", listen: "0.0.0.0", port: 18443 }],
      peers: [{ endpoint: "203.0.113.8:443", publicRawB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", exit: true }],
      link: { token: "abcdefghijklmnopqrstuvwxyzABCDEF0123456789+/" },
    }),
    sealExists: true,
  });
  assert.equal(r.exit, 3);
  assert.ok(codes(r).includes("seal_only"));
  assert.equal(r.ready, false);
});

test("missing identity without seal is INVALID", () => {
  const r = preflight({
    configText: JSON.stringify({
      version: 1,
      role: "gate",
      inbounds: [{ protocol: "tunnel", listen: "0.0.0.0", port: 18443 }],
      peers: [{ endpoint: "203.0.113.8:443", publicRawB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", exit: true }],
      link: { token: "abcdefghijklmnopqrstuvwxyzABCDEF0123456789+/" },
    }),
    sealExists: false,
  });
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("identity_missing"));
});

test("required public identity format OK is UNKNOWN 3; format is not a substitute for consistency", () => {
  const raw = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const r = reportOf({
    version: 1,
    role: "gate",
    inbounds: [{ protocol: "tunnel", listen: "0.0.0.0", port: 18443 }],
    identity: { publicRawB64: raw, publicJwk: { kty: "OKP", crv: "X25519", x: Buffer.alloc(32).toString("base64url") } },
    peers: [{ endpoint: "203.0.113.8:443", publicRawB64: raw, exit: true }],
    link: { token: "abcdefghijklmnopqrstuvwxyzABCDEF0123456789+/" },
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.equal(r.ok, false);
  assert.ok(codes(r).includes("identity_match_unverified"));
  assert.ok(r.unverified.includes("identity.privateJwk.match"));
  assert.equal(r.ready, false);
  assert.equal(r.verifiedSecrets, false);
});

test("canaries never leak on json syntax, findings, or stacks", () => {
  const text = `{ "link": { "token": "${CANARY_TOKEN}" }, "statusToken": "${CANARY_STATUS}", "socksAuth": { "pass": "${CANARY_PASS}" }, "identity": { "privateJwk": { "d": "${CANARY_D}" } } `;
  const r = preflight({ configText: text });
  assert.equal(r.exit, 4);
  const blob = formatReport(r, "text") + formatReport(r, "json") + JSON.stringify(r);
  noCanary(blob);
});

test("CLI help is 0; unknown flag and host env-probe are 4", () => {
  assert.equal(runCli(["--help"]).exit, 0);
  assert.equal(runCli(["--nope"]).exit, 4);
  assert.equal(runCli(["--env-probe"]).exit, 4);
  assert.equal(runCli(["--format", "xml"]).exit, 4);
});

test("CLI EACCES on config file is exit 4", () => {
  const dir = join(tmpdir(), `pr007-eacces-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "lexis.config.json");
  writeFileSync(path, JSON.stringify(validBase()));
  chmodSync(path, 0);
  try {
    const r = runCli(["--config", path, "--format", "json"]);
    assert.equal(r.exit, 4);
    noCanary(r.stdout + r.stderr);
  } finally {
    chmodSync(path, 0o600);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("first-batch rules table is present and names known diffs", () => {
  assert.ok(FIRST_BATCH_RULES.length >= 10);
  assert.ok(FIRST_BATCH_RULES.some((r) => r.path === "link.firstByteMs" && /agent may accept/.test(r.diff)));
  assert.ok(FIRST_BATCH_RULES.some((r) => r.path === "identity (required)" && /UNKNOWN 3|seal-only/.test(`${r.diff} ${r.severity}`)));
});

test("bare import with tripwire does not write, chmod, bind, connect, DNS, or spawn", () => {
  const r = spawnSync(process.execPath, ["--import", tripwire, "--input-type=module", "-e",
    "import('./public/agent/lexis-preflight.mjs').then(() => { process.stdout.write('imported\\n'); })",
  ], { cwd: root, encoding: "utf8", timeout: 8000 });
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /imported/);
  assert.equal((r.stderr || "").includes("TRIPWIRE"), false);
});

test("CLI tripwire run of a valid config does not write, bind, or spawn", () => {
  const dir = join(tmpdir(), `pr007-cli-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "lexis.config.json");
  const before = statSync(path, { throwIfNoEntry: false });
  writeFileSync(path, JSON.stringify(validBase()));
  const mtimeNs = statSync(path).mtimeNs;
  try {
    const r = spawnSync(process.execPath, ["--import", tripwire, preflightBin, "--config", path, "--format", "json"], {
      cwd: root,
      encoding: "utf8",
      timeout: 8000,
    });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const body = JSON.parse(r.stdout);
    assert.equal(body.exit, 0);
    assert.equal(body.ready, false);
    assert.equal(statSync(path).mtimeNs, mtimeNs);
    noCanary(r.stdout + r.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("FIRST_BATCH_RULES fixture-locks against scripts/fixtures/pr007/rules-r2.json", () => {
  const fixture = JSON.parse(readFileSync(join(here, "fixtures/pr007/rules-r2.json"), "utf8"));
  assert.deepEqual(FIRST_BATCH_RULES, fixture);
});
