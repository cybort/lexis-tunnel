import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, rmSync, writeFileSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { preflight, runCli, formatReport } from "../public/agent/lexis-preflight.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const preflightBin = join(root, "public/agent/lexis-preflight.mjs");
const tripwire = join(here, "lexis-pr007-import-tripwire.mjs");
const RAW = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const STRONG = "abcdefghijklmnopqrstuvwxyzABCDEF0123456789+/";
const CANARY_TOKEN = "CANARY_TOKEN_r33_7f3a9c1e_DO_NOT_ECHO";
const CANARY_STATUS = "CANARY_STATUS_r33_b81d_DO_NOT_ECHO";
const CANARY_PASS = "CANARY_SOCKS_r33_aa91_DO_NOT_ECHO";
const CANARY_D = "CANARYPRIVATEJWKD_r33_xx";

function codes(r) {
  return r.findings.map((f) => f.code);
}
function noCanary(text) {
  const s = String(text);
  assert.equal(s.includes(CANARY_TOKEN), false);
  assert.equal(s.includes(CANARY_STATUS), false);
  assert.equal(s.includes(CANARY_PASS), false);
  assert.equal(s.includes(CANARY_D), false);
}
function socksEdge(extra = {}) {
  return {
    version: 1,
    role: "edge",
    mode: "fixed-port",
    inbounds: [{ protocol: "socks", listen: "127.0.0.1", port: 1080 }],
    ...extra,
  };
}
function requiredGate(extra = {}) {
  return {
    version: 1,
    role: "gate",
    mode: "fixed-port",
    inbounds: [{ protocol: "tunnel", listen: "0.0.0.0", port: 18443 }],
    peers: [{ endpoint: "203.0.113.8:443", publicRawB64: RAW, exit: true }],
    link: { token: STRONG },
    ...extra,
  };
}

test("F1 required identity public-format-only is UNKNOWN 3, ok false, not READY", () => {
  const r = preflight({ configText: JSON.stringify(requiredGate({ identity: { publicRawB64: RAW } })) });
  assert.equal(r.exit, 3);
  assert.equal(r.ok, false);
  assert.equal(r.ready, false);
  assert.equal(r.verifiedSecrets, false);
  assert.ok(codes(r).includes("identity_match_unverified"));
  const text = formatReport(r, "text");
  const json = JSON.parse(formatReport(r, "json"));
  assert.equal(json.exit, 3);
  assert.equal(json.ok, false);
  assert.equal(json.ready, false);
  assert.match(text, /identity_match_unverified/);
  assert.equal(/ready\s*=\s*true/i.test(text), false);
});

test("F1 non-required public identity may still exit 0", () => {
  const r = preflight({ configText: JSON.stringify(socksEdge({ identity: { publicRawB64: RAW } })) });
  assert.equal(r.exit, 0, JSON.stringify(r.findings));
  assert.equal(r.ok, true);
  assert.equal(r.ready, false);
  assert.equal(codes(r).includes("identity_match_unverified"), false);
});

test("F1 mixed INVALID plus required identity UNKNOWN keeps both and exits 1", () => {
  const r = preflight({
    configText: JSON.stringify(requiredGate({ role: "nope", identity: { publicRawB64: RAW } })),
  });
  assert.equal(r.exit, 1);
  assert.ok(codes(r).includes("role"));
  assert.ok(codes(r).includes("identity_match_unverified"));
});

test("F2 missing required commands.ip on system-forward redirect is UNKNOWN 3, not known-present", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge({ mode: "system-forward", linux: { method: "redirect" }, inbounds: [{ protocol: "transparent", port: 12345 }] })),
    envEnabled: true,
    envSnapshot: { listeners: [], euid: 0, caps: { netAdmin: true }, commands: {} },
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("commands_ip_missing"));
});

test("F2 SOCKS must not assume a fixed UDP bind on the TCP port", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "udp", address: "127.0.0.1", port: 1080 }] },
  });
  assert.equal(r.exit, 0, JSON.stringify(r.findings));
  assert.equal(r.findings.some((f) => f.code === "port_occupied"), false);
});

test("F2 malformed listeners [{}] is UNKNOWN, not a complete empty occupancy table", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{}] },
  });
  assert.equal(r.exit, 3);
  assert.ok(codes(r).includes("port_occupancy_unknown"));
});

test("F2 dnsPort UDP occupancy uses the UDP table; TCP LISTEN on that port is not UDP occupancy", () => {
  const cfg = socksEdge({ mode: "system-forward", linux: { method: "tun", dnsPort: 5353 } });
  const full = { tunDev: { ok: true }, euid: 0, caps: { netAdmin: true }, commands: { ip: true } };
  const udpHit = preflight({
    configText: JSON.stringify(cfg),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "udp", address: "127.0.0.1", port: 5353 }], ...full },
  });
  assert.equal(udpHit.exit, 2, JSON.stringify(udpHit.findings));
  assert.ok(udpHit.findings.some((f) => f.code === "port_occupied" && f.message.includes("udp")));

  const tcpOnly = preflight({
    configText: JSON.stringify(cfg),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "tcp", address: "127.0.0.1", port: 5353, state: "LISTEN" }], ...full },
  });
  assert.equal(tcpOnly.findings.some((f) => f.code === "port_occupied" && f.message.includes("udp")), false, JSON.stringify(tcpOnly.findings));
});

test("F3 explicit bad container type is INVALID; omitted container still defaults", () => {
  const bad = preflight({ configText: JSON.stringify(socksEdge({ link: "bad" })) });
  assert.equal(bad.exit, 1);
  assert.ok(bad.findings.some((f) => f.code === "type" && f.path === "link"));
  assert.equal(bad.defaultsApplied.some((d) => d.path === "link.udpMax"), false);

  const omitted = preflight({ configText: JSON.stringify(socksEdge()) });
  assert.equal(omitted.exit, 0);
  assert.ok(omitted.defaultsApplied.some((d) => d.path === "link.udpMax" && d.value === 64));
});

test("F3 tcp targetPort 65536 and 1.5 are INVALID; 443 is accepted", () => {
  const base = (port) => socksEdge({ inbounds: [{ protocol: "tcp", listen: "127.0.0.1", port: 1080, targetHost: "127.0.0.1", targetPort: port }] });
  for (const port of [65536, 1.5, 0]) {
    const r = preflight({ configText: JSON.stringify(base(port)) });
    assert.equal(r.exit, 1, String(port) + JSON.stringify(r.findings));
    assert.ok(codes(r).includes("tcp_target_port"), String(port));
  }
  const okp = preflight({ configText: JSON.stringify(base(443)) });
  assert.equal(okp.exit, 0, JSON.stringify(okp.findings));
});

test("help and text report state host live probe NOT_RUN; env-probe alone is usage 4", () => {
  const help = runCli(["--help"]);
  assert.equal(help.exit, 0);
  assert.match(help.stdout, /NOT_RUN/);
  assert.match(help.stdout, /not a completed live environment check/);
  const probe = runCli(["--env-probe"]);
  assert.equal(probe.exit, 4);
  assert.match(probe.stderr, /NOT_RUN/);
  const r = preflight({ configText: JSON.stringify(socksEdge()) });
  const text = formatReport(r, "text");
  const json = JSON.parse(formatReport(r, "json"));
  assert.equal(json.hostProbe, "NOT_RUN");
  assert.equal(json.envProbe, "off");
  assert.match(text, /hostProbe=NOT_RUN/);
  assert.match(text, /never a completed live check/);
});

test("rule-pairs-r33: real inputs match declared preflight finding sets (empty and non-empty can fail)", () => {
  const pairs = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-pairs-r33.json"), "utf8"));
  assert.ok(pairs.length >= 8);
  for (const pair of pairs) {
    const r = preflight({ configText: JSON.stringify(pair.config), ...(pair.options || {}) });
    const exp = pair.preflight;
    assert.equal(r.exit, exp.exit, `${pair.id} exit ${r.exit} findings=${JSON.stringify(r.findings)}`);
    if (exp.ok != null) assert.equal(r.ok, exp.ok, pair.id);
    if (exp.ready != null) assert.equal(r.ready, exp.ready, pair.id);
    const got = codes(r);
    if (Array.isArray(exp.codes)) {
      const missing = exp.codes.filter((c) => !got.includes(c));
      const extra = got.filter((c) => !exp.codes.includes(c));
      assert.deepEqual({ missing, extra }, { missing: [], extra: [] }, `${pair.id} codes got=${JSON.stringify(got)}`);
    }
    if (Array.isArray(exp.codesInclude)) {
      const missing = exp.codesInclude.filter((c) => !got.includes(c));
      assert.deepEqual(missing, [], `${pair.id} missing included codes ${JSON.stringify(missing)} got=${JSON.stringify(got)}`);
      if (!Array.isArray(exp.codes)) {
        const extra = got.filter((c) => !exp.codesInclude.includes(c));
        assert.deepEqual(extra, [], `${pair.id} unexpected codes ${JSON.stringify(extra)}`);
      }
    }
    if (Array.isArray(exp.classes)) {
      const gotC = [...new Set(r.findings.map((f) => f.class))].sort();
      assert.deepEqual(gotC, [...exp.classes].sort(), `${pair.id} classes got=${JSON.stringify(gotC)} findings=${JSON.stringify(r.findings)}`);
    }
    if (exp.exit === 0 && !Array.isArray(exp.codes) && !Array.isArray(exp.codesInclude)) {
      const hard = r.findings.filter((f) => f.class !== "WARN");
      assert.deepEqual(hard, [], `${pair.id} unexpected hard findings ${JSON.stringify(hard)}`);
    }
    if (Array.isArray(exp.defaultsInclude)) {
      const paths = r.defaultsApplied.map((d) => d.path);
      const missing = exp.defaultsInclude.filter((d) => !paths.includes(d));
      assert.deepEqual(missing, [], `${pair.id} missing defaults ${JSON.stringify(missing)}`);
    }
  }
});

test("import and CLI tripwire regression still have no write/bind/spawn", () => {
  const imp = spawnSync(process.execPath, ["--import", tripwire, "--input-type=module", "-e",
    "import('./public/agent/lexis-preflight.mjs').then(() => { process.stdout.write('imported\\n'); })",
  ], { cwd: root, encoding: "utf8", timeout: 8000 });
  assert.equal(imp.status, 0, imp.stderr + imp.stdout);
  const dir = join(tmpdir(), `pr007-b2-cli-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "lexis.config.json");
  writeFileSync(path, JSON.stringify(socksEdge()));
  const mtimeNs = statSync(path).mtimeNs;
  try {
    const r = spawnSync(process.execPath, ["--import", tripwire, preflightBin, "--config", path, "--format", "json"], {
      cwd: root, encoding: "utf8", timeout: 8000,
    });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const body = JSON.parse(r.stdout);
    assert.equal(body.exit, 0);
    assert.equal(body.ready, false);
    assert.equal(body.hostProbe, "NOT_RUN");
    assert.equal(statSync(path).mtimeNs, mtimeNs);
    noCanary(r.stdout + r.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("redaction still holds on syntax errors and required-identity reports", () => {
  const broken = `{ "link": { "token": "${CANARY_TOKEN}" }, "statusToken": "${CANARY_STATUS}", "socksAuth": { "pass": "${CANARY_PASS}" }, "identity": { "privateJwk": { "d": "${CANARY_D}" } } `;
  const bad = preflight({ configText: broken });
  assert.equal(bad.exit, 4);
  noCanary(formatReport(bad, "text") + formatReport(bad, "json") + JSON.stringify(bad));
  const req = preflight({
    configText: JSON.stringify(requiredGate({
      identity: { publicRawB64: RAW, privateJwk: { d: CANARY_D } },
      link: { token: STRONG, note: CANARY_TOKEN },
      statusToken: CANARY_STATUS,
    })),
  });
  noCanary(formatReport(req, "text") + formatReport(req, "json") + JSON.stringify(req));
});

test("priority: file EACCES remains 4 over other classes", () => {
  const dir = join(tmpdir(), `pr007-b2-eacces-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "lexis.config.json");
  writeFileSync(path, JSON.stringify(requiredGate({ identity: { publicRawB64: RAW } })));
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
