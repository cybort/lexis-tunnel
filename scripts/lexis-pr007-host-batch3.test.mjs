import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  PREFLIGHT_VERSION,
  addressesEquivalent,
  canonicalizeListenAddress,
  preflight,
} from "../public/agent/lexis-preflight.mjs";
import { assembleSnapshot } from "../public/agent/lexis-host-collect.mjs";
import {
  FAIL_REPORT_VERSION,
  buildFailReport,
  formatFailReport,
  reportContainsForbidden,
} from "./lexis-pr007-fail-report.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "fixtures/pr007/host-collect");

function socksEdge(listen, port = 1080) {
  return {
    version: 1,
    role: "edge",
    mode: "fixed-port",
    inbounds: [{ protocol: "socks", listen, port }],
  };
}

function codes(r) {
  return r.findings.map((f) => f.code);
}

function snapFromProcRoot(procRoot) {
  const tables = {};
  for (const name of ["tcp", "tcp6", "udp", "udp6"]) {
    tables[name] = { ok: true, text: readFileSync(join(procRoot, "net", name), "utf8") };
  }
  return assembleSnapshot({
    platform: "linux",
    euid: 1000,
    pathEnv: "/no/such/bin",
    tables,
    statusText: readFileSync(join(procRoot, "self/status"), "utf8"),
    tunStat: { rdev: 0, isFile() { return true; }, isCharacterDevice() { return false; }, isDirectory() { return false; } },
    pathStatFn: (p) => statSync(p),
  });
}

test("r38 preflight version", () => {
  assert.equal(PREFLIGHT_VERSION, "pr007-host-batch3-r38");
  assert.equal(FAIL_REPORT_VERSION, "pr007-report-source-r39");
});

test("F1 remaining: ::ffff:0.0.0.0 inherits IPv4 ANY and occupies IPv4 1080", () => {
  const c = canonicalizeListenAddress("::ffff:0.0.0.0");
  assert.equal(c.ok, true);
  assert.equal(c.ipv4Wildcard, true);
  assert.equal(c.wildcard, true);
  assert.equal(addressesEquivalent("::ffff:0.0.0.0", "0.0.0.0"), true);
  assert.equal(addressesEquivalent("[::ffff:0.0.0.0]", "0.0.0.0"), true);
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  const r = preflight({
    configText: JSON.stringify(socksEdge("::ffff:0.0.0.0")),
    envEnabled: true,
    envSnapshot: snap,
  });
  assert.equal(r.exit, 2, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("port_occupied"));
  assert.equal(r.ready, false);
  assert.equal(r.hostProbe, "NOT_RUN");
});

test("F1 remaining: hex-mapped unspecified also occupies; pure IPv6 ::1 vs mapped-ANY is not a known miss-0", () => {
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  const r = preflight({
    configText: JSON.stringify(socksEdge("::ffff:0:0")),
    envEnabled: true,
    envSnapshot: snap,
  });
  assert.equal(r.exit, 2, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("port_occupied"));
  /* 0.0.0.0 vs ::1 stays non-zero if only IPv6 would mismatch; mapped-ANY vs existing ::1:1080 in fixture may also occupy via IPv4 1080 already in complete snap */
});

const CANARY_TOKEN = "CANARY_TOKEN_VALUE_NOT_A_SECRET_MARKER";
const CANARY_JSON = '{"identity":{"privateJwk":{"d":"CANARY_PRIVATE_D"}},"link":{"token":"' + CANARY_TOKEN + '"}}';

test("fail report is fail-closed: canaries and actual/expected are not copied", () => {
  const stderr = [
    "node:internal/modules/run_main:107",
    "    triggerUncaughtException(",
    "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:",
    "",
    "true !== false",
    `    actual: '${CANARY_TOKEN}'`,
    `    expected: /${CANARY_TOKEN}/`,
    "    at TestContext.<anonymous> (file:///tmp/iso/src/lib/lexis/profile.test.ts:144:3)",
    CANARY_JSON,
  ].join("\n");
  const report = buildFailReport({ status: 1, signal: null, errorCode: "", stderr, filename: "src/lib/lexis/profile.test.ts" });
  const text = formatFailReport(report);
  const leak = reportContainsForbidden(text, [CANARY_TOKEN, "CANARY_PRIVATE_D", CANARY_JSON]);
  assert.equal(leak.leaked, false, text);
  assert.equal(report.redacted, true);
  assert.equal(report.file, "profile.test.ts");
  assert.equal(report.line, 144);
  assert.equal(report.column, 3);
  assert.equal(report.status, 1);
  assert.equal(report.assertionName, "strictEqual");
  assert.ok(report.stderrBytes > 0);
  assert.ok(report.stderrChars > 0);
  assert.ok(report.stderrLines >= 8);
  assert.equal(text.includes(CANARY_TOKEN), false);
  assert.equal(text.includes("actual:"), false);
  assert.match(text, /file=profile\.test\.ts/);
  assert.match(text, /line=144/);
});

test("fail report ok-assertion path records name without the evaluated expression value", () => {
  const expr = "ok((0, _profile.estimateTokenBits)((0, _profile.mintHandshakeToken)()) >= 128)";
  const stderr = [
    "AssertionError [ERR_ASSERTION]: The expression evaluated to a falsy value:",
    "",
    `  ${expr}`,
    "    at file:///x/src/lib/lexis/profile.test.ts:144:1",
  ].join("\n");
  const text = formatFailReport(buildFailReport({ status: 1, stderr, filename: "profile.test.ts" }));
  assert.match(text, /assertionName=ok/);
  assert.match(text, /line=144/);
  /* expression may mention function names; must not be required, and token values are absent */
  assert.equal(text.includes(expr), false);
});
