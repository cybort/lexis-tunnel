import test from "node:test";
import assert from "node:assert/strict";
import {
  FAIL_REPORT_VERSION,
  TRUSTED_FAIL_SOURCE_IDS,
  resolveTrustedSource,
  lineColumnFromTrustedFrame,
  buildFailReport,
  formatFailReport,
  reportContainsForbidden,
} from "./lexis-pr007-fail-report.mjs";

const CANARY = "CANARY_TOKEN_VALUE_NOT_A_SECRET_MARKER";
const CANARY_FILE = "CANARY_TOKEN_VALUE.test.ts";
const CANARY_JSON = '{"identity":{"privateJwk":{"d":"CANARY_PRIVATE_D"}},"link":{"token":"' + CANARY + '"}}';
const TRUSTED_FN = "src/lib/lexis/profile.test.ts";

function textOf(opts) {
  return formatFailReport(buildFailReport(opts));
}

function assertClean(text, report) {
  const leak = reportContainsForbidden(text, [CANARY, "CANARY_PRIVATE_D", CANARY_JSON, CANARY_FILE]);
  assert.equal(leak.leaked, false, text);
  assert.equal(text.includes(CANARY), false, text);
  assert.equal(text.includes(CANARY_FILE), false, text);
  assert.equal(text.includes("actual:"), false, text);
  assert.equal(report.redacted, true);
}

test("r39 report version and trusted inventory", () => {
  assert.equal(FAIL_REPORT_VERSION, "pr007-report-source-r39");
  assert.ok(TRUSTED_FAIL_SOURCE_IDS.includes(TRUSTED_FN));
  assert.ok(TRUSTED_FAIL_SOURCE_IDS.includes("src/lib/lexis/v2/bb.test.ts"));
  assert.equal(TRUSTED_FAIL_SOURCE_IDS.length, 24);
});

test("resolveTrustedSource accepts only inventory ids or unique safe basenames", () => {
  assert.deepEqual(resolveTrustedSource(TRUSTED_FN), { id: TRUSTED_FN, basename: "profile.test.ts" });
  assert.deepEqual(resolveTrustedSource("profile.test.ts"), { id: TRUSTED_FN, basename: "profile.test.ts" });
  assert.deepEqual(resolveTrustedSource("./src/lib/lexis/profile.test.ts"), { id: TRUSTED_FN, basename: "profile.test.ts" });
  assert.equal(resolveTrustedSource(CANARY_FILE), null);
  assert.equal(resolveTrustedSource("xprofile.test.ts"), null);
  assert.equal(resolveTrustedSource("profile.test.ts.bak"), null);
  assert.equal(resolveTrustedSource("profile.test.tsx"), null);
  assert.equal(resolveTrustedSource("profile.test.ts?q=" + CANARY), null);
  assert.equal(resolveTrustedSource("src/lib/lexis/profile%2etest.ts"), null);
  assert.equal(resolveTrustedSource("/tmp/" + CANARY + "/profile.test.ts"), null);
  assert.equal(resolveTrustedSource("file:///tmp/src/lib/lexis/profile.test.ts"), null);
  assert.equal(resolveTrustedSource("src/lib/lexis/../profile.test.ts"), null);
  assert.equal(resolveTrustedSource(""), null);
  assert.equal(resolveTrustedSource("src/lib/lexis/profile.test.ts%00"), null);
});

test("R1: fake stack basename before a trusted frame does not become file", () => {
  const stderr = [
    "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:",
    "",
    "true !== false",
    `    actual: 'at ${CANARY_FILE}:144:3'`,
    `    at ${CANARY_FILE}:1:1`,
    "    at TestContext.<anonymous> (file:///tmp/iso/src/lib/lexis/profile.test.ts:144:3)",
    CANARY_JSON,
  ].join("\n");
  const report = buildFailReport({ status: 1, stderr, filename: TRUSTED_FN });
  const text = formatFailReport(report);
  assertClean(text, report);
  assert.equal(report.file, "profile.test.ts");
  assert.equal(report.line, 144);
  assert.equal(report.column, 3);
  assert.match(text, /file=profile\.test\.ts/);
  assert.match(text, /line=144/);
});

test("R1: untrusted filename stays unknown even if stderr names a real test file", () => {
  const stderr = [
    `    at file:///tmp/${CANARY}/src/lib/lexis/profile.test.ts:144:3`,
    `    at ${CANARY_FILE}:9:9`,
  ].join("\n");
  const report = buildFailReport({ status: 1, stderr, filename: CANARY_FILE });
  const text = formatFailReport(report);
  assertClean(text, report);
  assert.equal(report.file, "unknown");
  assert.equal(report.line, null);
  assert.equal(report.column, null);
  assert.match(text, /file=unknown/);
  assert.equal(/line=/.test(text), false);
});

test("R1: query-string and percent-encoding in a stack path are not trusted frames", () => {
  const stderr = [
    `    at file:///x/src/lib/lexis/profile.test.ts?token=${CANARY}:144:3`,
    `    at file:///x/src/lib/lexis/profile%2etest.ts:145:1`,
    `    at file:///x/src/lib/lexis/profile.test.ts%00:146:1`,
  ].join("\n");
  const report = buildFailReport({ status: 1, stderr, filename: TRUSTED_FN });
  const text = formatFailReport(report);
  assertClean(text, report);
  assert.equal(report.file, "profile.test.ts");
  assert.equal(report.line, null);
  assert.equal(report.column, null);
  assert.equal(/line=/.test(text), false);
});

test("R1: similar basenames do not supply line; canary directory does not appear in fields", () => {
  const stderr = [
    "    at file:///tmp/xprofile.test.ts:10:1",
    "    at file:///tmp/profile.test.ts.bak:11:2",
    "    at file:///tmp/profile.test.tsx:12:3",
    `    at file:///tmp/${CANARY}/src/lib/lexis/profile.test.ts:144:3`,
  ].join("\n");
  const report = buildFailReport({ status: 1, stderr, filename: "profile.test.ts" });
  const text = formatFailReport(report);
  assertClean(text, report);
  assert.equal(report.file, "profile.test.ts");
  assert.equal(report.line, 144);
  assert.equal(report.column, 3);
  const loc = lineColumnFromTrustedFrame(stderr, "profile.test.ts");
  assert.equal(loc.line, 144);
});

test("legacy canary body still redacted and keeps trusted file:line", () => {
  const stderr = [
    "AssertionError [ERR_ASSERTION]: The expression evaluated to a falsy value:",
    "",
    "  ok((0, _profile.estimateTokenBits)((0, _profile.mintHandshakeToken)()) >= 128)",
    "    at file:///x/src/lib/lexis/profile.test.ts:144:1",
    `    actual: '${CANARY}'`,
  ].join("\n");
  const report = buildFailReport({ status: 1, stderr, filename: "profile.test.ts" });
  const text = formatFailReport(report);
  assertClean(text, report);
  assert.equal(report.file, "profile.test.ts");
  assert.equal(report.line, 144);
  assert.match(text, /assertionName=ok/);
});
