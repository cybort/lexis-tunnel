import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { fileURLToPath } from "node:url";
import { preflight } from "../public/agent/lexis-preflight.mjs";
import { comparePreflightAndRuntime, mergeDeclared, observeRuntime } from "./lexis-pr007-runtime-compare.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

function codes(r) {
  return r.findings.map((f) => f.code);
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

async function loadProfileApi() {
  const jitiEntry = join(root, "node_modules/jiti/lib/jiti.mjs");
  if (!existsSync(jitiEntry)) {
    throw new Error("jiti is required to call normalizeProfile/profileIssues; run this official test in the isolated tree with the licensed node_modules");
  }
  const { createJiti } = await import(pathToFileURL(jitiEntry).href);
  const jiti = createJiti(import.meta.url);
  const api = jiti(join(root, "src/lib/lexis/profile.ts"));
  if (typeof api.normalizeProfile !== "function" || typeof api.profileIssues !== "function") {
    throw new Error("profile.ts did not export normalizeProfile/profileIssues");
  }
  return api;
}

function runPair(profileApi, pair, runtimeDecl) {
  const r = preflight({ configText: JSON.stringify(pair.config), ...(pair.options || {}) });
  const runtimeObs = observeRuntime(profileApi, pair.config);
  const declared = {
    id: pair.id,
    preflight: pair.preflight,
    runtime: runtimeDecl.runtime,
    allowedDiffs: runtimeDecl.allowedDiffs || [],
  };
  return { r, runtimeObs, declared, cmp: comparePreflightAndRuntime({ preflightResult: r, runtimeObs, declared, id: pair.id }) };
}

test("F2 listener missing port is required UNKNOWN 3, not unoccupied 0", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "tcp", state: "LISTEN", address: "127.0.0.1" }] },
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.equal(r.ok, false);
  assert.equal(r.ready, false);
  assert.ok(codes(r).includes("port_occupancy_unknown"));
  assert.equal(r.findings.some((f) => f.code === "port_occupied"), false);
  assert.equal(r.hostProbe, "NOT_RUN");
  assert.equal(r.envProbe, "snapshot");
});

test("F2 listener missing address is required UNKNOWN 3, not unoccupied 0", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "tcp", state: "LISTEN", port: 1080 }] },
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.equal(r.ok, false);
  assert.ok(codes(r).includes("port_occupancy_unknown"));
  assert.equal(r.findings.some((f) => f.code === "port_occupied"), false);
  assert.equal(r.hostProbe, "NOT_RUN");
});

test("F2 listener missing both port and address is required UNKNOWN 3, not unoccupied 0", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "tcp", state: "LISTEN" }] },
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("port_occupancy_unknown"));
  assert.equal(r.findings.some((f) => f.code === "port_occupied"), false);
  assert.equal(r.hostProbe, "NOT_RUN");
});

test("F2 complete listener records contrast: empty table and non-conflict are 0; exact TCP conflict is occupied 2", () => {
  const empty = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [] },
  });
  assert.equal(empty.exit, 0, JSON.stringify(empty.findings));
  assert.equal(codes(empty).includes("port_occupancy_unknown"), false);
  assert.equal(codes(empty).includes("port_occupied"), false);
  assert.equal(empty.hostProbe, "NOT_RUN");

  const other = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "tcp", state: "LISTEN", address: "127.0.0.1", port: 9999 }] },
  });
  assert.equal(other.exit, 0, JSON.stringify(other.findings));
  assert.equal(codes(other).includes("port_occupancy_unknown"), false);
  assert.equal(codes(other).includes("port_occupied"), false);

  const hit = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: { listeners: [{ transport: "tcp", state: "LISTEN", address: "127.0.0.1", port: 1080 }] },
  });
  assert.equal(hit.exit, 2, JSON.stringify(hit.findings));
  assert.ok(codes(hit).includes("port_occupied"));
  assert.equal(codes(hit).includes("port_occupancy_unknown"), false);
});

test("F2 incomplete listener among complete non-conflicts still UNKNOWN; snapshot is not host fallback", () => {
  const r = preflight({
    configText: JSON.stringify(socksEdge()),
    envEnabled: true,
    envSnapshot: {
      listeners: [
        { transport: "tcp", state: "LISTEN", address: "127.0.0.1", port: 9999 },
        { transport: "tcp", state: "LISTEN", address: "127.0.0.1" },
      ],
    },
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("port_occupancy_unknown"));
  assert.equal(r.hostProbe, "NOT_RUN");
  assert.equal(r.envProbe, "snapshot");
});

test("E1 rule-runtime-r34: same inputs call normalizeProfile+profileIssues and preflight; structured diffs can fail", async () => {
  const profileApi = await loadProfileApi();
  const pairs = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-pairs-r33.json"), "utf8"));
  const runtimeRows = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-runtime-r34.json"), "utf8"));
  assert.equal(runtimeRows.length, pairs.length);
  for (const rt of runtimeRows) {
    const pair = pairs.find((p) => p.id === rt.id);
    assert.ok(pair, `missing rule-pairs row ${rt.id}`);
    const { cmp, runtimeObs, r } = runPair(profileApi, pair, rt);
    assert.equal(cmp.ok, true, `${rt.id} failures=${cmp.failures.join(" | ")} issues=${JSON.stringify(runtimeObs.issues)} findings=${JSON.stringify(r.findings)}`);
  }
});

test("E1 inconsistency and reversed expectations are detected (compare returns not ok)", async () => {
  const profileApi = await loadProfileApi();
  const pairs = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-pairs-r33.json"), "utf8"));
  const runtimeRows = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-runtime-r34.json"), "utf8"));
  const inversions = [
    {
      id: "invert-oor-claims-runtime-keeps-99999",
      baseId: "explicit-oor-udpMax",
      patch: { runtime: { udpMax: 99999, issuesExactEmpty: true } },
    },
    {
      id: "invert-typo-claims-runtime-keeps-typo-mode",
      baseId: "mode-typo-invalid",
      patch: { runtime: { mode: "sistem-forward", issuesExactEmpty: true } },
    },
    {
      id: "invert-tls-claims-runtime-silent",
      baseId: "tls-verify-false-warn",
      patch: { runtime: { tlsVerify: false, issuesMatch: [], issuesExactEmpty: true } },
    },
    {
      id: "invert-public-only-claims-identity-present",
      baseId: "required-identity-public-only",
      patch: { runtime: { identityIsNull: false, issuesMatch: [], issuesExactEmpty: true } },
    },
    {
      id: "invert-public-only-claims-preflight-static-0",
      baseId: "required-identity-public-only",
      patch: { preflight: { exit: 0, ok: true, ready: false, codes: [], classes: [] } },
    },
  ];
  for (const inv of inversions) {
    const pair = pairs.find((p) => p.id === inv.baseId);
    const rt = runtimeRows.find((p) => p.id === inv.baseId);
    const declared = mergeDeclared({ id: inv.id, preflight: pair.preflight, runtime: rt.runtime, allowedDiffs: rt.allowedDiffs }, { id: inv.id, ...inv.patch });
    const r = preflight({ configText: JSON.stringify(pair.config), ...(pair.options || {}) });
    const runtimeObs = observeRuntime(profileApi, pair.config);
    const cmp = comparePreflightAndRuntime({ preflightResult: r, runtimeObs, declared, id: inv.id });
    assert.equal(cmp.ok, false, `${inv.id} should fail but passed; issues=${JSON.stringify(runtimeObs.issues)} exit=${r.exit}`);
    assert.ok(cmp.failures.length > 0, inv.id);
  }
});

test("E1 inverted typo case really fails a node:assert child, not only a green compare helper", async () => {
  const childPath = join(here, "lexis-pr007-e1-invert-child.mjs");
  const child = spawnSync(process.execPath, [childPath], {
    cwd: root,
    encoding: "utf8",
    timeout: 20000,
    env: { ...process.env, NO_COLOR: "1" },
  });
  assert.notEqual(child.status, 0, `inverted child unexpectedly passed:\n${child.stdout}\n${child.stderr}`);
  assert.match(`${child.stdout}\n${child.stderr}`, /child-invert-typo|runtime mode|sistem-forward|AssertionError/);
});
