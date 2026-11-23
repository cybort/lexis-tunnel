import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { buildTcpPacket } from "../public/agent/lexis-tun.mjs";
import {
  WINTUN_STATUS,
} from "../public/agent/windows/lexis-wintun.mjs";
import {
  applyWintunRoutePlan,
} from "../public/agent/windows/lexis-wintun-route.mjs";
import {
  assertWhitelistedExec,
  buildWintunStartupPlan,
  createRecordingRunner,
  createWintunJournal,
  defaultWintunMatrix,
  describeWintunStartup,
  failClosedDisposition,
  helperArgv,
  runWintunCleanup,
  runWintunStartup,
  wintunExecutePolicy,
  wintunReady,
} from "../public/agent/windows/lexis-wintun-startup.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const win = join(root, "public/agent/windows");

test("S1 path chain rejects symlink ancestors and leaves, and staging binds the hashed image", () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-chain-"));
  const bin = join(dir, "wintun-path-chain-test");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", bin,
      join(win, "wintun-path-chain-test.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
    ], { stdio: "pipe" });
    const out = execFileSync(bin, { encoding: "utf8" });
    assert.match(out, /wintun-path-chain-test ok/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("product startup is wired, default-off, and refuses ready without publisher pin", () => {
  const policy = wintunExecutePolicy({ windows: { method: "wintun" } });
  assert.equal(policy.allowNative, false);
  assert.equal(policy.allowCreateAdapter, false);
  assert.equal(policy.allowRouteApply, false);
  assert.equal(wintunReady({ filesVerified: true, officialPin: true, absoluteDllPath: true, authenticodePublisherPin: false }), false);
  const plan = buildWintunStartupPlan({
    config: { windows: { method: "wintun", gateway: "10.7.0.1", allowNative: true, allowCreateAdapter: true, allowRouteApply: true } },
    platform: "win32",
    here: "/opt/lexis",
    assess: { filesVerified: true, dllPath: "/opt/official/wintun.dll", arch: "amd64" },
    prerequisites: { filesVerified: true, officialPin: true, absoluteDllPath: true, authenticodePublisherPin: false },
  });
  assert.equal(plan.ready, false);
  assert.equal(plan.execute, false);
  assert.equal(plan.canNative, false);
  assert.equal(plan.canRoute, false);
  assert.equal((plan.argv || []).includes("--allow-native"), false);
  assert.equal((plan.argv || []).includes("--create-adapter"), false);
  assert.match(describeWintunStartup(plan).message, /发行者固定名/);
});

test("complete plan order, mid-take failure, and cleanup restore only journaled steps via a mock runner", async () => {
  const plan = buildWintunStartupPlan({
    config: {
      windows: {
        method: "wintun",
        gateway: "10.7.0.1",
        adapterAddr: "10.7.0.2",
        allowNative: true,
        allowCreateAdapter: true,
        allowRouteApply: true,
        originalGateway: "192.168.1.1",
        ifIndex: 12,
        originalIfIndex: 8,
      },
      peers: [{ endpoint: "203.0.113.8:443" }],
    },
    platform: "win32",
    here: "/opt/lexis",
    assess: { filesVerified: true, dllPath: "/opt/official/wintun.dll", arch: "amd64" },
    prerequisites: { filesVerified: true, officialPin: true, absoluteDllPath: true, authenticodePublisherPin: true },
  });
  assert.equal(plan.ready, true);
  assert.equal(plan.execute, true);
  assert.ok(plan.argv.includes("--allow-native"));
  assert.ok(plan.argv.includes("--create-adapter"));
  assert.ok(plan.argv.includes("--require-authenticode"));
  assert.deepEqual(plan.sequence[0], "verify-pin-path");
  assert.ok(plan.steps.take.length >= 2);

  const runner = createRecordingRunner();
  const journal = createWintunJournal();
  let takes = 0;
  const origExec = runner.exec.bind(runner);
  runner.exec = async (exe, argv, tag) => {
    if (tag && String(tag).startsWith("default") || (argv[0] === "add" && argv[1] === "0.0.0.0" && takes >= 0)) {
      takes += 1;
      if (argv[0] === "add" && argv[1] === "0.0.0.0") {
        await origExec(exe, argv, tag);
        return { ok: false, reason: "injected default-route failure" };
      }
    }
    return origExec(exe, argv, tag);
  };
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(result.refused, true);
  assert.ok(runner.calls.some((c) => c.tag === "spawn-helper"));
  assert.ok(runner.calls.some((c) => c.tag === "stop-helper"));
  const undone = runner.calls.filter((c) => String(c.tag || "").startsWith("undo:"));
  assert.ok(undone.length >= 1);
  assert.ok(undone.every((c) => c.argv[0] === "delete" || (c.exe === "netsh" && c.argv.includes("delete"))));
  assert.equal((journal.taken || []).length, 0);

  const okRunner = createRecordingRunner();
  const okJournal = createWintunJournal();
  const ok = await runWintunStartup(plan, { runner: okRunner, journal: okJournal });
  assert.equal(ok.started, true);
  const cleaned = await runWintunCleanup(okJournal, { runner: okRunner, reason: "uninstall" });
  assert.equal(cleaned.helperStopped, true);
  assert.ok(cleaned.restored.length >= 1);
  assert.equal(okJournal.started, false);
});

test("explicit direct/bypass/reject stay put when the proxy link is down, and argv is a whitelist", () => {
  const ctx = (action) => ({
    adapterAddrs: ["10.7.0.2"],
    selfAddrs: ["10.7.0.2"],
    peerAddrs: ["203.0.113.8"],
    linkUp: false,
    decide: () => ({ action, reason: "test" }),
  });
  const pkt = (dst, port = 443) => buildTcpPacket({ src: "10.9.0.2", dst, sport: 40000, dport: port, seq: 1, ack: 0, flags: 2 });
  const proxy = failClosedDisposition(pkt("9.9.9.9"), ctx("proxy"));
  assert.equal(proxy.failClosed, true);
  assert.equal(proxy.disposition, "fail-close");
  const direct = failClosedDisposition(pkt("9.9.9.9"), ctx("direct"));
  assert.equal(direct.action, "direct");
  assert.equal(direct.failClosed, false);
  const bypass = failClosedDisposition(pkt("9.9.9.9"), ctx("bypass"));
  assert.equal(bypass.action, "bypass");
  const reject = failClosedDisposition(pkt("9.9.9.9"), ctx("reject"));
  assert.equal(reject.action, "reject");
  const argv = helperArgv({ dllPath: "/opt/official/wintun.dll", allowNative: false, allowCreateAdapter: false });
  assert.equal(argv.includes("--allow-native"), false);
  assert.throws(() => helperArgv({ dllPath: "subdir/wintun.dll" }), /absolute/);
  assert.throws(() => assertWhitelistedExec("bash", ["-c", "netsh"]), /whitelist/);
  const dry = applyWintunRoutePlan({ take: ["route add 0.0.0.0 mask 0.0.0.0 10.7.0.1"], restore: [] }, { execute: true });
  assert.equal(dry.applied, false);
});

test("bridge or route flags cannot bypass the safe-load publisher-pin prerequisite", async () => {
  const plan = buildWintunStartupPlan({
    config: {
      windows: { method: "wintun", allowNative: true, allowCreateAdapter: true, allowRouteApply: true, gateway: "10.7.0.1" },
    },
    platform: "win32",
    here: "/opt/lexis",
    assess: { filesVerified: true, dllPath: "/opt/official/wintun.dll", arch: "amd64" },
    prerequisites: { filesVerified: true, officialPin: true, absoluteDllPath: true, authenticodePublisherPin: false },
  });
  const runner = createRecordingRunner();
  const result = await runWintunStartup(plan, { runner, journal: createWintunJournal() });
  assert.equal(result.refused, true);
  assert.equal(result.started, false);
  assert.equal(runner.calls.length, 0);
  const matrix = defaultWintunMatrix();
  assert.equal(matrix.pidAttribution.callable, "yes");
  assert.equal(matrix.authenticodePublisherPin.callable, "yes");
  assert.equal(matrix.wintunSysSession.runtimeEvidence, "not-run");
  assert.equal(matrix.adminPrivilegeEvidence.runtimeEvidence, "not-run");
  assert.equal(WINTUN_STATUS.pidAttribution, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.wintunSysSessionEvidence, "NOT_RUN");
});
