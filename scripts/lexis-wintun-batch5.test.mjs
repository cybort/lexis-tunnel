import assert from "node:assert/strict";
import { execFile as realExecFile, execFileSync, spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { buildTcpPacket } from "../public/agent/lexis-tun.mjs";
import { createIpcDecoder, framePacket } from "../public/agent/windows/lexis-wintun-ipc.mjs";
import { WINTUN_STATUS, windowsMethodForwardKind } from "../public/agent/windows/lexis-wintun.mjs";
import {
  buildWintunStartupPlan,
  createExecFileRunner,
  createRecordingRunner,
  createWintunJournal,
  describePublisherPinPolicy,
  describeWintunStartup,
  runWintunCleanup,
  runWintunStartup,
  waitForHelperReady,
} from "../public/agent/windows/lexis-wintun-startup.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const win = join(root, "public/agent/windows");

const pinned = {
  filesVerified: true,
  officialPin: true,
  absoluteDllPath: true,
  authenticodePublisherPin: true,
};

function planFor(windows, platform = "win32") {
  return buildWintunStartupPlan({
    config: { windows: { method: "wintun", gateway: "10.7.0.1", adapterAddr: "10.7.0.2", ...windows } },
    platform,
    here: "/opt/lexis",
    assess: { filesVerified: true, dllPath: "/opt/official/wintun.dll", arch: "amd64" },
    prerequisites: pinned,
  });
}

test("product runner injects execFile; Linux still refuses route/helper execution", async () => {
  const agent = readFileSync(join(root, "public/agent/lexis-agent.mjs"), "utf8");
  const apply = agent.slice(agent.indexOf("function applySystem"), agent.indexOf("function tunUnusable"));
  assert.match(apply, /createExecFileRunner\(\{ platform: platform\(\), execFile \}\)/);
  let called = 0;
  const mock = (exe, argv, opts, cb) => {
    called += 1;
    cb(null, "", "");
  };
  const winRunner = createExecFileRunner({ platform: "win32", execFile: mock });
  assert.equal(typeof winRunner.execFile, "function");
  const ok = await winRunner.exec("route", ["add", "0.0.0.0", "mask", "0.0.0.0", "10.7.0.1", "metric", "5"]);
  assert.equal(ok.ok, true);
  assert.equal(called, 1);
  const linux = createExecFileRunner({
    platform: "linux",
    execFile: () => { throw new Error("must not call execFile on linux"); },
  });
  const refused = await linux.exec("route", ["add", "0.0.0.0", "mask", "0.0.0.0", "10.7.0.1", "metric", "5"]);
  assert.equal(refused.refused, true);
  const spawnRefused = await linux.spawnHelper(join("/opt/lexis", "lexis-wintun-helper.exe"), ["--arch", "amd64", "--adapter-name", "lexis", "--bridge", "127.0.0.1:17891"]);
  assert.equal(spawnRefused.refused, true);
  void realExecFile;
});

test("canRoute requires helper/canNative; route-only flags do not execute", () => {
  const routeOnly = planFor({ allowNative: false, allowCreateAdapter: false, allowRouteApply: true });
  assert.equal(routeOnly.ready, true);
  assert.equal(routeOnly.canNative, false);
  assert.equal(routeOnly.canRoute, false);
  assert.equal(routeOnly.execute, false);
  const both = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  assert.equal(both.canNative, true);
  assert.equal(both.canRoute, true);
  assert.equal(both.execute, true);
  const nativeNoRoute = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: false });
  assert.equal(nativeNoRoute.canNative, true);
  assert.equal(nativeNoRoute.canRoute, false);
  assert.equal(nativeNoRoute.execute, true);
  assert.ok(nativeNoRoute.sequence.includes("wait-helper-ready"));
});

test("runWintunStartup refuses routes when the helper is not ready and still stops the helper", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner({ helperReady: false });
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(result.refused, true);
  assert.match(result.reason, /not ready/);
  assert.equal(journal.taken.length, 0);
  assert.equal(runner.calls.some((c) => c.tag === "spawn-helper"), true);
  assert.equal(runner.calls.some((c) => c.tag === "stop-helper"), true);
  assert.equal(runner.calls.some((c) => c.exe === "route" || c.exe === "netsh"), false);
});

test("ready helper then route-take; unknown method and default-off still refuse without fallback", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner();
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, true);
  assert.equal(result.helperReady, true);
  const tags = runner.calls.map((c) => c.tag);
  assert.equal(tags[0], "spawn-helper");
  assert.ok(tags.slice(1).includes("set-address") || tags.includes("set-address"));
  const spawnAt = tags.indexOf("spawn-helper");
  const firstTake = tags.findIndex((tag, i) => i > spawnAt && tag !== "spawn-helper" && !String(tag).startsWith("stop"));
  assert.ok(firstTake > spawnAt);
  const unknown = windowsMethodForwardKind("socks");
  assert.equal(unknown.kind, "refuse");
  assert.equal(unknown.fallbackToPortproxy, false);
  const off = buildWintunStartupPlan({
    config: { windows: { method: "wintun" } },
    platform: "linux",
    here: "/opt/lexis",
  });
  assert.equal(off.execute, false);
  assert.equal(off.canRoute, false);
  assert.match(describeWintunStartup(off).message, /系统接管未启动|不会在本机执行/);
});

test("cleanup records failed undos and does not mark them restored", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner({ undoOk: false });
  const journal = createWintunJournal();
  const started = await runWintunStartup(plan, { runner, journal });
  assert.equal(started.started, true);
  const cleaned = await runWintunCleanup(journal, { runner, reason: "exit" });
  assert.equal(cleaned.complete, false);
  assert.ok(cleaned.failedRestores.length > 0);
  assert.equal(cleaned.restored.length, 0);
  assert.ok(journal.taken.length > 0);
});

test("publisher pin policy records operator evidence but never invents a CN or becomes ready", () => {
  const empty = describePublisherPinPolicy({ windows: {} });
  assert.equal(empty.configured, false);
  assert.equal(empty.verified, false);
  const secret = describePublisherPinPolicy({
    windows: { authenticodePublisherPin: { evidenceSource: "https://example.invalid", subjectCommonName: "x", privateKey: "no" } },
  });
  assert.equal(secret.configured, false);
  assert.match(secret.reason, /private-key|secret/);
  const recorded = describePublisherPinPolicy({
    windows: {
      authenticodePublisherPin: {
        evidenceSource: "operator-supplied official excerpt, not auto-downloaded",
        subjectCommonName: "example-not-a-product-pin",
        sha256Thumbprint: "ab".repeat(32),
      },
    },
  });
  assert.equal(recorded.configured, true);
  assert.equal(recorded.accepted, false);
  assert.equal(recorded.verified, false);
  assert.equal(WINTUN_STATUS.authenticodePublisherPin, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.stagingAclHandleContract, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
});

test("Linux host-test helper runs a continuous bidirectional IPC pump and announces ready (not Wintun.sys)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-b5-ipc-"));
  const helper = join(dir, "lexis-wintun-helper");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", helper,
      join(win, "lexis-wintun-helper.c"),
      join(win, "wintun-host-ops.c"),
      join(win, "wintun-session.c"),
      join(win, "wintun-ipc.c"),
      join(win, "wintun-signature.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
    ], { stdio: "pipe" });
    const a = buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 41001, dport: 80, seq: 1, ack: 0, flags: 2, window: 65535 });
    const b = buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 41002, dport: 80, seq: 2, ack: 0, flags: 2, window: 65535 });
    const reply1 = buildTcpPacket({ src: "9.9.9.9", dst: "10.9.0.2", sport: 80, dport: 41001, seq: 9, ack: 2, flags: 18, window: 65535 });
    const reply2 = buildTcpPacket({ src: "9.9.9.9", dst: "10.9.0.2", sport: 80, dport: 41002, seq: 10, ack: 3, flags: 18, window: 65535 });
    writeFileSync(join(dir, "a.bin"), a);
    writeFileSync(join(dir, "b.bin"), b);
    const got = [];
    const server = createServer((socket) => {
      const dec = createIpcDecoder();
      socket.on("data", (chunk) => {
        for (const packet of dec.push(chunk)) {
          got.push(Buffer.from(packet));
          if (got.length === 1) socket.write(framePacket(reply1));
          if (got.length === 2) socket.write(framePacket(reply2), () => socket.end());
        }
      });
    });
    const port = await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
    const out = await new Promise((resolve, reject) => {
      const child = spawn(helper, [
        "--host-test",
        "--bridge", `127.0.0.1:${port}`,
        "--inject", join(dir, "a.bin"),
        "--inject", join(dir, "b.bin"),
      ]);
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("batch5 helper pump timed out"));
      }, 8000);
      child.stdout.on("data", (d) => { stdout += d.toString(); });
      child.stderr.on("data", (d) => { stderr += d.toString(); });
      child.on("error", (err) => { clearTimeout(timer); reject(err); });
      child.on("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    });
    server.close();
    assert.equal(out.code, 0, out.stderr + out.stdout);
    assert.match(out.stdout, /lexis-wintun-helper ready session=1 bridge=1/);
    assert.match(out.stdout, /bridge-pump forwarded=2 returned=2 rc=0/);
    assert.match(out.stdout, /host-test cleanup_ran=1/);
    assert.doesNotMatch(out.stdout, /Wintun\.sys|official Wintun path ran/i);
    assert.ok(got.length >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("waitForHelperReady accepts the announced line and rejects an incomplete one", async () => {
  const ok = await waitForHelperReady({ ready: true, line: "lexis-wintun-helper ready session=1 bridge=1" });
  assert.equal(ok.ok, true);
  const bad = await waitForHelperReady({ ready: false });
  assert.equal(bad.ok, false);
});
