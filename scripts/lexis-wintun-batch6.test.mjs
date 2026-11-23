import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { WINTUN_STATUS } from "../public/agent/windows/lexis-wintun.mjs";
import { attributeFlowPid } from "../public/agent/windows/lexis-wintun-pid.mjs";
import {
  attachHelperLifecycle,
  buildWintunStartupPlan,
  createRecordingRunner,
  createWintunJournal,
  describePublisherPinPolicy,
  evaluatePublisherPin,
  matchPublisherPin,
  runWintunCleanup,
  runWintunStartup,
  waitForHelperReady,
  wintunPrerequisitesFromAssess,
  wintunReady,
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

function childHandle() {
  const stdout = new EventEmitter();
  const child = new EventEmitter();
  child.stdout = stdout;
  child.off = child.off.bind(child);
  stdout.off = stdout.off.bind(stdout);
  return { handle: { child }, child, stdout };
}

test("helper exit/error stay attached after ready and cleanup is idempotent", async () => {
  const { handle, child, stdout } = childHandle();
  const life = attachHelperLifecycle(handle);
  const pending = life.waitReady(1000);
  stdout.emit("data", "lexis-wintun-helper ready session=1 bridge=1\n");
  const ready = await pending;
  assert.equal(ready.ok, true);
  assert.equal(life.state.ready, true);
  assert.equal(life.state.gone, false);
  const goneP = life.whenGone();
  child.emit("exit", 7, null);
  const gone = await goneP;
  assert.equal(gone.gone, true);
  assert.equal(gone.reason, "helper-exit");
  assert.equal(gone.exitCode, 7);
});

test("helper error before ready refuses, and a later error after ready is still observed", async () => {
  const early = childHandle();
  const before = waitForHelperReady(early.handle, { timeoutMs: 1000 });
  early.child.emit("error", new Error("spawn failed"));
  const missed = await before;
  assert.equal(missed.ok, false);
  assert.match(missed.reason, /helper-error|spawn failed/);

  const later = childHandle();
  const life = attachHelperLifecycle(later.handle);
  later.stdout.emit("data", "lexis-wintun-helper ready session=1 bridge=1\n");
  assert.equal((await life.waitReady(1000)).ok, true);
  const goneP = life.whenGone();
  later.child.emit("error", new Error("pipe broken"));
  const gone = await goneP;
  assert.equal(gone.reason, "helper-error");
  assert.match(String(gone.error), /pipe broken/);
});

test("helper exit during route take refuses, restores journaled routes, and a second cleanup is idempotent", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner({ helperReady: true });
  const origExec = runner.exec.bind(runner);
  let execs = 0;
  runner.exec = async (...args) => {
    execs += 1;
    const got = await origExec(...args);
    if (execs > 1) runner.lastHelper.simulateExit(1);
    return got;
  };
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(result.refused, true);
  assert.match(result.reason, /helper exited during route take|helper-exit/);
  assert.equal(journal.cleaned, true);
  assert.ok((journal.taken || []).length === 0);
  assert.equal(runner.appliedEffects.size, 0, "simulated system side effects must be fully undone, not just journal-empty");
  const again = await runWintunCleanup(journal, { runner, reason: "repeat" });
  assert.equal(again.complete, true);
  assert.equal(again.idempotent || (again.restored || []).length === 0, true);
  assert.equal(runner.appliedEffects.size, 0);
});

test("normal start then post-ready helper exit triggers cleanup without leftover routes", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner({ helperReady: true });
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, true);
  assert.equal(journal.started, true);
  assert.ok((journal.taken || []).length > 0);
  const goneP = result.whenHelperGone;
  runner.lastHelper.simulateExit(1);
  const info = await goneP;
  assert.equal(info.gone, true);
  // allow the onGone hook's cleanup promise to settle
  await new Promise((r) => setImmediate(r));
  await journal.cleanupInFlight;
  assert.equal(journal.cleaned, true);
  assert.equal(journal.started, false);
  assert.equal((journal.taken || []).length, 0);
  assert.equal(runner.appliedEffects.size, 0, "simulated system side effects must be fully undone, not just journal-empty");
  const again = await runWintunCleanup(journal, { runner, reason: "idempotent" });
  assert.equal(again.complete, true);
  assert.equal(runner.appliedEffects.size, 0);
});

test("publisher pin match is fail-closed and a synthetic fixture does not make product ready", () => {
  const policy = describePublisherPinPolicy({
    windows: {
      authenticodePublisherPin: {
        evidenceSource: "operator-supplied official excerpt, not auto-downloaded",
        subjectCommonName: "example-not-a-product-pin",
        sha256Thumbprint: "ab".repeat(32),
      },
    },
  });
  assert.equal(policy.configured, true);
  assert.equal(policy.verified, false);
  const unconfigured = matchPublisherPin({ platform: "win32", policy: { configured: false } });
  assert.equal(unconfigured.verified, false);
  assert.equal(unconfigured.status, "unconfigured");
  const unsupported = matchPublisherPin({ platform: "linux", policy });
  assert.equal(unsupported.verified, false);
  assert.equal(unsupported.status, "unsupported-platform");
  const untrusted = matchPublisherPin({ platform: "win32", policy, authenticode: { ok: false, status: "untrusted" } });
  assert.equal(untrusted.verified, false);
  assert.equal(untrusted.status, "untrusted");
  const noSigner = matchPublisherPin({ platform: "win32", policy, authenticode: { ok: true } });
  assert.equal(noSigner.verified, false);
  assert.equal(noSigner.status, "no-signer");
  const mismatch = matchPublisherPin({
    platform: "win32",
    policy,
    authenticode: { ok: true },
    signer: { subjectCommonName: "other", sha256Thumbprint: "cd".repeat(32) },
  });
  assert.equal(mismatch.verified, false);
  assert.equal(mismatch.status, "mismatch");
  const matched = matchPublisherPin({
    platform: "win32",
    policy,
    authenticode: { ok: true },
    signer: { subjectCommonName: "example-not-a-product-pin", sha256Thumbprint: "ab".repeat(32) },
  });
  assert.equal(matched.verified, true);
  const ev = evaluatePublisherPin({
    config: { windows: { authenticodePublisherPin: policy } },
    platform: process.platform,
    authenticode: { ok: true },
    signer: { subjectCommonName: "example-not-a-product-pin", sha256Thumbprint: "ab".repeat(32) },
  });
  assert.equal(ev.verified, false);
  const prereq = wintunPrerequisitesFromAssess(
    { filesVerified: true, officialPin: true, dllPath: "/opt/official/wintun.dll", platform: process.platform },
    {
      config: {
        windows: {
          authenticodePublisherPin: {
            evidenceSource: "operator-supplied official excerpt, not auto-downloaded",
            subjectCommonName: "example-not-a-product-pin",
            sha256Thumbprint: "ab".repeat(32),
          },
        },
      },
      platform: process.platform,
      authenticode: { ok: true },
      signer: { subjectCommonName: "example-not-a-product-pin", sha256Thumbprint: "ab".repeat(32) },
    },
  );
  assert.equal(prereq.authenticodePublisherPin, false);
  assert.equal(wintunReady(prereq), false);
  const product = buildWintunStartupPlan({
    config: {
      windows: {
        method: "wintun",
        allowNative: true,
        allowCreateAdapter: true,
        allowRouteApply: true,
        authenticodePublisherPin: {
          evidenceSource: "operator-supplied official excerpt, not auto-downloaded",
          subjectCommonName: "example-not-a-product-pin",
          sha256Thumbprint: "ab".repeat(32),
        },
      },
    },
    platform: process.platform,
    here: "/opt/lexis",
    assess: { filesVerified: true, dllPath: "/opt/official/wintun.dll", arch: "amd64", platform: process.platform },
  });
  assert.equal(product.ready, false);
  assert.equal(product.execute, false);
  assert.equal(WINTUN_STATUS.authenticodePublisherPin, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
});

test("PID attribution matches 5-tuple+direction and never guesses a PID to allow traffic", () => {
  const flow = { proto: "tcp", direction: "outbound", localAddr: "10.7.0.2", localPort: 44300, remoteAddr: "203.0.113.8", remotePort: 443 };
  const claimed = attributeFlowPid({ flow, packetMeta: { pid: 999 }, platform: "linux" });
  assert.equal(claimed.pid, null);
  assert.equal(claimed.allow, false);
  assert.equal(claimed.status, "unsupported-platform");
  const notRun = attributeFlowPid({ flow, platform: "win32" });
  assert.equal(notRun.status, "not-run");
  assert.equal(notRun.allow, false);
  const perm = attributeFlowPid({ flow, platform: "win32", table: { error: "permission" } });
  assert.equal(perm.status, "permission-denied");
  assert.equal(perm.pid, null);
  const raced = attributeFlowPid({ flow, platform: "win32", table: { raced: true, rows: [{ ...flow, pid: 4 }] } });
  assert.equal(raced.status, "raced");
  assert.equal(raced.pid, null);
  const unknown = attributeFlowPid({ flow, platform: "win32", table: { rows: [] } });
  assert.equal(unknown.status, "unknown");
  const amb = attributeFlowPid({
    flow,
    platform: "win32",
    table: { rows: [{ ...flow, pid: 10 }, { ...flow, pid: 11 }] },
  });
  assert.equal(amb.status, "ambiguous");
  const matched = attributeFlowPid({
    packet: { proto: 6, src: "10.7.0.2", srcPort: 44300, dst: "203.0.113.8", dstPort: 443 },
    direction: "outbound",
    packetMeta: { pid: 1 },
    platform: "win32",
    table: { rows: [{ proto: 6, direction: "outbound", localAddr: "10.7.0.2", localPort: 44300, remoteAddr: "203.0.113.8", remotePort: 443, pid: 4242 }] },
  });
  assert.equal(matched.status, "matched");
  assert.equal(matched.pid, 4242);
  assert.equal(matched.allow, false);
  assert.equal(matched.attributed, true);
  const inbound = attributeFlowPid({
    packet: { proto: "tcp", src: "198.51.100.9", srcPort: 80, dst: "10.7.0.2", dstPort: 51234 },
    direction: "inbound",
    platform: "win32",
    table: { rows: [{ proto: "tcp", direction: "inbound", localAddr: "10.7.0.2", localPort: 51234, remoteAddr: "198.51.100.9", remotePort: 80, pid: 7 }] },
  });
  assert.equal(inbound.pid, 7);
  const udpUnique = attributeFlowPid({
    flow: { proto: "udp", direction: "outbound", localAddr: "10.7.0.2", localPort: 53000, remoteAddr: "1.1.1.1", remotePort: 53 },
    platform: "win32",
    table: { rows: [{ proto: "udp", direction: "outbound", localAddr: "10.7.0.2", localPort: 53000, pid: 8 }] },
  });
  assert.equal(udpUnique.pid, 8);
  const udpAmb = attributeFlowPid({
    flow: { proto: "udp", direction: "outbound", localAddr: "10.7.0.2", localPort: 53000, remoteAddr: "1.1.1.1", remotePort: 53 },
    platform: "win32",
    table: { rows: [
      { proto: "udp", direction: "outbound", localAddr: "10.7.0.2", localPort: 53000, pid: 8 },
      { proto: "udp", direction: "outbound", localAddr: "10.7.0.2", localPort: 53000, pid: 9 },
    ] },
  });
  assert.equal(udpAmb.status, "ambiguous");
  assert.equal(udpAmb.allow, false);
  const incomplete = attributeFlowPid({ flow: { proto: "tcp", direction: "outbound", localAddr: "10.7.0.2" }, platform: "win32", table: { rows: [] } });
  assert.equal(incomplete.status, "incomplete-key");
  assert.equal(WINTUN_STATUS.pidAttribution, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
});

test("default-off and ready gates stay closed on this host", () => {
  const plan = buildWintunStartupPlan({
    config: { windows: { method: "wintun", gateway: "10.7.0.1" } },
    platform: process.platform,
    here: "/opt/lexis",
  });
  assert.equal(plan.ready, false);
  assert.equal(plan.execute, false);
  assert.equal(plan.canNative, false);
  assert.equal(plan.canRoute, false);
});

test("fair pump host-test drains a continuous bidirectional queue under backpressure (not Wintun.sys)", () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-b6-pump-"));
  const bin = join(dir, "wintun-pump-fair-test");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-I", win,
      "-o", bin,
      join(win, "wintun-pump-fair-test.c"),
      join(win, "wintun-ipc.c"),
      join(win, "wintun-session.c"),
    ], { encoding: "utf8" });
    const out = execFileSync(bin, { encoding: "utf8" });
    assert.match(out, /fair-pump ok forwarded=40 returned=40/);
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror", "-c",
      "-I", win,
      "-o", join(dir, "wintun-pid.o"),
      join(win, "wintun-pid.c"),
    ]);
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror", "-c",
      "-I", win,
      "-o", join(dir, "wintun-signature.o"),
      join(win, "wintun-signature.c"),
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
