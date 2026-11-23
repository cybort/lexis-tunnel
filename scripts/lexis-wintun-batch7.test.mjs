import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { WINTUN_STATUS } from "../public/agent/windows/lexis-wintun.mjs";
import {
  buildWintunStartupPlan,
  createRecordingRunner,
  createWintunJournal,
  runWintunCleanup,
  runWintunStartup,
} from "../public/agent/windows/lexis-wintun-startup.mjs";

const pinned = {
  filesVerified: true,
  officialPin: true,
  absoluteDllPath: true,
  authenticodePublisherPin: true,
};

function planFor(windows = {}, extraConfig = {}) {
  return buildWintunStartupPlan({
    config: {
      windows: { method: "wintun", gateway: "10.7.0.1", adapterAddr: "10.7.0.2", ifIndex: 12, ...windows },
      peers: [{ endpoint: "203.0.113.8:443" }],
      ...extraConfig,
    },
    platform: "win32",
    here: "/opt/lexis",
    assess: { filesVerified: true, dllPath: "/opt/official/wintun.dll", arch: "amd64" },
    prerequisites: pinned,
    policy: {
      allowNative: true,
      allowCreateAdapter: true,
      allowRouteApply: true,
      requireAuthenticode: true,
    },
  });
}

function wrapTake(runner, onSuccessfulTake) {
  const origExec = runner.exec.bind(runner);
  runner.exec = async (exe, argv, tag = "exec") => {
    const got = await origExec(exe, argv, tag);
    if (got?.ok && !String(tag).startsWith("undo:")) onSuccessfulTake({ exe, argv, tag, got, applied: runner.appliedEffects.size });
    return got;
  };
  return origExec;
}

test("successful take is journaled before helper-gone cleanup and simulated side effects end empty", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true, originalGateway: "192.168.1.1", originalIfIndex: 8 });
  assert.ok(plan.steps.take.length >= 2);
  const runner = createRecordingRunner({ helperReady: true });
  let sawAppliedDuringGone = 0;
  wrapTake(runner, ({ got }) => {
    if (runner.appliedEffects.size >= 1 && !runner.lastHelper.lifecycle?.state.gone) {
      // After this successful exec returns, helper is already gone — the old
      // order cleaned up before journal.taken.push and leaked this step.
      runner.lastHelper.simulateExit(1);
      sawAppliedDuringGone = runner.appliedEffects.size;
    }
  });
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(result.refused, true);
  assert.ok(sawAppliedDuringGone >= 1, "race must fire after at least one successful side effect");
  assert.equal(journal.cleaned, true);
  assert.equal((journal.taken || []).length, 0);
  assert.equal(runner.appliedEffects.size, 0, "live simulated side-effect set must be empty; journal-empty alone is not enough");
});

test("helper exit while exec is in flight still rolls back the successful side effect", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner({ helperReady: true });
  const origExec = runner.exec.bind(runner);
  let midflight = 0;
  runner.exec = async (exe, argv, tag = "exec") => {
    if (!String(tag).startsWith("undo:") && midflight === 0) {
      midflight += 1;
      const pending = origExec(exe, argv, tag);
      runner.lastHelper.simulateExit(1);
      return pending;
    }
    return origExec(exe, argv, tag);
  };
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(result.refused, true);
  assert.equal(midflight, 1);
  assert.equal((journal.taken || []).length, 0);
  assert.equal(runner.appliedEffects.size, 0, "in-flight successful exec must still be undone");
});

test("helper error during a later successful take undoes every applied step, including the last", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true, originalGateway: "192.168.1.1", originalIfIndex: 8 });
  const runner = createRecordingRunner({ helperReady: true });
  let takes = 0;
  wrapTake(runner, () => {
    takes += 1;
    if (takes === 2) runner.lastHelper.simulateError("pipe broken during second take");
  });
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(result.refused, true);
  assert.match(String(result.reason), /helper-error|pipe broken|helper exited during route take/);
  assert.equal(takes, 2);
  assert.ok((journal.restored || []).length >= 2, "both successful steps must have been in the rollback journal");
  assert.equal((journal.taken || []).length, 0);
  assert.equal(runner.appliedEffects.size, 0);
});

test("cleanup interleaves with a just-finished take: leftover live effects stay forbidden", async () => {
  const plan = planFor({ allowNative: true, allowCreateAdapter: true, allowRouteApply: true });
  const runner = createRecordingRunner({ helperReady: true });
  const origExec = runner.exec.bind(runner);
  let takes = 0;
  runner.exec = async (exe, argv, tag = "exec") => {
    const got = await origExec(exe, argv, tag);
    if (got?.ok && !String(tag).startsWith("undo:")) {
      takes += 1;
      if (takes === plan.steps.take.length) {
        // Last step applied; helper dies before startup observes completion.
        runner.lastHelper.simulateExit(1);
      }
    }
    return got;
  };
  const journal = createWintunJournal();
  const result = await runWintunStartup(plan, { runner, journal });
  assert.equal(result.started, false);
  assert.equal(takes, plan.steps.take.length);
  assert.equal((journal.taken || []).length, 0);
  assert.equal(runner.appliedEffects.size, 0);
  const again = await runWintunCleanup(journal, { runner, reason: "idempotent" });
  assert.equal(again.complete, true);
  assert.equal(runner.appliedEffects.size, 0);
});

test("default-off and unverified pin still keep ready/execute closed on this host", () => {
  const closed = buildWintunStartupPlan({
    config: { windows: { method: "wintun", gateway: "10.7.0.1" } },
    platform: process.platform,
    here: "/opt/lexis",
  });
  assert.equal(closed.ready, false);
  assert.equal(closed.execute, false);
  assert.equal(closed.canNative, false);
  assert.equal(closed.canRoute, false);
  assert.equal(WINTUN_STATUS.authenticodePublisherPin, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.pidAttribution, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.stagingAclHandleContract, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.systemTakeover, "CALLABLE_DEFAULT_OFF_NOT_RUN");
});
