import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  buildAndroidVpnSession,
  evaluateAndroidCapture,
  resolveAndroidCapture,
} from "../public/agent/android/lexis-android-capture.mjs";
import {
  createAndroidVpnLifecycle,
  protectBeforeConnect,
} from "../public/agent/android/lexis-android-lifecycle.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

test("default capture is disallow with documented external agent package, not a secret all-mode exclude", () => {
  const got = resolveAndroidCapture({ android: {} });
  assert.equal(got.ok, true);
  assert.equal(got.mode, "disallow");
  assert.deepEqual(got.capturePackages, ["com.termux"]);
  assert.deepEqual(got.builder.disallowedApplications, ["com.termux"]);
  assert.equal(got.builder.allowedApplications.length, 0);
  assert.equal(got.topology.agentInVpnProcess, false);
  assert.equal(got.topology.termuxExcludeSubstitutesProtect, false);
});

test("all + external agent is refused and does not secretly add Termux", () => {
  const got = evaluateAndroidCapture({ android: { capture: "all", agentInVpnProcess: false } });
  assert.equal(got.ok, false);
  assert.match(got.reasons.join(";"), /all with an external agent is refused/);
  assert.equal(got.builder.disallowedApplications.length, 0);
  const inside = evaluateAndroidCapture({ android: { capture: "all", agentInVpnProcess: true } });
  assert.equal(inside.ok, true);
  assert.equal(inside.builder.disallowedApplications.length, 0);
  assert.equal(inside.builder.allowedApplications.length, 0);
});

test("allow/disallow lists are exclusive, action rules stay separate, missing packages fail closed", () => {
  const allow = evaluateAndroidCapture({
    android: {
      capture: "allow",
      capturePackages: ["com.example.app"],
      packages: [{ name: "com.example.app", action: "proxy" }, { name: "com.other.app", action: "direct" }],
      agentInVpnProcess: false,
    },
  });
  assert.equal(allow.ok, true);
  assert.deepEqual(allow.builder.allowedApplications, ["com.example.app"]);
  assert.equal(allow.builder.disallowedApplications.length, 0);
  assert.equal(allow.packageRules.length, 2);
  assert.equal(allow.packageRules[1].action, "direct");
  const allowAgent = evaluateAndroidCapture({
    android: { capture: "allow", capturePackages: ["com.termux"], agentInVpnProcess: false },
  });
  assert.equal(allowAgent.ok, false);
  const explicit = evaluateAndroidCapture({
    android: { capture: "disallow", capturePackages: ["com.example.app"], agentInVpnProcess: false },
  });
  assert.equal(explicit.ok, false);
  assert.match(explicit.reasons.join(";"), /must explicitly list com\.termux/);
  const missing = evaluateAndroidCapture(
    { android: { capture: "disallow", capturePackages: ["com.termux", "com.missing.app"], agentInVpnProcess: false } },
    { installedPackages: ["com.termux"] },
  );
  assert.equal(missing.ok, false);
  assert.match(missing.reasons.join(";"), /not installed, refusing rather than skipping/);
  const badMode = evaluateAndroidCapture({ android: { capture: "all,allow" } });
  assert.equal(badMode.ok, false);
});

test("session JSON records topology, protect scope, and shared DNS limits; invalid capture is not ready", () => {
  const ok = buildAndroidVpnSession({ android: {} });
  assert.equal(ok.captureOk, true);
  assert.equal(ok.packet, "127.0.0.1:17891");
  assert.equal(ok.protect.required, true);
  assert.match(ok.protect.notSubstitutedBy, /com\.termux/);
  assert.match(ok.sharedDnsLimit, /PR-005/);
  assert.equal(ok.topology.agentInVpnProcess, false);
  const bad = buildAndroidVpnSession({ android: { capture: "all" } });
  assert.equal(bad.captureOk, false);
  assert.equal(bad.ready, false);
  assert.ok(bad.refused);
});

test("prepare cancel, establish failure, and IPC failure never set ready; stop/revoke cleanup is idempotent", () => {
  const life = createAndroidVpnLifecycle();
  const cancelled = life.onPrepareResult("cancelled");
  assert.equal(cancelled.ready, false);
  assert.equal(life.state.phase, "prepare-cancelled");
  life.reset();
  assert.equal(life.onPrepareResult(true).ok, true);
  const est = life.onEstablish(false, "Builder.establish failed");
  assert.equal(est.ready, false);
  assert.equal(life.state.phase, "failed");
  life.reset();
  assert.equal(life.onPrepareResult(true).ok, true);
  assert.equal(life.onEstablish(true).ok, true);
  assert.equal(life.onForeground(true).ok, true);
  const sock = { closed: false, close() { sock.closed = true; } };
  life.registerSocket(sock);
  const br = life.onBridge(false, "packet-bridge connect failed");
  assert.equal(br.ready, false);
  assert.equal(sock.closed, true);
  life.reset();
  life.onPrepareResult(true);
  life.onEstablish(true);
  life.onForeground(true);
  assert.equal(life.onBridge(true).ready, true);
  const first = life.onRevoke();
  const second = life.stop();
  assert.equal(first.ready, false);
  assert.equal(second.ready, false);
  assert.equal(life.state.phase, "stopped");
  assert.equal(life.state.tunOpen, false);
  assert.equal(life.state.bridgeConnected, false);
});

test("protect failure closes the fd and never connects; success still does not by itself mark session ready", () => {
  const closed = [];
  const fd = { close() { closed.push("fd"); } };
  let connected = 0;
  const denied = protectBeforeConnect({
    protect: () => false,
    fd,
    connect: () => { connected += 1; return true; },
    label: "bridge",
  });
  assert.equal(denied.protected, false);
  assert.equal(denied.connected, false);
  assert.equal(denied.ready, false);
  assert.equal(connected, 0);
  assert.deepEqual(closed, ["fd"]);
  const threw = protectBeforeConnect({
    protect: () => { throw new Error("binder"); },
    fd,
    connect: () => { connected += 1; return true; },
    label: "bridge",
  });
  assert.equal(threw.connected, false);
  assert.equal(connected, 0);
  const ok = protectBeforeConnect({
    protect: () => true,
    fd: { close() { closed.push("okfd"); } },
    connect: () => { connected += 1; return true; },
    label: "bridge",
  });
  assert.equal(ok.protected, true);
  assert.equal(ok.connected, true);
  assert.equal(ok.ready, false);
  assert.equal(connected, 1);
  assert.ok(!closed.includes("okfd"));
});

test("agent forwardScript session uses the capture contract and keeps the 17891 bridge", () => {
  const agent = readFileSync(join(root, "public/agent/lexis-agent.mjs"), "utf8");
  assert.match(agent, /buildAndroidVpnSession/);
  assert.match(agent, /lexis-android-capture\.mjs/);
  assert.doesNotMatch(agent.slice(agent.indexOf("if (platform() === \"android\")"), agent.indexOf("if (platform() === \"android\")") + 1800), /disallowedApps: \["com\.termux"\]/);
});

// The former "bidirectional TCP/UDP/DNS" test only collected two framed L3
// packets and never called engine.push or checked a DNS answer. That claim
// is withdrawn. The real host contract, including engine return traffic
// and FakeIP DNS answers, is in scripts/lexis-android-batch2.test.mjs.

test("Kotlin service calls protect before connect and does not treat Termux exclude as protect", () => {
  const src = readFileSync(join(root, "public/agent/android/LexisVpnService.kt"), "utf8");
  const protectAt = src.indexOf("if (!protect(socket))");
  const connectAt = src.indexOf('socket.connect(InetSocketAddress("127.0.0.1", 17891)');
  assert.ok(protectAt !== -1 && connectAt !== -1 && protectAt < connectAt);
  assert.match(src, /Excluding com\.termux is a capture-list option only, never a protect substitute/);
  const manifest = readFileSync(join(root, "public/agent/android/AndroidManifest.xml"), "utf8");
  assert.match(manifest, /BIND_VPN_SERVICE/);
  assert.match(manifest, /foregroundServiceType="specialUse"/);
  assert.match(manifest, /LexisPrepareActivity/);
  const build = readFileSync(join(root, "scripts/build-lexis-android-unsigned.sh"), "utf8");
  assert.match(build, /packageUnsignedTestApk/);
  assert.doesNotMatch(build, /assembleDebug/);
  assert.match(build, /debug\.keystore/);
});
