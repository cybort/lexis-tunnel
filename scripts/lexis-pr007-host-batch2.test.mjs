import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { spawnSync } from "node:child_process";
import {
  addressesEquivalent,
  canonicalizeListenAddress,
  preflight,
  PREFLIGHT_VERSION,
} from "../public/agent/lexis-preflight.mjs";
import {
  COLLECT_VERSION,
  LIMITS,
  assembleSnapshot,
  collectViaWorker,
  collectorOwner,
  collectorOwnerSnapshot,
  parseProcNetTable,
} from "../public/agent/lexis-host-collect.mjs";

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

function fakeStatFile() {
  return { rdev: 0, isFile() { return true; }, isCharacterDevice() { return false; }, isDirectory() { return false; } };
}

function snapFromProcRoot(procRoot, extra = {}) {
  const tables = {};
  for (const name of ["tcp", "tcp6", "udp", "udp6"]) {
    try {
      tables[name] = { ok: true, text: readFileSync(join(procRoot, "net", name), "utf8") };
    } catch (err) {
      tables[name] = { ok: false, error: err.code || "missing" };
    }
  }
  let statusText;
  let statusError;
  try {
    statusText = readFileSync(join(procRoot, "self/status"), "utf8");
  } catch (err) {
    statusError = err.code;
  }
  return assembleSnapshot({
    platform: "linux",
    euid: 1000,
    pathEnv: "/no/such/bin",
    tables,
    statusText,
    statusError,
    tunStat: fakeStatFile(),
    pathStatFn: (p) => statSync(p),
    ...extra,
  });
}

test("r37 versions", () => {
  assert.equal(COLLECT_VERSION, "pr007-host-batch2-r37");
  assert.equal(PREFLIGHT_VERSION, "pr007-host-batch3-r38");
});

test("F1 canonicalize: compress, expand, and IPv4-mapped forms", () => {
  assert.equal(addressesEquivalent("::1", "0:0:0:0:0:0:0:1"), true);
  assert.equal(addressesEquivalent("[::1]", "0:0:0:0:0:0:0:1"), true);
  assert.equal(addressesEquivalent("::", "0:0:0:0:0:0:0:0"), true);
  assert.equal(canonicalizeListenAddress("0:0:0:0:0:0:0:0").wildcard, true);
  assert.equal(addressesEquivalent("2001:db8::1", "2001:0db8:0000:0:0:0:0:1"), true);
  assert.equal(addressesEquivalent("::ffff:127.0.0.1", "127.0.0.1"), true);
  assert.equal(addressesEquivalent("::ffff:7f00:1", "127.0.0.1"), true);
  assert.equal(addressesEquivalent("::1", "2001:db8::1"), false);
  assert.equal(addressesEquivalent("127.0.0.1", "127.0.0.2"), false);
});

test("F1 end-to-end: expanded ::1 listen occupies complete snapshot (not a string miss)", () => {
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  const r = preflight({
    configText: JSON.stringify(socksEdge("0:0:0:0:0:0:0:1")),
    envEnabled: true,
    envSnapshot: snap,
  });
  assert.equal(r.exit, 2, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("port_occupied"));
  assert.equal(r.ready, false);
  assert.equal(r.hostProbe, "NOT_RUN");
});

test("F1 end-to-end: bracketed and compressed loopback also occupy; unrelated address does not", () => {
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  const a = preflight({ configText: JSON.stringify(socksEdge("[::1]")), envEnabled: true, envSnapshot: snap });
  assert.equal(a.exit, 2, JSON.stringify(a.findings));
  const b = preflight({ configText: JSON.stringify(socksEdge("::1")), envEnabled: true, envSnapshot: snap });
  assert.equal(b.exit, 2);
  const c = preflight({ configText: JSON.stringify(socksEdge("2001:db8::1")), envEnabled: true, envSnapshot: snap });
  assert.equal(c.exit, 0, JSON.stringify(c.findings));
  assert.equal(codes(c).includes("port_occupied"), false);
});

test("F1 end-to-end: expanded IPv6 unspecified is a wildcard; mapped IPv4 conflicts with 127.0.0.1", () => {
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  const wild = preflight({
    configText: JSON.stringify(socksEdge("0:0:0:0:0:0:0:0")),
    envEnabled: true,
    envSnapshot: snap,
  });
  assert.equal(wild.exit, 2, JSON.stringify(wild.findings));
  assert.ok(codes(wild).includes("port_occupied"));
  const mapped = preflight({
    configText: JSON.stringify(socksEdge("::ffff:127.0.0.1")),
    envEnabled: true,
    envSnapshot: snap,
  });
  assert.equal(mapped.exit, 2, JSON.stringify(mapped.findings));
  assert.ok(codes(mapped).includes("port_occupied"));
});

test("F3 empty source or missing header is listeners unreadable; headed empty table stays complete", () => {
  const emptySrc = parseProcNetTable("", { transport: "tcp", family: "ipv4" });
  assert.equal(emptySrc.incomplete, true);
  assert.ok(emptySrc.reasons.includes("empty_source"));
  const blank = parseProcNetTable("  \n\n", { transport: "tcp", family: "ipv4" });
  assert.equal(blank.incomplete, true);
  const noHdr = parseProcNetTable("   0: 0100007F:0438 00000000:0000 0A\n", { transport: "tcp", family: "ipv4" });
  assert.equal(noHdr.incomplete, true);
  assert.ok(noHdr.reasons.includes("missing_header"));
  const headed = parseProcNetTable("  sl  local_address rem_address   st\n", { transport: "tcp", family: "ipv4" });
  assert.equal(headed.incomplete, false);
  assert.equal(headed.header, true);
  assert.deepEqual(headed.rows, []);

  const z = snapFromProcRoot(join(fixtures, "empty-source"));
  assert.deepEqual(z.listeners, { unreadable: true });
  const zh = preflight({ configText: JSON.stringify(socksEdge("127.0.0.1")), envEnabled: true, envSnapshot: z });
  assert.equal(zh.exit, 3, JSON.stringify(zh.findings));
  assert.ok(codes(zh).includes("listeners_unreadable"));
  assert.equal(codes(zh).includes("port_occupied"), false);

  const nh = snapFromProcRoot(join(fixtures, "no-header"));
  assert.deepEqual(nh.listeners, { unreadable: true });

  const okEmpty = snapFromProcRoot(join(fixtures, "empty"));
  assert.deepEqual(okEmpty.listeners, []);
});

function hangingChild() {
  const child = new EventEmitter();
  child.pid = 424243;
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = () => false;
  return child;
}

test("F2 timeout is not already-exited; source watchdog kills before total budget", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pr007-b2-fifo-"));
  try {
    mkdirSync(join(dir, "net"), { recursive: true });
    mkdirSync(join(dir, "self"), { recursive: true });
    writeFileSync(join(dir, "self/status"), "CapEff:\t0\n");
    const mk = spawnSync("mkfifo", [join(dir, "net/tcp")], { encoding: "utf8" });
    assert.equal(mk.status, 0, mk.stderr);
    for (const name of ["tcp6", "udp", "udp6"]) writeFileSync(join(dir, "net", name), "  sl  local_address rem_address   st\n");
    const privateOwner = { inFlight: false, held: false, heldPid: null, lastCleanup: null, lastReason: null };
    const started = Date.now();
    const r = await collectViaWorker({
      platform: "linux",
      procRoot: dir,
      tunPath: join(dir, "missing-tun"),
      pathEnv: "/no/such",
      sourceMs: 80,
      totalMs: 2000,
      killWaitMs: 200,
    }, { owner: privateOwner });
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 1500, `source deadline should not wait the 2000ms total, took ${elapsed}ms`);
    assert.equal(r.exitedBeforeKill, false);
    assert.equal(r.timedOut, true);
    assert.equal(r.killed, true);
    assert.equal(r.exited, true);
    assert.equal(r.cleanup, "killed_confirmed");
    assert.equal(r.killReason, "source_deadline");
    assert.deepEqual(r.snapshot.listeners, { unreadable: true });
    assert.equal(privateOwner.held, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("F2 parent stdout cap stops accumulation and fails via consumer-unreadable snapshot", async () => {
  const owner = { inFlight: false, held: false, heldPid: null, lastCleanup: null, lastReason: null };
  const fakeSpawn = () => {
    const child = new EventEmitter();
    child.pid = 515151;
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => {
      queueMicrotask(() => child.emit("exit", null, "SIGKILL"));
      return true;
    };
    queueMicrotask(() => {
      const chunk = "x".repeat(LIMITS.stdoutMax + 128);
      child.stdout.emit("data", chunk);
    });
    return child;
  };
  const r = await collectViaWorker({ platform: "linux", totalMs: 500, sourceMs: 500, killWaitMs: 100 }, { spawnImpl: fakeSpawn, owner });
  assert.equal(r.spawned, true);
  assert.equal(r.killReason, "stdout_cap");
  assert.equal(r.timedOut, true);
  assert.equal(r.exitedBeforeKill, false);
  assert.deepEqual(r.snapshot.listeners, { unreadable: true });
  assert.equal(r.snapshot.tunDev.unreadable, true);
});

test("F2 spawn throw is start_failed with confirmed absence, not an uncaught exception", async () => {
  const owner = { inFlight: false, held: false, heldPid: null, lastCleanup: null, lastReason: null };
  const r = await collectViaWorker({ platform: "linux", totalMs: 200 }, {
    spawnImpl: () => { throw Object.assign(new Error("gone"), { code: "ENOENT" }); },
    owner,
  });
  assert.equal(r.spawned, false);
  assert.equal(r.cleanup, "start_failed");
  assert.equal(r.snapshot.collector.status, "worker_start_failed");
  assert.deepEqual(r.snapshot.listeners, { unreadable: true });
  assert.equal(owner.held, false);
});

test("F2 unconfirmed exit holds quota; a later collectViaWorker must not spawn", async () => {
  const owner = { inFlight: false, held: false, heldPid: null, lastCleanup: null, lastReason: null };
  let spawnCount = 0;
  const fakeSpawn = () => {
    spawnCount += 1;
    return hangingChild();
  };
  const first = await collectViaWorker({ platform: "linux", totalMs: 30, sourceMs: 20, killWaitMs: 20 }, { spawnImpl: fakeSpawn, owner });
  assert.equal(first.cleanup, "incomplete");
  assert.equal(first.exited, false);
  assert.equal(first.exitedBeforeKill, false);
  assert.equal(owner.held, true);
  assert.equal(spawnCount, 1);
  const second = await collectViaWorker({ platform: "linux", totalMs: 30 }, { spawnImpl: fakeSpawn, owner });
  assert.equal(spawnCount, 1);
  assert.equal(second.spawned, false);
  assert.equal(second.cleanup, "quota_held");
  assert.equal(second.snapshot.collector.status, "quota_held_cleanup_incomplete");
  assert.deepEqual(second.snapshot.listeners, { unreadable: true });
  /* default module owner must remain unheld so later official tests can collect */
  assert.equal(collectorOwnerSnapshot(collectorOwner).held, false);
});
