import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { preflight } from "../public/agent/lexis-preflight.mjs";
import {
  COLLECT_VERSION,
  LIMITS,
  assembleSnapshot,
  classifyTunStat,
  collectViaWorker,
  devMajor,
  devMinor,
  gnuMakedev,
  parseCapEff,
  parseIpv4ProcHex,
  parseIpv6ProcHex,
  parseProcNetTable,
  runCli,
  searchIpInPath,
} from "../public/agent/lexis-host-collect.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const collectBin = join(root, "public/agent/lexis-host-collect.mjs");
const tripwire = join(here, "lexis-pr007-import-tripwire.mjs");
const fixtures = join(here, "fixtures/pr007/host-collect");

function socksEdge(extra = {}) {
  return {
    version: 1,
    role: "edge",
    mode: "fixed-port",
    inbounds: [{ protocol: "socks", listen: "127.0.0.1", port: 1080 }],
    ...extra,
  };
}

function codes(r) {
  return r.findings.map((f) => f.code);
}

function fakeStat(kind, rdev) {
  return {
    rdev,
    mode: kind === "file" ? 0o100755 : kind === "char" ? 0o20444 : 0o40755,
    isFile() { return kind === "file"; },
    isCharacterDevice() { return kind === "char"; },
    isDirectory() { return kind === "dir"; },
  };
}

test("H4 dev_t major/minor uses glibc 64-bit decode, not 8+8 shift", () => {
  assert.equal(devMajor(0x0ac8), 10);
  assert.equal(devMinor(0x0ac8), 200);
  const wide = gnuMakedev(10, 456);
  assert.equal(devMajor(wide), 10);
  assert.equal(devMinor(wide), 456);
  /* old (10<<8)|456 would not round-trip 456 */
  assert.notEqual(Number(wide) & 0xff, 456);
  const tun = classifyTunStat(fakeStat("char", gnuMakedev(10, 200)));
  assert.equal(tun.ok, true);
  const other = classifyTunStat(fakeStat("char", gnuMakedev(10, 456)));
  assert.equal(other.ok, false);
  const notChar = classifyTunStat(fakeStat("file", gnuMakedev(10, 200)));
  assert.equal(notChar.ok, false);
  const unread = classifyTunStat(null);
  assert.equal(unread.unreadable, true);
});

test("proc address endianness: IPv4 127.0.0.1 and IPv6 ::1 are not word-reversed", () => {
  assert.equal(parseIpv4ProcHex("0100007F"), "127.0.0.1");
  assert.equal(parseIpv6ProcHex("00000000000000000000000001000000"), "::1");
});

test("TCP only keeps LISTEN 0A; UDP keeps local binds without TCP state filter", () => {
  const tcp = parseProcNetTable(
    "  sl  local_address rem_address   st\n" +
      "   0: 0100007F:0438 00000000:0000 0A\n" +
      "   1: 0100007F:0438 0100007F:1F90 01\n",
    { transport: "tcp", family: "ipv4" },
  );
  assert.equal(tcp.incomplete, false);
  assert.deepEqual(tcp.rows, [{ transport: "tcp", family: "ipv4", address: "127.0.0.1", port: 1080, state: "LISTEN" }]);
  const udp = parseProcNetTable(
    "  sl  local_address rem_address   st\n   0: 0100007F:14E9 00000000:0000 07\n",
    { transport: "udp", family: "ipv4" },
  );
  assert.equal(udp.incomplete, false);
  assert.equal(udp.rows[0].port, 5353);
  assert.equal(udp.rows[0].state, undefined);
});

test("short or bad proc rows make the table incomplete", () => {
  const bad = parseProcNetTable("hdr\n0: 0100007F:0438\n", { transport: "tcp", family: "ipv4" });
  assert.equal(bad.incomplete, true);
});

test("CapEff bit 21 is parsed with BigInt; missing CapEff is unreadable", () => {
  const off = parseCapEff("CapEff:\t0000000000000000\n");
  assert.equal(off.ok, true);
  assert.equal(off.netAdmin, false);
  const on = parseCapEff("CapEff:\t0000000000200000\n");
  assert.equal(on.ok, true);
  assert.equal(on.netAdmin, true);
  assert.equal(parseCapEff("Name: x\n").ok, false);
});

test("PATH search: regular executable ip is true; incomplete must not be false; directory is not ip", () => {
  const dir = mkdtempSync(join(tmpdir(), "pr007-ip-"));
  try {
    const hit = join(dir, "bin");
    mkdirSync(hit);
    writeFileSync(join(hit, "ip"), "#!/bin/sh\n");
    chmodSync(join(hit, "ip"), 0o755);
    const found = searchIpInPath(`${hit}:/no/such`, (p) => statSync(p));
    assert.equal(found.ip, true);
    const missing = searchIpInPath("/no/such/abs", (p) => statSync(p));
    assert.equal(missing.ip, false);
    const rel = searchIpInPath("relative:also", () => { throw Object.assign(new Error("x"), { code: "ENOENT" }); });
    assert.equal(rel.unreadable, true);
    assert.equal(rel.ip, undefined);
    const asDir = searchIpInPath(hit, (p) => {
      if (p === join(hit, "ip")) return fakeStat("dir", 0);
      throw Object.assign(new Error("e"), { code: "ENOENT" });
    });
    assert.equal(asDir.ip, false);
    const denied = searchIpInPath("/hidden", () => { throw Object.assign(new Error("e"), { code: "EACCES" }); });
    assert.equal(denied.unreadable, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("non-Linux is NOT_IMPLEMENTED with unreadable consumer keys, not an empty table", () => {
  const snap = assembleSnapshot({ platform: "win32" });
  assert.equal(snap.collector.status, "not_implemented");
  assert.deepEqual(snap.listeners, { unreadable: true });
  assert.equal(snap.tunDev.unreadable, true);
  assert.equal(snap.caps.unreadable, true);
  assert.equal(snap.commands.unreadable, true);
});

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
    tunStat: fakeStat("file", 0),
    pathStatFn: (p) => statSync(p),
    ...extra,
  });
}

test("H3 complete four tables yield a listener array; ESTABLISHED is not included", () => {
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  assert.equal(Array.isArray(snap.listeners), true, JSON.stringify(snap.listeners));
  const keys = snap.listeners.map((l) => `${l.transport}/${l.address}/${l.port}/${l.state || ""}`);
  assert.ok(keys.includes("tcp/127.0.0.1/1080/LISTEN"));
  assert.ok(keys.includes("tcp/0.0.0.0/17898/LISTEN"));
  assert.ok(keys.includes("tcp/::1/1080/LISTEN"));
  assert.ok(keys.includes("udp/127.0.0.1/5353/"));
  assert.equal(keys.some((k) => k.includes("01") || k.endsWith("/")), keys.includes("udp/127.0.0.1/5353/"));
  assert.equal(snap.listeners.some((l) => l.transport === "tcp" && l.port === 1080 && l.state !== "LISTEN"), false);
  assert.equal(snap.caps.netAdmin, false);
  assert.equal(snap.commands.ip, false);
  assert.equal(snap.tunDev.ok, false);
  assert.equal(snap.euid, 1000);
});

test("H3 any missing or truncated or bad table makes listeners wholly unreadable, not a partial list", () => {
  const missing = snapFromProcRoot(join(fixtures, "missing-tcp6"));
  assert.deepEqual(missing.listeners, { unreadable: true });
  assert.equal(missing.listenerCounts.tcp6.unreadable, true);
  assert.ok(missing.listenerCounts.tcp.rows >= 1);
  const bad = snapFromProcRoot(join(fixtures, "bad-line"));
  assert.deepEqual(bad.listeners, { unreadable: true });
});

test("end-to-end: complete snapshot consumed by preflight; 1080 LISTEN is occupied 2; ready stays false; hostProbe NOT_RUN", () => {
  const snap = snapFromProcRoot(join(fixtures, "complete"));
  const r = preflight({ configText: JSON.stringify(socksEdge()), envEnabled: true, envSnapshot: snap });
  assert.equal(r.exit, 2, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("port_occupied"));
  assert.equal(r.ready, false);
  assert.equal(r.hostProbe, "NOT_RUN");
  assert.equal(r.envProbe, "snapshot");
});

test("end-to-end: empty complete tables are an empty occupancy list (exit 0), never READY", () => {
  const snap = snapFromProcRoot(join(fixtures, "empty"));
  assert.deepEqual(snap.listeners, []);
  const r = preflight({ configText: JSON.stringify(socksEdge()), envEnabled: true, envSnapshot: snap });
  assert.equal(r.exit, 0, JSON.stringify(r.findings));
  assert.equal(r.ready, false);
  assert.equal(r.hostProbe, "NOT_RUN");
  assert.equal(codes(r).includes("port_occupancy_unknown"), false);
});

test("end-to-end: unreadable listeners are UNKNOWN 3; known counts must not be consumed as no-conflict", () => {
  const snap = snapFromProcRoot(join(fixtures, "missing-tcp6"));
  const r = preflight({ configText: JSON.stringify(socksEdge()), envEnabled: true, envSnapshot: snap });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("listeners_unreadable") || codes(r).includes("port_occupancy_unknown"));
  assert.equal(codes(r).includes("port_occupied"), false);
  assert.equal(r.ready, false);
});

test("env-json missing required field stays UNKNOWN and is not filled from a separate collector snapshot", () => {
  const collected = snapFromProcRoot(join(fixtures, "complete"));
  const partial = { commands: { ip: true } };
  const r = preflight({
    configText: JSON.stringify(socksEdge({ mode: "system-forward", linux: { method: "tun", dnsPort: 0 }, inbounds: [{ protocol: "transparent", port: 12345 }] })),
    envEnabled: true,
    envSnapshot: partial,
  });
  assert.equal(r.exit, 3, JSON.stringify(r.findings));
  assert.ok(codes(r).includes("listeners_missing") || codes(r).includes("port_occupancy_unknown") || codes(r).includes("tun_missing") || codes(r).includes("commands_ip_missing") || codes(r).includes("listeners_missing"));
  assert.ok(codes(r).includes("listeners_missing") || codes(r).includes("tun_missing"));
  /* the complete collected snapshot exists but was not merged */
  assert.equal(Array.isArray(collected.listeners), true);
  assert.equal(r.hostProbe, "NOT_RUN");
});

test("CLI refuses --output (H1) and import/help do not collect", () => {
  const chunks = [];
  const err = [];
  const stdout = { write(s) { chunks.push(s); } };
  const stderr = { write(s) { err.push(s); } };
  assert.equal(runCli(["--output", "/tmp/x.json"], { stdout, stderr }), 4);
  assert.match(err.join(""), /stdout-only|file output is refused/);
  const help = [];
  assert.equal(runCli(["--help"], { stdout: { write(s) { help.push(s); } }, stderr }), 0);
  assert.match(help.join(""), /stdout/);
  assert.match(help.join(""), /not READY/);
});

test("import of collector with tripwire does not write, chmod, bind, connect, DNS, or spawn", () => {
  const r = spawnSync(process.execPath, [
    "--import", tripwire,
    "--input-type=module",
    "-e",
    "import('./public/agent/lexis-host-collect.mjs').then(() => { process.stdout.write('imported\\n'); })",
  ], { cwd: root, encoding: "utf8", timeout: 8000 });
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /imported/);
});

test("CLI --help is direct-run only and does not spawn a worker", () => {
  const r = spawnSync(process.execPath, [collectBin, "--help"], { cwd: root, encoding: "utf8", timeout: 8000 });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /lexis-host-collect/);
  assert.equal(/CapEff|local_address/.test(r.stdout), false);
});

test("worker kill on blocking fifo: listeners unreadable, exit confirmed, late stdout ignored", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pr007-fifo-"));
  try {
    mkdirSync(join(dir, "net"), { recursive: true });
    mkdirSync(join(dir, "self"), { recursive: true });
    writeFileSync(join(dir, "self/status"), "CapEff:\t0\n");
    const mk = spawnSync("mkfifo", [join(dir, "net/tcp")], { encoding: "utf8" });
    assert.equal(mk.status, 0, mk.stderr);
    for (const name of ["tcp6", "udp", "udp6"]) writeFileSync(join(dir, "net", name), "  sl  local_address rem_address   st\n");
    const started = Date.now();
    const { snapshot, exited, killed, cleanup } = await collectViaWorker({
      platform: "linux",
      procRoot: dir,
      tunPath: join(dir, "missing-tun"),
      pathEnv: "/no/such",
      totalMs: 80,
      killWaitMs: 200,
    });
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 2000, `took ${elapsed}ms, budget not bounded`);
    assert.equal(killed, true);
    assert.equal(exited, true);
    assert.equal(cleanup, "killed_confirmed");
    assert.deepEqual(snapshot.listeners, { unreadable: true });
    assert.equal(snapshot.timedOut, true);
    assert.equal(snapshot.collector.exitConfirmed, true);
    assert.notEqual(snapshot.collector.status, "ok");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("unconfirmed worker exit yields cleanup_incomplete UNKNOWN and does not start another worker", async () => {
  let spawnCount = 0;
  const fakeSpawn = () => {
    spawnCount += 1;
    const child = new EventEmitter();
    child.pid = 424242;
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => false;
    return child;
  };
  const isolatedOwner = { inFlight: false, held: false, heldPid: null, lastCleanup: null, lastReason: null };
  const { snapshot, cleanup, exited } = await collectViaWorker(
    { platform: "linux", totalMs: 30, killWaitMs: 20 },
    { spawnImpl: fakeSpawn, owner: isolatedOwner },
  );
  assert.equal(spawnCount, 1);
  assert.equal(exited, false);
  assert.equal(cleanup, "incomplete");
  assert.equal(snapshot.collector.status, "cleanup_incomplete");
  assert.deepEqual(snapshot.listeners, { unreadable: true });
  assert.equal(snapshot.tunDev.unreadable, true);
  assert.equal(snapshot.caps.unreadable, true);
  assert.equal(snapshot.commands.unreadable, true);
});

test("real worker over fixture dir: collectViaWorker then preflight consume (sample only, no capability claim)", async () => {
  const { snapshot, cleanup, exited } = await collectViaWorker({
    platform: "linux",
    procRoot: join(fixtures, "complete"),
    tunPath: join(fixtures, "complete", "self", "status"),
    pathEnv: "/no/such/bin",
    totalMs: 1500,
  });
  assert.equal(exited, true);
  assert.equal(cleanup, "exited");
  assert.equal(snapshot.platform, "linux");
  assert.equal(Array.isArray(snapshot.listeners), true, JSON.stringify(snapshot.listeners));
  assert.ok(snapshot.listeners.some((l) => l.port === 1080 && l.transport === "tcp"));
  const r = preflight({ configText: JSON.stringify(socksEdge()), envEnabled: true, envSnapshot: snapshot });
  assert.equal(r.exit, 2, JSON.stringify(r.findings));
  assert.equal(r.ready, false);
  assert.equal(r.hostProbe, "NOT_RUN");
  assert.equal(r.verifiedSecrets, false);
});

test("collector version and limits are the r36 defaults", () => {
  assert.equal(COLLECT_VERSION, "pr007-host-batch2-r37");
  assert.equal(LIMITS.sourceMs, 200);
  assert.equal(LIMITS.totalMs, 2000);
  assert.equal(LIMITS.chunk, 16 * 1024);
});

test("EACCES or truncated table is listeners unreadable (denial/truncation negatives)", () => {
  const base = snapFromProcRoot(join(fixtures, "complete"));
  assert.equal(Array.isArray(base.listeners), true);
  const denied = snapFromProcRoot(join(fixtures, "complete"), {
    tables: {
      tcp: { ok: false, error: "EACCES" },
      tcp6: { ok: true, text: "  sl  local_address rem_address   st\n" },
      udp: { ok: true, text: "  sl  local_address rem_address   st\n" },
      udp6: { ok: true, text: "  sl  local_address rem_address   st\n" },
    },
  });
  assert.deepEqual(denied.listeners, { unreadable: true });
  assert.equal(denied.listenerCounts.tcp.error, "EACCES");
  const trunc = snapFromProcRoot(join(fixtures, "complete"), {
    tables: {
      tcp: { ok: false, text: "hdr\n", truncated: "bytes", error: "bytes" },
      tcp6: { ok: true, text: "  sl  local_address rem_address   st\n" },
      udp: { ok: true, text: "  sl  local_address rem_address   st\n" },
      udp6: { ok: true, text: "  sl  local_address rem_address   st\n" },
    },
  });
  assert.deepEqual(trunc.listeners, { unreadable: true });
});
