import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  applyPolicy,
  attributeLinuxProcInode,
  createAndroidUidProvider,
  createInjectedProvider,
  createLinuxProcProvider,
  createWindowsOwnerTableProvider,
  decideWithProvider,
  emptyIdentity,
  IDENTITY_STATUS,
  ignoredPacketMetaPid,
  isSharedDnsQuery,
  matchedIdentity,
  PROVIDER_INVENTORY,
} from "../public/agent/lexis-attribution.mjs";
import { cidrContains, isIp } from "../public/agent/lexis-ip.mjs";
import { decide } from "../public/agent/lexis-agent.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const config = {
  processDefault: "proxy",
  processes: [
    { name: "app-a", action: "proxy" },
    { name: "app-b", action: "direct" },
  ],
  android: {
    packages: [
      { name: "com.example.alpha", action: "proxy" },
      { name: "com.example.beta", action: "reject" },
    ],
  },
  rules: [
    { type: "DOMAIN", value: "same.target.example", action: "bypass" },
    { type: "IP-CIDR", value: "203.0.113.0/24", action: "direct" },
    { type: "PROCESS-NAME", value: "app-c", action: "reject" },
    { type: "MATCH", value: "", action: "proxy" },
  ],
  identity: { diagnoseAbsent: true },
};

const helpers = { cidrContains, isIp, geoip: {}, geosite: {} };
const target = { host: "same.target.example", ip: "", port: "443", network: "tcp" };

function id(process, source = "injected-test") {
  return matchedIdentity({ process, source });
}

test("inventory names actual providers and does not call compile or host a real machine", () => {
  assert.equal(PROVIDER_INVENTORY.linux.provider, "linux-proc");
  assert.equal(PROVIDER_INVENTORY.windows.runtime, "NOT_RUN on this host");
  assert.match(PROVIDER_INVENTORY.android.runtime, /NOT_RUN/);
  assert.match(PROVIDER_INVENTORY.macos.runtime, /N\/A/);
  assert.match(PROVIDER_INVENTORY.android.notes, /not VpnService UID attribution/);
});

test("two injected identities, same TCP target, different process paths", async () => {
  const provider = createInjectedProvider(new Map([
    ["flow-a", id("app-a")],
    ["flow-b", id("app-b")],
  ]));
  const a = await decideWithProvider(config, target, provider, { key: "flow-a" });
  const b = await decideWithProvider(config, target, provider, { key: "flow-b" });
  assert.equal(a.action, "proxy");
  assert.equal(b.action, "direct");
  assert.equal(a.usedIdentity, true);
  assert.equal(b.usedIdentity, true);
  assert.notEqual(a.action, b.action);
});

test("two injected identities, same UDP target (not DNS), different process paths", async () => {
  const udp = { ...target, network: "udp", port: "8443" };
  const provider = createInjectedProvider(new Map([
    ["flow-a", id("app-a")],
    ["flow-b", id("app-b")],
  ]));
  const a = await decideWithProvider(config, udp, provider, { key: "flow-a" });
  const b = await decideWithProvider(config, udp, provider, { key: "flow-b" });
  assert.equal(a.action, "proxy");
  assert.equal(b.action, "direct");
  assert.equal(a.sharedDns, false);
});

test("shared-resolver DNS is conservative: same path for two apps, identity not used", async () => {
  const dnsQuery = { host: "same.target.example", ip: "", port: "53", network: "udp" };
  assert.equal(isSharedDnsQuery(dnsQuery), true);
  const provider = createInjectedProvider(new Map([
    ["flow-a", id("app-a")],
    ["flow-b", id("app-b")],
  ]));
  const a = await decideWithProvider(config, dnsQuery, provider, { key: "flow-a" });
  const b = await decideWithProvider(config, dnsQuery, provider, { key: "flow-b" });
  assert.equal(a.action, b.action);
  assert.equal(a.action, "bypass"); // DOMAIN still applies; process rules do not
  assert.equal(a.usedIdentity, false);
  assert.equal(b.usedIdentity, false);
  assert.equal(a.queryAttribution, "blocked-shared-resolver");
  assert.equal(b.queryAttribution, "blocked-shared-resolver");
  assert.ok(a.diagnoses.some((d) => d.kind === "query-attribution-blocked"));
});

test("network=dns is also conservative even when a process is matched", () => {
  const q = { host: "other.example", port: "9", network: "dns" };
  const decision = applyPolicy(config, q, id("app-b"), helpers);
  assert.equal(decision.sharedDns, true);
  assert.equal(decision.usedIdentity, false);
  assert.equal(decision.action, "proxy"); // MATCH / processDefault, not app-b direct
});

test("unknown, absent, ambiguous, permission, raced, not-run do not silently hit process rules", () => {
  const statuses = [
    IDENTITY_STATUS.unknown,
    IDENTITY_STATUS.absent,
    IDENTITY_STATUS.ambiguous,
    IDENTITY_STATUS.permission,
    IDENTITY_STATUS.raced,
    IDENTITY_STATUS.notRun,
    IDENTITY_STATUS.unsupported,
    IDENTITY_STATUS.incomplete,
  ];
  for (const status of statuses) {
    const decision = applyPolicy(config, target, emptyIdentity(status, `status ${status}`), helpers);
    assert.equal(decision.usedIdentity, false, status);
    assert.equal(decision.action, "bypass", `host DOMAIN must still apply for ${status}; process app-a must not be guessed`);
    assert.ok(decision.diagnoses.some((d) => d.kind === "attribution-absent"), status);
  }
});

test("processDefault is the only unknown-attribution default when no host rule hits", () => {
  const bare = { processDefault: "reject", processes: [{ name: "app-a", action: "proxy" }], rules: [], identity: { diagnoseAbsent: true } };
  const decision = applyPolicy(bare, { host: "x.example", port: "443", network: "tcp" }, emptyIdentity(IDENTITY_STATUS.unknown, "unknown"), helpers);
  assert.equal(decision.action, "reject");
  assert.equal(decision.reason, "默认");
  assert.equal(decision.usedIdentity, false);
});

test("diagnoseAbsent default true logs only and does not change the action", () => {
  const off = { ...config, identity: { diagnoseAbsent: false } };
  const on = applyPolicy(config, target, emptyIdentity(IDENTITY_STATUS.absent, "gone"), helpers);
  const muted = applyPolicy(off, target, emptyIdentity(IDENTITY_STATUS.absent, "gone"), helpers);
  assert.equal(on.action, muted.action);
  assert.ok(on.diagnoses.some((d) => d.kind === "attribution-absent"));
  assert.equal(muted.diagnoses.some((d) => d.kind === "attribution-absent"), false);
});

test("packetMeta.pid is ignored and never becomes a match", async () => {
  assert.equal(ignoredPacketMetaPid({ pid: 4242, process: "chrome.exe" }), null);
  const provider = createInjectedProvider(new Map());
  const decision = await decideWithProvider(
    { processDefault: "direct", processes: [{ name: "chrome", action: "reject" }], rules: [] },
    { host: "example.com", port: "443", network: "tcp" },
    provider,
    { key: "missing", packetMeta: { pid: 4242, process: "chrome.exe" } },
    { pid: 4242, process: "chrome.exe" },
  );
  assert.equal(decision.action, "direct");
  assert.equal(decision.usedIdentity, false);
  assert.equal(decision.identity.status, IDENTITY_STATUS.absent);
});

test("linux /proc provider: unique owner matches; first-hit guessing is refused", () => {
  const table = [
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
    "   0: 0100007F:1F90 0100007F:0438 01 00000000:00000000 00:00000000 00000000     0        0 1111 1 00000000 0 0 0 10 0",
  ].join("\n");
  const unique = attributeLinuxProcInode({ peerAddress: "127.0.0.1", peerPort: 8080, listenAddress: "127.0.0.1", listenPort: 1080, packetMeta: { pid: 7 } }, {
    tables: ["tcp"],
    readTable: () => table,
    listPids: () => ["100", "200"],
    listFds: (pid) => (pid === "100" ? ["3"] : []),
    readlinkFd: (pid) => (pid === "100" ? "socket:[1111]" : ""),
    readComm: (pid) => (pid === "100" ? "app-a" : "other"),
  });
  assert.equal(unique.status, IDENTITY_STATUS.matched);
  assert.equal(unique.process, "app-a");
  assert.equal(unique.pid, 100);
});

test("linux /proc provider: multiple inodes or owners are ambiguous, not a first match", () => {
  const table = [
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
    "   0: 0100007F:1F90 0100007F:0438 01 00000000:00000000 00:00000000 00000000     0        0 1111 1 00000000 0 0 0 10 0",
    "   1: 0100007F:1F90 0100007F:0438 01 00000000:00000000 00:00000000 00000000     0        0 2222 1 00000000 0 0 0 10 0",
  ].join("\n");
  const amb = attributeLinuxProcInode({ peerAddress: "127.0.0.1", peerPort: 8080, listenAddress: "127.0.0.1", listenPort: 1080 }, {
    tables: ["tcp"],
    readTable: () => table,
    listPids: () => ["100"],
    listFds: () => ["3"],
    readlinkFd: () => "socket:[1111]",
    readComm: () => "app-a",
  });
  assert.equal(amb.status, IDENTITY_STATUS.ambiguous);
  assert.equal(amb.process, null);
});

test("linux /proc provider: permission and missing inode do not guess", () => {
  const permErr = Object.assign(new Error("denied"), { code: "EACCES" });
  const permission = attributeLinuxProcInode({ peerAddress: "127.0.0.1", peerPort: 8080, listenAddress: "127.0.0.1", listenPort: 1080 }, {
    tables: ["tcp"],
    readTable: () => { throw permErr; },
    listPids: () => [],
    listFds: () => [],
    readlinkFd: () => "",
    readComm: () => "",
  });
  assert.equal(permission.status, IDENTITY_STATUS.permission);
  const absent = attributeLinuxProcInode({ peerAddress: "127.0.0.1", peerPort: 8080, listenAddress: "127.0.0.1", listenPort: 1080 }, {
    tables: ["tcp"],
    readTable: () => "  sl  local_address\n",
    listPids: () => ["1"],
    listFds: () => [],
    readlinkFd: () => "",
    readComm: () => "",
  });
  assert.equal(absent.status, IDENTITY_STATUS.absent);
  const incomplete = attributeLinuxProcInode({ localPort: 0 }, {
    tables: ["tcp"],
    readTable: () => "",
    listPids: () => [],
    listFds: () => [],
    readlinkFd: () => "",
    readComm: () => "",
  });
  assert.equal(incomplete.status, IDENTITY_STATUS.incomplete);
});

test("linux provider with injectable io is fail-closed when two pids share one inode", () => {
  const table = [
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
    "   0: 0100007F:1F90 0100007F:0438 01 00000000:00000000 00:00000000 00000000     0        0 1111 1 00000000 0 0 0 10 0",
  ].join("\n");
  const provider = createLinuxProcProvider({
    tables: ["tcp"],
    readTable: () => table,
    listPids: () => ["100", "200"],
    listFds: () => ["3"],
    readlinkFd: () => "socket:[1111]",
    readComm: (pid) => (pid === "100" ? "app-a" : "app-b"),
  });
  const got = provider.attribute({ peerAddress: "127.0.0.1", peerPort: 8080, listenAddress: "127.0.0.1", listenPort: 1080 });
  assert.equal(got.status, IDENTITY_STATUS.ambiguous);
});

test("Windows owner-table provider is unsupported on this host and does not guess", () => {
  const provider = createWindowsOwnerTableProvider({ platform: process.platform });
  const got = provider.attribute({ packetMeta: { pid: 4242 } });
  assert.ok(got.status === IDENTITY_STATUS.unsupported || got.status === IDENTITY_STATUS.notRun);
  assert.equal(got.process, null);
  assert.match(got.reason, /not used|will not guess|has not been run|Windows-only/i);
});

test("Android UID provider is NOT_RUN without a lookup; same-UID multi-package is ambiguous", () => {
  const idle = createAndroidUidProvider();
  const got = idle.attribute({ packetMeta: { pid: 1 } });
  assert.equal(got.status, IDENTITY_STATUS.notRun);
  assert.equal(idle.runtimeEvidence, "not-run");
  const multi = createAndroidUidProvider({
    lookup: () => ({ packages: ["com.example.alpha", "com.example.beta"] }),
  });
  const amb = multi.attribute({});
  assert.equal(amb.status, IDENTITY_STATUS.ambiguous);
  assert.equal(amb.package, null);
});

test("Android package rules apply only for a unique matched package, not a guessed name", () => {
  const pkgA = applyPolicy(config, target, matchedIdentity({ packageName: "com.example.alpha", source: "injected-test" }), helpers);
  const pkgB = applyPolicy(config, target, matchedIdentity({ packageName: "com.example.beta", source: "injected-test" }), helpers);
  assert.equal(pkgA.action, "proxy");
  assert.equal(pkgB.action, "reject");
  const guessed = applyPolicy(config, target, emptyIdentity(IDENTITY_STATUS.unknown, "uid failed"), helpers);
  assert.equal(guessed.action, "bypass");
});

test("agent decide() no longer treats bare query.process as identity", () => {
  const hit = decide(config, { ...target, identity: id("app-b") });
  const bare = decide(config, { ...target, process: "app-b" });
  assert.equal(hit.action, "direct");
  assert.equal(bare.action, "bypass");
  assert.equal(bare.usedIdentity, false);
});

test("agent decide() still applies IP-CIDR through the existing S1 helper", () => {
  const decision = decide(config, { host: "203.0.113.9", ip: "203.0.113.9", port: "443", network: "tcp", identity: emptyIdentity(IDENTITY_STATUS.absent, "none") });
  assert.equal(decision.action, "direct");
  assert.match(decision.reason, /IP-CIDR/);
});

test("PROCESS-NAME rule requires a matched identity", () => {
  const hit = applyPolicy(config, { host: "other.example", port: "443", network: "tcp" }, id("app-c"), helpers);
  const miss = applyPolicy(config, { host: "other.example", port: "443", network: "tcp" }, emptyIdentity(IDENTITY_STATUS.absent, "none"), helpers);
  assert.equal(hit.action, "reject");
  assert.equal(miss.action, "proxy");
});

test("provider that claims a match without a process or package is incomplete", async () => {
  const provider = {
    name: "bad",
    attribute() {
      return { status: IDENTITY_STATUS.matched, process: null, package: null };
    },
  };
  const decision = await decideWithProvider({ processDefault: "direct", rules: [] }, target, provider, {});
  assert.equal(decision.identity.status, IDENTITY_STATUS.incomplete);
  assert.equal(decision.usedIdentity, false);
  assert.equal(decision.action, "direct");
});

test("agent --check self-check still passes with attested identity", () => {
  const result = spawnSync(process.execPath, [join(root, "public/agent/lexis-agent.mjs"), "--check"], {
    encoding: "utf8",
    timeout: 15000,
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
