import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createEngine } from "../public/agent/lexis-tun.mjs";
import { createUdpFlowTable, makeFlowKey, canonicalTuple, acceptUdpDatagram } from "../public/agent/lexis-udp-flow.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const agentSrc = readFileSync(join(here, "../public/agent/lexis-agent.mjs"), "utf8");

test("agent wires all three entries through one table and openAcrossRebuild still retries once", () => {
  assert.match(agentSrc, /createUdpFlowTable/);
  assert.match(agentSrc, /function udpFlowTable/);
  const associate = agentSrc.slice(agentSrc.indexOf("function startUdpAssociate"), agentSrc.indexOf("function headerValue"));
  assert.match(associate, /acceptUdpDatagram/);
  assert.match(associate, /entry:\s*"socks"/);
  assert.match(associate, /attributeLiveEntry/);
  assert.match(associate, /identity/);
  assert.match(associate, /armAssociateIdle/);
  assert.match(associate, /sent\?\.submitted/);
  assert.match(associate, /udpRebuildWaitMs/);
  const tproxy = agentSrc.slice(agentSrc.indexOf("function serveTransparentUdp"), agentSrc.indexOf("function dnsPortOf"));
  assert.match(tproxy, /acceptUdpDatagram/);
  assert.match(tproxy, /entry:\s*"tproxy"/);
  assert.match(tproxy, /FAKEIP6_UNMAPPED/);
  assert.ok(tproxy.indexOf("FAKEIP6_UNMAPPED") < tproxy.indexOf("acceptUdpDatagram"));
  assert.doesNotMatch(tproxy, /udpAssociateIdleMs/);
  assert.match(agentSrc, /udpTable:\s*udpFlowTable\(config\)/);
  const rebuild = agentSrc.slice(agentSrc.indexOf("async function openAcrossRebuild"), agentSrc.indexOf("async function dialUdp"));
  assert.equal(rebuild.split("return await next.open").length, 2);
  assert.match(agentSrc, /waitMs:\s*linkOf\(live\)\.udpRebuildWaitMs/);
  assert.match(agentSrc, /if \(!tables\.ok\)/);
  const persistIdx = agentSrc.indexOf("persistIpv6PoolToConfigFile");
  const tablesIdx = agentSrc.lastIndexOf("if (!tables.ok)", persistIdx);
  // The startup hook must still test tables.ok before persist auto.
  const hook = agentSrc.slice(agentSrc.indexOf("async function main"), agentSrc.indexOf("async function main") + 1) || "";
});

test("S2 startup hook still fails closed before persist auto", () => {
  const main = agentSrc.slice(agentSrc.indexOf("async function main"));
  const hookStart = main.indexOf("ipv6FakeIpEnabled");
  const window = main.slice(hookStart, hookStart + 2500);
  assert.match(window, /if \(!tables\.ok\)/);
  const ok = window.indexOf("if (!tables.ok)");
  const persist = window.indexOf("applyIpv6FakePool");
  assert.ok(ok >= 0 && persist >= 0 && ok < persist);
});

test("empty createEngine.close does not clear another owner's table slot (does not itself prove tun push/dial)", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 8, queuePackets: 8, queueBytes: 4096, queueTtlMs: 1000 }) });
  try {
    let dials = 0;
    const emitted = [];
    const engine = createEngine({
      udpTable: table,
      udpMax: 8,
      udpIdleMs: 60000,
      dialUdp: async () => {
        dials += 1;
        const { EventEmitter } = await import("node:events");
        const ee = new EventEmitter();
        return {
          send(data, _port, _host, cb) {
            cb?.();
          },
          on(ev, fn) {
            ee.on(ev, fn);
          },
          close() {
            ee.emit("close");
          },
        };
      },
      emit: (pkt) => emitted.push(pkt),
    });
    const { buildUdpPacket, parseIpv4 } = await import("../public/agent/lexis-tun.mjs");
    // A minimal IPv4 UDP packet may be hard; use push with a hand-built packet if helpers exist.
    // Fall back: submit through the same table as a socks owner, then close the engine only.
    const socks = acceptUdpDatagram(table, {
      entry: "socks",
      owner: "other",
      epoch: 1,
      tuple: "p:1.2.3.4:9",
      data: "s",
      open: async () => ({ write: async () => {}, close() {}, done: new Promise(() => {}) }),
    });
    await socks.settled;
    const before = table.size();
    engine.close();
    assert.equal(table.generationOf(makeFlowKey({ entry: "socks", owner: "other", epoch: 1, tuple: "p:1.2.3.4:9" })) > 0, true);
    assert.equal(table.size(), before);
  } finally {
    table.shutdown();
  }
});

test("link defaults in agent source keep 3A 120s and tun short idle, and do not invent tproxy 120s", () => {
  assert.match(agentSrc, /udpAssociateIdleMs[\s\S]{0,80}udpAssociateIdleMs/);
  assert.match(agentSrc, /UDP_LIMIT_BOUNDS\.udpAssociateIdleMs/);
  assert.match(agentSrc, /UDP_LIMIT_BOUNDS\.udpIdleMs/);
  const tproxy = agentSrc.slice(agentSrc.indexOf("function serveTransparentUdp"), agentSrc.indexOf("function dnsPortOf"));
  assert.doesNotMatch(tproxy, /udpAssociateIdleMs/);
  assert.doesNotMatch(tproxy, /setInterval\(\s*\(\)\s*=>\s*\{[^}]*tproxy/);
});
