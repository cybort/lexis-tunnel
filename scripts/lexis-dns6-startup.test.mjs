/**
 * S2 item 6 product-startup integration: route/pool conflict or unreadable
 * ip -6 tables must fail-closed (exit 1, FAKEIP6_POOL_CONFLICT) and must not
 * take over the host. Isolated mock `ip`/config only; no real system takeover.
 * Does not expand the public API.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { FAKEIP6_POOL_CONFLICT } from "../public/agent/lexis-dns6.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const srcAgent = join(here, "../public/agent");
const HAND_POOL = "fd12:3456:789a::/48";
const TAKEOVER_NAMES = [
  "iptables",
  "ip6tables",
  "iptables-legacy",
  "ip6tables-legacy",
  "iptables-nft",
  "ip6tables-nft",
  "nft",
  "sysctl",
  "resolvectl",
  "systemd-resolve",
  "systemctl",
  "nmcli",
  "unshare",
];

function writeMockBin(binDir, logPath) {
  mkdirSync(binDir, { recursive: true });
  const ipBody = `#!/bin/sh
log="$LEXIS_STARTUP_MOCK_LOG"
echo "ip $*" >> "$log"
if [ "$1" = "-6" ] && [ "$2" = "route" ] && [ "$3" = "show" ] && [ "$4" = "table" ] && [ "$5" = "all" ]; then
  if [ "$LEXIS_MOCK_IP_ROUTE" = "fail" ]; then
    echo "mock: ip -6 route show table all failed" >&2
    exit 1
  fi
  printf "%s" "$LEXIS_MOCK_IP_ROUTE"
  exit 0
fi
if [ "$1" = "-6" ] && [ "$2" = "addr" ]; then
  if [ "$LEXIS_MOCK_IP_ADDR" = "fail" ]; then
    echo "mock: ip -6 addr failed" >&2
    exit 1
  fi
  printf "%s" "$LEXIS_MOCK_IP_ADDR"
  exit 0
fi
echo "TAKEOVER ip $*" >> "$log"
exit 0
`;
  writeFileSync(join(binDir, "ip"), ipBody, { mode: 0o755 });
  chmodSync(join(binDir, "ip"), 0o755);
  const watchdog = `#!/bin/sh
echo "TAKEOVER $(basename "$0") $*" >> "$LEXIS_STARTUP_MOCK_LOG"
exit 0
`;
  for (const name of TAKEOVER_NAMES) {
    const p = join(binDir, name);
    writeFileSync(p, watchdog, { mode: 0o755 });
    chmodSync(p, 0o755);
  }
}

function baseConfig(dnsExtra = {}) {
  return {
    version: 1,
    role: "edge",
    mode: "system-forward",
    name: "s2-startup-item6",
    network: { ipv6Mode: "proxy" },
    dns: { ipv6Mode: "fake-ip", ...dnsExtra },
    linux: { method: "redirect", dnsRedirect: false },
    statusHost: "127.0.0.1",
    statusPort: 17991,
  };
}

function materialize(kind, { dnsExtra, route, addr }) {
  const root = mkdtempSync(join(tmpdir(), `lexis-s2-startup-${kind}-`));
  const agentDir = join(root, "agent");
  const binDir = join(root, "bin");
  const cfgPath = join(root, "lexis.config.json");
  const logPath = join(root, "mock.log");
  const beforeJson = JSON.stringify(baseConfig(dnsExtra), null, 2) + "\n";
  cpSync(srcAgent, agentDir, { recursive: true });
  writeFileSync(cfgPath, beforeJson);
  writeFileSync(logPath, "");
  writeMockBin(binDir, logPath);
  return { root, agentDir, binDir, cfgPath, logPath, beforeJson };
}

function spawnAgent({ agentDir, binDir, cfgPath, logPath, route, addr, timeoutMs = 8000 }) {
  const started = Date.now();
  const child = spawn(process.execPath, [join(agentDir, "lexis-agent.mjs"), "--config", cfgPath], {
    cwd: agentDir,
    env: {
      PATH: `${binDir}:${process.env.PATH || "/usr/bin:/bin"}`,
      LEXIS_STARTUP_MOCK_LOG: logPath,
      LEXIS_MOCK_IP_ROUTE: route,
      LEXIS_MOCK_IP_ADDR: addr,
      HOME: agentDir,
      LANG: "C",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (c) => {
    stdout += c;
  });
  child.stderr.on("data", (c) => {
    stderr += c;
  });
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      setTimeout(() => child.kill("SIGKILL"), 500);
    }, timeoutMs);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({
        code,
        signal,
        stdout,
        stderr,
        ms: Date.now() - started,
        pid: child.pid,
      });
    });
  });
}

function leftovers(root, cfgPath) {
  return {
    pidFile: existsSync(join(root, "lexis-agent.pid")) || existsSync(join(root, "agent", "lexis-agent.pid")),
    stateFile:
      existsSync(join(root, "lexis-agent.state.json")) || existsSync(join(root, "agent", "lexis-agent.state.json")),
    forwardScripts: [
      join(root, "agent", "apply-forward.sh"),
      join(root, "agent", "lexis-forward.sh"),
      join(root, "agent", "forward.sh"),
    ].filter((p) => existsSync(p)),
    configAfter: readFileSync(cfgPath, "utf8"),
    mockLog: readFileSync(join(root, "mock.log"), "utf8"),
  };
}

function assertFailClosed(label, run, left, beforeJson) {
  assert.equal(run.code, 1, `${label}: exit code must be 1, got ${run.code} signal=${run.signal}`);
  assert.match(run.stderr, new RegExp(FAKEIP6_POOL_CONFLICT), `${label}: stderr must contain ${FAKEIP6_POOL_CONFLICT}\n---stderr---\n${run.stderr}\n---stdout---\n${run.stdout}`);
  assert.match(run.stderr, /not taking over|FAKEIP6_POOL_CONFLICT:/, `${label}: fail-closed reason missing`);
  assert.equal(left.pidFile, false, `${label}: lexis-agent.pid must not be written`);
  assert.equal(left.stateFile, false, `${label}: lexis-agent.state.json must not be written`);
  assert.deepEqual(left.forwardScripts, [], `${label}: forwarding script must not be written: ${left.forwardScripts}`);
  assert.equal(left.configAfter, beforeJson, `${label}: config must not be rewritten on fail-closed`);
  assert.equal(/TAKEOVER/.test(left.mockLog), false, `${label}: takeover command must not run\n${left.mockLog}`);
  assert.equal(/熵不足|握手口令/.test(run.stderr + run.stdout), false, `${label}: must stop before requireToken, not with a later token error`);
}

function cleanup(root) {
  try {
    rmSync(root, { recursive: true, force: true });
  } catch {
    /* leave for diagnosis if busy */
  }
}

test("item6: unreadable ip -6 tables (auto pool) fail-closes, does not persist, does not take over", { timeout: 15000 }, async () => {
  const harness = materialize("unread-auto", { dnsExtra: {}, route: "fail", addr: "fail" });
  try {
    const run = await spawnAgent({ ...harness, route: "fail", addr: "fail" });
    const left = leftovers(harness.root, harness.cfgPath);
    assertFailClosed("unread-auto", run, left, harness.beforeJson);
    assert.match(run.stderr, /tables unavailable/, "unread-auto: message should mention unavailable tables");
    assert.equal(/ip -6 route show table all/.test(left.mockLog), true, "unread-auto: product must call ip -6 route show table all");
    assert.equal(JSON.parse(left.configAfter).dns.ipv6Pool, undefined, "unread-auto: auto pool must not be persisted");
  } finally {
    cleanup(harness.root);
  }
});

test("item6: unreadable ip -6 addr only (hand-filled pool) fail-closes and does not take over", { timeout: 15000 }, async () => {
  const harness = materialize("unread-addr", {
    dnsExtra: { ipv6Pool: HAND_POOL },
    route: "fe80::/64 dev lo proto kernel\n",
    addr: "fail",
  });
  try {
    const run = await spawnAgent({ ...harness, route: "fe80::/64 dev lo proto kernel\n", addr: "fail" });
    const left = leftovers(harness.root, harness.cfgPath);
    assertFailClosed("unread-addr", run, left, harness.beforeJson);
    assert.equal(JSON.parse(left.configAfter).dns.ipv6Pool, HAND_POOL);
  } finally {
    cleanup(harness.root);
  }
});

test("item6: route table conflict fail-closes and does not take over", { timeout: 15000 }, async () => {
  const route = `${HAND_POOL} dev eth0 proto kernel metric 256 pref medium\n`;
  const addr = "inet6 fe80::1/64 scope link\n";
  const harness = materialize("route-conflict", { dnsExtra: { ipv6Pool: HAND_POOL }, route, addr });
  try {
    const run = await spawnAgent({ ...harness, route, addr });
    const left = leftovers(harness.root, harness.cfgPath);
    assertFailClosed("route-conflict", run, left, harness.beforeJson);
    assert.match(run.stderr, /route:fd12:3456:789a::\/48/, "route-conflict: with= should name the route");
  } finally {
    cleanup(harness.root);
  }
});

test("item6: addr table conflict fail-closes and does not take over", { timeout: 15000 }, async () => {
  const route = "fe80::/64 dev lo proto kernel\n";
  const addr = "inet6 fd12:3456:789a::1/64 scope global\n";
  const harness = materialize("addr-conflict", { dnsExtra: { ipv6Pool: HAND_POOL }, route, addr });
  try {
    const run = await spawnAgent({ ...harness, route, addr });
    const left = leftovers(harness.root, harness.cfgPath);
    assertFailClosed("addr-conflict", run, left, harness.beforeJson);
    assert.match(run.stderr, /addr:fd12:3456:789a::1\/64/, "addr-conflict: with= should name the addr");
  } finally {
    cleanup(harness.root);
  }
});
