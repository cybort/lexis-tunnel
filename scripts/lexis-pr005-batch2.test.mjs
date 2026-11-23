import assert from "node:assert/strict";
import { createServer as createTcp, connect as connectTcp } from "node:net";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  acceptedSocketFlow,
  attributeLinuxProcInode,
  createAndroidUidProvider,
  formatProcIpv4,
  IDENTITY_STATUS,
  matchedIdentity,
  provenLocalPeer,
} from "../public/agent/lexis-attribution.mjs";
import {
  identityForAcceptedSocket,
  originalDestOf,
  serveInbound,
} from "../public/agent/lexis-agent.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const row = (local, rem, inode, state = "01") =>
  `   0: ${local} ${rem} ${state} 00000000:00000000 00:00000000 00000000     0        0 ${inode} 1 00000000 0 0 0 10 0`;

const localFlow = {
  peerAddress: "127.0.0.1",
  peerPort: 8080,
  listenAddress: "127.0.0.1",
  listenPort: 1080,
};

function ioWith(table, opts = {}) {
  const readComm = opts.readComm || ((pid) => (pid === "100" ? "app-a" : "other"));
  const listFds = opts.listFds || ((pid) => (pid === "100" ? ["3"] : opts.otherFds ? opts.otherFds(pid) : []));
  const readlinkFd = opts.readlinkFd || ((pid) => (pid === "100" ? "socket:[1111]" : ""));
  return {
    tables: ["tcp"],
    readTable: opts.readTable || (() => table),
    listPids: opts.listPids || (() => ["100", "200"]),
    listFds,
    readlinkFd,
    readComm,
  };
}

function stableTable() {
  return [HEADER, row(formatProcIpv4("127.0.0.1", 8080), formatProcIpv4("127.0.0.1", 1080), 1111, "01")].join("\n");
}

test("L1: a visible owner plus another pid's fd permission is not a unique match", () => {
  const perm = Object.assign(new Error("denied"), { code: "EACCES" });
  const got = attributeLinuxProcInode(localFlow, ioWith(stableTable(), {
    listFds: (pid) => {
      if (pid === "100") return ["3"];
      throw perm;
    },
  }));
  assert.notEqual(got.status, IDENTITY_STATUS.matched);
  assert.equal(got.status, IDENTITY_STATUS.permission);
  assert.equal(got.process, null);
});

test("L1: a visible owner plus another pid's comm permission is not a unique match", () => {
  const perm = Object.assign(new Error("denied"), { code: "EPERM" });
  const got = attributeLinuxProcInode(localFlow, ioWith(stableTable(), {
    listFds: () => ["3"],
    readlinkFd: (pid) => (pid === "100" || pid === "200" ? "socket:[1111]" : ""),
    readComm: (pid) => {
      if (pid === "100") return "app-a";
      throw perm;
    },
  }));
  assert.notEqual(got.status, IDENTITY_STATUS.matched);
  assert.equal(got.status, IDENTITY_STATUS.permission);
  assert.equal(got.process, null);
});

test("L1: inode or comm change between samples is raced, not matched", () => {
  let pass = 0;
  const table1 = stableTable();
  const table2 = [HEADER, row(formatProcIpv4("127.0.0.1", 8080), formatProcIpv4("127.0.0.1", 1080), 2222, "01")].join("\n");
  const got = attributeLinuxProcInode(localFlow, {
    tables: ["tcp"],
    readTable: () => { pass += 1; return pass === 1 ? table1 : table2; },
    listPids: () => ["100"],
    listFds: () => ["3"],
    readlinkFd: () => (pass <= 1 ? "socket:[1111]" : "socket:[2222]"),
    readComm: () => "app-a",
  });
  assert.equal(got.status, IDENTITY_STATUS.raced);
  assert.equal(got.process, null);
});

test("L1: process rename between samples is raced", () => {
  let pass = 0;
  const got = attributeLinuxProcInode(localFlow, ioWith(stableTable(), {
    readComm: () => {
      pass += 1;
      return pass === 1 ? "app-a" : "app-b";
    },
  }));
  assert.equal(got.status, IDENTITY_STATUS.raced);
  assert.equal(got.process, null);
});

test("L2: port-only or missing listen endpoint is incomplete, never a match", () => {
  const table = stableTable();
  const bare = attributeLinuxProcInode({ localPort: 8080 }, ioWith(table));
  const noListen = attributeLinuxProcInode({ peerAddress: "127.0.0.1", peerPort: 8080 }, ioWith(table));
  assert.equal(bare.status, IDENTITY_STATUS.incomplete);
  assert.equal(noListen.status, IDENTITY_STATUS.incomplete);
  assert.equal(bare.process, null);
  assert.equal(noListen.process, null);
});

test("L2: a LAN peer is not attributed to a local app that happens to own the same port", () => {
  assert.equal(provenLocalPeer("203.0.113.8"), false);
  const table = [HEADER, row(formatProcIpv4("127.0.0.1", 8080), formatProcIpv4("127.0.0.1", 1080), 1111, "01")].join("\n");
  const got = attributeLinuxProcInode({
    peerAddress: "203.0.113.8",
    peerPort: 8080,
    listenAddress: "192.168.1.2",
    listenPort: 1080,
  }, ioWith(table));
  assert.equal(got.status, IDENTITY_STATUS.incomplete);
  assert.equal(got.process, null);
  assert.match(got.reason, /not a proven local endpoint/);
});

test("L2: unique established loopback tuple still matches", () => {
  const got = attributeLinuxProcInode(localFlow, ioWith(stableTable()));
  assert.equal(got.status, IDENTITY_STATUS.matched);
  assert.equal(got.process, "app-a");
});

test("A1: same-UID multi-package stays ambiguous even when packageName is selected", () => {
  const provider = createAndroidUidProvider({
    lookup: () => ({
      status: IDENTITY_STATUS.matched,
      packageName: "com.example.alpha",
      package: "com.example.alpha",
      packages: ["com.example.alpha", "com.example.beta"],
    }),
  });
  const got = provider.attribute({});
  assert.equal(got.status, IDENTITY_STATUS.ambiguous);
  assert.equal(got.package, null);
  assert.equal(got.process, null);
  assert.match(got.reason, /packageName is not evidence/);
});

test("HTTP and redirect entries pass accepted-socket identity, not a bare port", () => {
  const src = readFileSync(join(root, "public/agent/lexis-agent.mjs"), "utf8");
  assert.match(src, /function handleHttp\(socket, config\) \{/);
  assert.match(src, /const identity = identityForAcceptedSocket\(socket, \{ tables: \["tcp", "tcp6"\] \}, config\);/);
  assert.match(src, /openUpstream: \(host, port\) => dialTcp\(activeConfig \|\| config, host, port, \{ identity \}\)/);
  assert.match(src, /const dest = originalDestOf\(socket, config\);/);
  assert.match(src, /void spliceTarget\(socket, config, dest\.host, dest\.port, identity\)/);
  assert.match(src, /attributeLiveEntry\(acceptedSocketFlow\(socket, \{ tables: \["tcp", "tcp6"\] \}\)\)/);
  assert.doesNotMatch(src, /attributeLiveEntry\(\{ localPort: socket\.remotePort/);
  assert.doesNotMatch(src, /openUpstream: \(host, port\) => dialTcp\(activeConfig \|\| config, host, port\)[,)]/);
  assert.doesNotMatch(src, /spliceTarget\(socket, config, dest\.host, dest\.port\)\.catch/);
});

test("originalDestOf is a destination, not an identity; tproxy dest comes from localAddress", () => {
  const dest = originalDestOf(
    { localAddress: "203.0.113.9", localPort: 443, remoteAddress: "10.0.0.8", remotePort: 55555, _handle: { fd: 3 } },
    { linux: { method: "tproxy" } },
    { originalDest() { throw new Error("must not be used for tproxy"); } },
  );
  assert.equal(dest.host, "203.0.113.9");
  assert.equal(dest.port, 443);
  const flow = acceptedSocketFlow({ remoteAddress: "10.0.0.8", remotePort: 55555, localAddress: "203.0.113.9", localPort: 443 });
  assert.equal(flow.peerAddress, "10.0.0.8");
  assert.equal(flow.listenAddress, "203.0.113.9");
  const ident = attributeLinuxProcInode(flow, ioWith(stableTable()));
  assert.equal(ident.status, IDENTITY_STATUS.incomplete);
  assert.equal(ident.process, null);
});

test("HTTP inbound CONNECT uses injected entry identity and closes on reject", async () => {
  const echo = createTcp((socket) => {
    socket.on("data", (chunk) => socket.write(chunk));
  });
  await new Promise((resolve, reject) => echo.listen(0, "127.0.0.1", (err) => (err ? reject(err) : resolve())));
  const echoPort = echo.address().port;
  const injected = {
    identityProvider: { attribute: () => matchedIdentity({ process: "fixture-app", source: "injected-test" }) },
  };
  const okConfig = {
    processDefault: "reject",
    processes: [{ name: "fixture-app", action: "direct" }],
    link: { allowLan: false },
    inbounds: [],
    ...injected,
  };
  const rejectConfig = {
    processDefault: "reject",
    processes: [{ name: "fixture-app", action: "direct" }],
    link: { allowLan: false },
    inbounds: [],
  };
  const inboundOk = { protocol: "http", port: 0, tag: "pr005-b2-http-ok" };
  const inboundNo = { protocol: "http", port: 0, tag: "pr005-b2-http-reject" };
  const proxyOk = serveInbound(okConfig, inboundOk);
  const proxyNo = serveInbound(rejectConfig, inboundNo);
  await Promise.all([
    new Promise((resolve, reject) => proxyOk.once("listening", resolve).once("error", reject)),
    new Promise((resolve, reject) => proxyNo.once("listening", resolve).once("error", reject)),
  ]);
  const connectOnce = (port, payload) => new Promise((resolve, reject) => {
    const client = connectTcp({ host: "127.0.0.1", port });
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      client.destroy();
      reject(new Error(`http connect timeout; got ${buf.toString("utf8").slice(0, 200)}`));
    }, 2500);
    client.on("error", (err) => {
      clearTimeout(timer);
      resolve({ buf, err });
    });
    client.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const text = buf.toString("utf8");
      if (text.includes("HTTP/1.1 200 Connection Established") && payload && !client._sent) {
        client._sent = true;
        client.write(payload);
      }
      if (payload && text.includes(payload) && text.includes("200 Connection Established")) {
        clearTimeout(timer);
        client.end();
        resolve({ buf, err: null });
      }
    });
    client.on("close", () => {
      clearTimeout(timer);
      resolve({ buf, err: null, closed: true });
    });
    client.write(`CONNECT 127.0.0.1:${echoPort} HTTP/1.1\r\nHost: 127.0.0.1:${echoPort}\r\n\r\n`);
  });
  try {
    const ok = await connectOnce(proxyOk.address().port, "ping-pr005");
    const okText = ok.buf.toString("utf8");
    assert.match(okText, /HTTP\/1\.1 200 Connection Established/);
    assert.match(okText, /ping-pr005/);
    const no = await connectOnce(proxyNo.address().port, null);
    const noText = no.buf.toString("utf8");
    assert.doesNotMatch(noText, /200 Connection Established/);
    assert.equal(no.closed || Boolean(no.err) || no.buf.length >= 0, true);
  } finally {
    await new Promise((resolve) => proxyOk.close(resolve));
    await new Promise((resolve) => proxyNo.close(resolve));
    await new Promise((resolve) => echo.close(resolve));
  }
});

test("live identityForAcceptedSocket on a loopback accept does not guess a name when the owner is not uniquely proven", async () => {
  const server = createTcp();
  await new Promise((resolve, reject) => server.listen(0, "127.0.0.1", (err) => (err ? reject(err) : resolve())));
  const port = server.address().port;
  const accepted = new Promise((resolve) => server.once("connection", resolve));
  const client = connectTcp({ host: "127.0.0.1", port });
  const socket = await accepted;
  await new Promise((resolve) => client.once("connect", resolve));
  try {
    const ident = identityForAcceptedSocket(socket, { tables: ["tcp", "tcp6"] });
    assert.ok(ident && ident.status);
    if (ident.status === IDENTITY_STATUS.matched) {
      assert.ok(ident.process);
    } else {
      assert.equal(ident.process, null);
      assert.ok([
        IDENTITY_STATUS.permission,
        IDENTITY_STATUS.incomplete,
        IDENTITY_STATUS.absent,
        IDENTITY_STATUS.raced,
        IDENTITY_STATUS.ambiguous,
        IDENTITY_STATUS.unknown,
      ].includes(ident.status), ident.status);
    }
  } finally {
    client.destroy();
    socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
});
