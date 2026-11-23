/**
 * PR-007 token-pair (r42): controlled CLI --gen-token subprocess and
 * v1 / agent consumption consistency. Public fixtures only.
 * Failures report length/counts/safe booleans, never token or secret actual/expected.
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { test } from "node:test";

const here = dirname(fileURLToPath(import.meta.url));
const agentPath = resolve(here, "../public/agent/lexis-agent.mjs");
const framePath = resolve(here, "../public/agent/lexis-frame.mjs");
const preloadPath = resolve(here, "lexis-pr007-token-pair-preload.mjs");

const FIX_43_A = "A".repeat(43);
const FIX_43_B = "A".repeat(42) + "B";
const FIX_43_PREFIX22 = FIX_43_A.slice(0, 22);
const FIX_43_E = "A".repeat(42) + "é";
const FIX_43_U = "A".repeat(42) + "ü";
const STDERR_HINT = "32-byte CSPRNG token, unpadded base64url (43 chars)";

const FAST = { memoryKiB: 32, iterations: 1, parallelism: 1, honey: false };

function fixture32(name) {
  if (name === "zero") return new Uint8Array(32);
  if (name === "ff") return new Uint8Array(32).fill(0xff);
  const inc = new Uint8Array(32);
  for (let i = 0; i < 32; i++) inc[i] = i;
  return inc;
}

function encodeBtoaUrl(raw) {
  let s = "";
  for (const b of raw) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function safeFail(info) {
  const bits = Object.entries(info)
    .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" ");
  throw new Error(bits);
}

function parseCounts(buf) {
  if (!buf || !buf.length) return null;
  const line = buf.toString("utf8").trim().split("\n").filter(Boolean).at(-1);
  try {
    return JSON.parse(line);
  } catch {
    return { parse: false, bytes: buf.length };
  }
}

function runCli(mode, timeoutMs = 8000) {
  return new Promise((resolveP, reject) => {
    const child = spawn(
      process.execPath,
      ["--import", pathToFileURL(preloadPath).href, agentPath, "--gen-token"],
      {
        cwd: dirname(agentPath),
        env: { ...process.env, LEXIS_TOKEN_PAIR_MODE: mode },
        stdio: ["ignore", "pipe", "pipe", "pipe"],
      },
    );
    const out = [];
    const err = [];
    const aux = [];
    child.stdout.on("data", (d) => out.push(d));
    child.stderr.on("data", (d) => err.push(d));
    if (child.stdio[3]) child.stdio[3].on("data", (d) => aux.push(d));
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        /* already ended */
      }
      reject(new Error(`cli_timeout mode=${mode} ms=${timeoutMs}`));
    }, timeoutMs);
    timer.unref?.();
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(new Error(`cli_spawn_error name=${e?.name || "Error"}`));
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const stdout = Buffer.concat(out);
      const stderr = Buffer.concat(err);
      resolveP({
        exit: code,
        signal: signal || null,
        stdoutLen: stdout.length,
        stdoutText: stdout.toString("utf8"),
        stderrText: stderr.toString("utf8"),
        counts: parseCounts(Buffer.concat(aux)),
      });
    });
  });
}

function lineStats(text) {
  const raw = text ?? "";
  const trimmed = raw.replace(/\r?\n$/, "");
  const lines = raw.length === 0 ? 0 : raw.replace(/\r?\n$/, "").split(/\r?\n/).length;
  const lastNl = raw.endsWith("\n") || raw.endsWith("\r\n");
  return { trimmedLen: trimmed.length, lines, lastNl, empty: raw.length === 0 };
}

test("r42 token-pair: CLI --gen-token with injected public 32-byte source", async () => {
  const mode = "inc";
  const raw = fixture32(mode);
  const expectBuf = Buffer.from(raw).toString("base64url");
  const expectBtoa = encodeBtoaUrl(raw);
  const r = await runCli(mode);
  const st = lineStats(r.stdoutText);
  const matchBuf = r.stdoutText.replace(/\r?\n$/, "") === expectBuf;
  const matchBtoa = r.stdoutText.replace(/\r?\n$/, "") === expectBtoa;
  const encAgree = expectBuf === expectBtoa;
  const trip =
    (r.counts?.writes || 0) +
    (r.counts?.listens || 0) +
    (r.counts?.connects || 0) +
    (r.counts?.binds || 0) +
    (r.counts?.lookups || 0) +
    (r.counts?.spawns || 0);
  const hintOk = (r.stderrText || "").includes(STDERR_HINT);
  if (
    r.exit !== 0 ||
    r.signal ||
    st.trimmedLen !== 43 ||
    st.lines !== 1 ||
    !st.lastNl ||
    !matchBuf ||
    !matchBtoa ||
    !encAgree ||
    !hintOk ||
    r.counts?.getRandomValues !== 1 ||
    r.counts?.requested !== 32 ||
    trip !== 0
  ) {
    safeFail({
      case: "cli_inc",
      exit: r.exit,
      signal: r.signal,
      stdoutLen: st.trimmedLen,
      lines: st.lines,
      lastNl: st.lastNl,
      matchBuf,
      matchBtoa,
      encAgree,
      hintOk,
      getRandomValues: r.counts?.getRandomValues ?? "missing",
      requested: r.counts?.requested ?? "missing",
      writes: r.counts?.writes ?? "missing",
      listens: r.counts?.listens ?? "missing",
      connects: r.counts?.connects ?? "missing",
      binds: r.counts?.binds ?? "missing",
      lookups: r.counts?.lookups ?? "missing",
      spawns: r.counts?.spawns ?? "missing",
    });
  }
});

test("r42 token-pair: CLI --gen-token source throw has controlled non-zero exit", async () => {
  const r = await runCli("throw");
  const st = lineStats(r.stdoutText);
  const trip =
    (r.counts?.writes || 0) +
    (r.counts?.listens || 0) +
    (r.counts?.connects || 0) +
    (r.counts?.binds || 0) +
    (r.counts?.lookups || 0) +
    (r.counts?.spawns || 0);
  const injected = (r.stderrText || "").includes("LEXIS_TOKEN_PAIR_INJECTED_FAILURE");
  if (r.exit === 0 || r.signal || !st.empty || trip !== 0 || !injected) {
    safeFail({
      case: "cli_throw",
      exit: r.exit,
      signal: r.signal,
      stdoutEmpty: st.empty,
      stdoutLen: st.trimmedLen,
      injected,
      getRandomValues: r.counts?.getRandomValues ?? "missing",
      requested: r.counts?.requested ?? "missing",
      writes: r.counts?.writes ?? "missing",
      listens: r.counts?.listens ?? "missing",
      connects: r.counts?.connects ?? "missing",
      binds: r.counts?.binds ?? "missing",
      lookups: r.counts?.lookups ?? "missing",
      spawns: r.counts?.spawns ?? "missing",
    });
  }
});

function pipePair() {
  const mk = () => ({ q: [], waiters: [], closed: false });
  const a = mk();
  const b = mk();
  const end = (me, peer) => ({
    async write(s) {
      if (peer.closed || me.closed) throw new Error("连接关闭");
      const w = peer.waiters.shift();
      if (w) w.res(s);
      else peer.q.push(s);
    },
    read(t) {
      if (me.q.length) return Promise.resolve(me.q.shift());
      if (me.closed) return Promise.reject(new Error("连接关闭"));
      return new Promise((res, rej) => {
        const w = { res, rej };
        me.waiters.push(w);
        if (t) setTimeout(() => rej(new Error("读取超时")), t).unref?.();
      });
    },
    close() {
      for (const x of [me, peer]) {
        x.closed = true;
        while (x.waiters.length) x.waiters.shift().rej(new Error("连接关闭"));
      }
    },
  });
  return [end(a, b), end(b, a)];
}

async function loadTs() {
  const jitiPath = [
    join(here, "../node_modules/jiti/lib/jiti.mjs"),
    "/workspace/deliveries/s1-ipv6-20261115-1902/isolated-pre/node_modules/jiti/lib/jiti.mjs",
  ].find((p) => existsSync(p));
  if (!jitiPath) safeFail({ case: "jiti", found: false });
  const { createJiti } = await import(pathToFileURL(jitiPath).href);
  const jiti = createJiti(import.meta.url);
  const { createIdentity } = await jiti.import(join(here, "../src/lib/lexis/crypto.ts"));
  const { b64 } = await jiti.import(join(here, "../src/lib/lexis/bytes.ts"));
  const hs = await jiti.import(join(here, "../src/lib/lexis/handshake.ts"));
  const hs3 = await jiti.import(join(here, "../src/lib/lexis/v2/handshake3.ts"));
  return { createIdentity, b64, hs, hs3 };
}

async function makePair(createIdentity, b64) {
  async function makeNode(name, role) {
    const key = await createIdentity();
    return {
      id: crypto.randomUUID(),
      name,
      role,
      publicJwk: key.publicJwk,
      privateJwk: key.privateJwk,
      publicRawB64: b64(key.publicRaw),
      fingerprint: key.fingerprint,
      pinnedPeerId: null,
      createdAt: Date.now(),
      kdf: null,
    };
  }
  const gate = await makeNode("闸门", "gate");
  const edge = await makeNode("内网", "edge");
  gate.pinnedPeerId = edge.id;
  edge.pinnedPeerId = gate.id;
  return { gate, edge };
}

test("r42 token-pair: v1 tokenMac live path not exercisable with current X25519 identity", async () => {
  const { createIdentity, b64, hs } = await loadTs();
  const { edgeStart, resetHandshakeGuards } = hs;
  const jitiPath = [
    join(here, "../node_modules/jiti/lib/jiti.mjs"),
    "/workspace/deliveries/s1-ipv6-20261115-1902/isolated-pre/node_modules/jiti/lib/jiti.mjs",
  ].find((p) => existsSync(p));
  const { createJiti } = await import(pathToFileURL(jitiPath).href);
  const jiti = createJiti(import.meta.url);
  const { decodeStatic } = await jiti.import(join(here, "../src/lib/lexis/codec.ts"));
  const { gate, edge } = await makePair(createIdentity, b64);
  resetHandshakeGuards();
  const started = await edgeStart(edge, Date.now(), FAST, FIX_43_A);
  const raw = await decodeStatic(started.helloWire);
  const HELLO_CORE = 2 + 65 + 65 + 4 + 16 + 4 + 1;
  const liveLayout = raw.length === HELLO_CORE || raw.length === HELLO_CORE + 16;
  /* Current createIdentity is X25519 32-byte; leftover v1 hello is P-256 65-byte.
     assertPoint also rejects 65-byte P-256. tokenMac remains static-only evidence. */
  if (liveLayout) {
    safeFail({ case: "v1_unexpectedly_live", decodedLen: raw.length, HELLO_CORE, withMac: HELLO_CORE + 16 });
  }
  if (!(raw.length > 0) || raw[0] !== 1 || raw[1] !== 1) {
    safeFail({ case: "v1_hello_prefix", decodedLen: raw.length, b0: raw[0], b1: raw[1] });
  }
  void gate;
});

test("r42 token-pair: agent connectSession vs TS gateRespond3, same ok / suffix mismatch HandshakeDrop", async () => {
  const { createIdentity, b64, hs, hs3 } = await loadTs();
  const { resetHandshakeGuards } = hs;
  const { gateRespond3, gateAccept3, HandshakeDrop } = hs3;
  const { connectSession } = await import(pathToFileURL(framePath).href);
  const { gate, edge } = await makePair(createIdentity, b64);
  const peers = [{ id: edge.id, publicRawB64: edge.publicRawB64 }];

  async function agentTs(edgeTok, gateTok, expectOk) {
    resetHandshakeGuards();
    const [pe, pg] = pipePair();
    const edgeP = connectSession({
      pipe: pe,
      self: edge,
      peerRawB64: gate.publicRawB64,
      token: edgeTok,
      offer: FAST,
      handshakeMs: 2500,
      heartbeatMs: 0,
    });
    let drop = false;
    let same = false;
    let opened = false;
    try {
      const hello = await pg.read(2500);
      let responded;
      try {
        responded = await gateRespond3(gate, peers, hello, { token: gateTok, kdf: FAST });
      } catch (err) {
        drop = err instanceof HandshakeDrop;
        try {
          pg.close();
        } catch {
          /* closed */
        }
        await edgeP.then(
          (s) => {
            opened = true;
            s.close?.();
          },
          () => false,
        );
        return { drop, opened, same };
      }
      await pg.write(responded.serverWire);
      const finish = await pg.read(2500);
      gateAccept3(responded, finish);
      const sess = await edgeP;
      opened = Boolean(sess);
      same = Boolean(sess?.live?.sk) && sess.live.sk.length === responded.sk.length && sess.live.sk.every((b, i) => b === responded.sk[i]);
      sess.close?.();
    } catch (err) {
      try {
        pe.close();
      } catch {
        /* closed */
      }
      if (expectOk) {
        safeFail({ case: "agent_ts_unexpected", expectOk, name: err?.name || "Error" });
      }
      await edgeP.then(
        (s) => {
          opened = true;
          s.close?.();
        },
        () => false,
      );
      return { drop, opened, same, failed: true };
    }
    return { drop, opened, same };
  }

  const ok = await agentTs(FIX_43_A, FIX_43_A, true);
  if (!ok.opened || !ok.same || ok.drop) {
    safeFail({ case: "agent_ts_same", opened: ok.opened, same: ok.same, drop: ok.drop });
  }

  const bad = await agentTs(FIX_43_A, FIX_43_B, false);
  if (!bad.drop || bad.opened || bad.same) {
    safeFail({ case: "agent_ts_mismatch_B", drop: bad.drop, opened: bad.opened, same: bad.same, failed: bad.failed === true });
  }

  const okU = await agentTs(FIX_43_E, FIX_43_E, true);
  if (!okU.opened || !okU.same || okU.drop) {
    safeFail({ case: "agent_ts_same_utf8", opened: okU.opened, same: okU.same, drop: okU.drop });
  }

  const badU = await agentTs(FIX_43_E, FIX_43_U, false);
  if (!badU.drop || badU.opened || badU.same) {
    safeFail({ case: "agent_ts_mismatch_utf8", drop: badU.drop, opened: badU.opened, same: badU.same, failed: badU.failed === true });
  }
});
