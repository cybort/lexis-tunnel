/**
 * Test-only preload for PR-007 token-pair CLI evidence.
 * Not a production module. Injects a public 32-byte fixture into the
 * WebCrypto getRandomValues used by genToken, and tripwires
 * bind/connect/listen/fs writes. Counts go to fd 3 on exit (not stdout/stderr).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import dgram from "node:dgram";
import tls from "node:tls";
import childProcess from "node:child_process";
import dns from "node:dns";

const mode = process.env.LEXIS_TOKEN_PAIR_MODE || "inc";
const counts = {
  getRandomValues: 0,
  requested: 0,
  writes: 0,
  listens: 0,
  connects: 0,
  binds: 0,
  lookups: 0,
  spawns: 0,
  patched: 0,
  mode,
};

function fixture32(name) {
  if (name === "zero") return new Uint8Array(32);
  if (name === "ff") return new Uint8Array(32).fill(0xff);
  const inc = new Uint8Array(32);
  for (let i = 0; i < 32; i++) inc[i] = i;
  return inc;
}

function patchedGetRandomValues(arr) {
  counts.getRandomValues += 1;
  counts.requested = arr && typeof arr.byteLength === "number" ? arr.byteLength : -1;
  if (mode === "throw") {
    throw new Error("LEXIS_TOKEN_PAIR_INJECTED_FAILURE");
  }
  const src = fixture32(mode);
  if (!arr || typeof arr.set !== "function") {
    throw new Error("LEXIS_TOKEN_PAIR_UNEXPECTED_TYPEDARRAY");
  }
  const n = Math.min(arr.byteLength, src.byteLength);
  arr.set(src.subarray(0, n));
  return arr;
}

function canInstall(target) {
  if (!target) return false;
  const proto = Object.getPrototypeOf(target);
  const desc =
    Object.getOwnPropertyDescriptor(target, "getRandomValues") ||
    (proto && Object.getOwnPropertyDescriptor(proto, "getRandomValues"));
  if (!desc) return false;
  if (desc.configurable === false && "get" in desc && !("value" in desc)) return false;
  return desc.writable === true || desc.configurable === true;
}

function installGetRandomValues(target) {
  if (!canInstall(target)) return false;
  try {
    target.getRandomValues = patchedGetRandomValues;
    counts.patched += 1;
    return true;
  } catch {
    try {
      Object.defineProperty(target, "getRandomValues", {
        value: patchedGetRandomValues,
        configurable: true,
        writable: true,
      });
      counts.patched += 1;
      return true;
    } catch {
      return false;
    }
  }
}

installGetRandomValues(globalThis.crypto);
if (crypto.webcrypto && crypto.webcrypto !== globalThis.crypto) {
  installGetRandomValues(crypto.webcrypto);
}

function bumpThrow(field, label) {
  return function tripwire() {
    counts[field] += 1;
    throw new Error(`LEXIS_TOKEN_PAIR_TRIPWIRE:${label}`);
  };
}

function wrap(obj, key, field, label) {
  if (!obj || typeof obj[key] !== "function") return;
  try {
    obj[key] = bumpThrow(field, label);
  } catch {
    /* read-only export; leave unwrapped */
  }
}

wrap(net.Server.prototype, "listen", "listens", "net.Server.listen");
wrap(net.Socket.prototype, "connect", "connects", "net.Socket.connect");
wrap(net, "connect", "connects", "net.connect");
wrap(net, "createConnection", "connects", "net.createConnection");
wrap(tls, "connect", "connects", "tls.connect");
wrap(dgram.Socket.prototype, "bind", "binds", "dgram.Socket.bind");
wrap(dgram.Socket.prototype, "connect", "connects", "dgram.Socket.connect");
wrap(dns, "lookup", "lookups", "dns.lookup");
wrap(dns.promises || {}, "lookup", "lookups", "dns.promises.lookup");
wrap(childProcess, "spawn", "spawns", "child_process.spawn");
wrap(childProcess, "exec", "spawns", "child_process.exec");
wrap(childProcess, "execFile", "spawns", "child_process.execFile");
wrap(childProcess, "fork", "spawns", "child_process.fork");

const writeNames = ["writeFileSync", "writeFile", "appendFileSync", "appendFile", "copyFileSync", "copyFile", "renameSync", "rename", "unlinkSync", "unlink", "rmSync", "rm", "mkdirSync", "mkdir"];
for (const name of writeNames) wrap(fs, name, "writes", `fs.${name}`);
if (fs.promises) {
  for (const name of ["writeFile", "appendFile", "copyFile", "rename", "unlink", "rm", "mkdir"]) {
    wrap(fs.promises, name, "writes", `fs.promises.${name}`);
  }
}

function emitCounts() {
  try {
    fs.writeSync(3, `${JSON.stringify(counts)}\n`);
  } catch {
    /* parent may not have fd 3; do not fall back to stdout/stderr */
  }
}

process.on("exit", emitCounts);
process.on("uncaughtException", () => {
  emitCounts();
});
