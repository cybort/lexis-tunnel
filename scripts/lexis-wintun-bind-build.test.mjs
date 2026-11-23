import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { WINTUN_API_NAMES, WINTUN_PIN } from "../public/agent/windows/lexis-wintun.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const win = join(root, "public/agent/windows");
const officialDll = process.env.LEXIS_WINTUN_OFFICIAL_DLL ||
  "/workspace/lexis-test/production-readiness/cache/wintun-0.14.1/extract/wintun/bin/amd64/wintun.dll";
const zig = process.env.LEXIS_ZIG ||
  (existsSync("/workspace/lexis-test/tools/zig-linux-x86_64-0.13.0/zig")
    ? "/workspace/lexis-test/tools/zig-linux-x86_64-0.13.0/zig"
    : "");

function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

test("vendored official header and license match the verified PIN hashes", () => {
  assert.equal(sha256(join(win, "wintun/include/wintun.h")), WINTUN_PIN.headerSha256);
  assert.equal(sha256(join(win, "wintun/LICENSE.txt")), WINTUN_PIN.licenseSha256);
  const header = readFileSync(join(win, "wintun/include/wintun.h"), "utf8");
  const typedefs = [
    "WINTUN_CREATE_ADAPTER_FUNC",
    "WINTUN_OPEN_ADAPTER_FUNC",
    "WINTUN_CLOSE_ADAPTER_FUNC",
    "WINTUN_DELETE_DRIVER_FUNC",
    "WINTUN_GET_ADAPTER_LUID_FUNC",
    "WINTUN_GET_RUNNING_DRIVER_VERSION_FUNC",
    "WINTUN_SET_LOGGER_FUNC",
    "WINTUN_START_SESSION_FUNC",
    "WINTUN_END_SESSION_FUNC",
    "WINTUN_GET_READ_WAIT_EVENT_FUNC",
    "WINTUN_RECEIVE_PACKET_FUNC",
    "WINTUN_RELEASE_RECEIVE_PACKET_FUNC",
    "WINTUN_ALLOCATE_SEND_PACKET_FUNC",
    "WINTUN_SEND_PACKET_FUNC",
  ];
  for (const name of typedefs) {
    assert.equal(header.includes(name), true, `official header should declare ${name}`);
  }
  assert.equal(WINTUN_API_NAMES.length, typedefs.length);
});

test("Linux verify tool hashes files and rejects unsafe paths or a non-official DLL", () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-verify-"));
  const bin = join(dir, "lexis-wintun-probe");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", bin,
      join(win, "wintun-probe.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
    ], { stdio: "pipe" });
    const names = execFileSync(bin, { encoding: "utf8" });
    assert.match(names, /WintunStartSession/);
    assert.match(names, /WintunReceivePacket/);
    let out = "";
    try {
      out = execFileSync(bin, ["wintun.dll", "amd64"], { encoding: "utf8" });
    } catch (err) {
      out = `${err.stdout || ""}${err.stderr || ""}`;
      assert.equal(err.status, 1);
    }
    assert.match(out, /unsafe or non-absolute|unsafe or missing directory/);
    try {
      out = execFileSync(bin, [dir + "/nested/../wintun.dll", "amd64"], { encoding: "utf8" });
    } catch (err) {
      out = `${err.stdout || ""}${err.stderr || ""}`;
      assert.equal(err.status, 1);
    }
    assert.match(out, /unsafe or non-absolute|unsafe or missing directory/);
    const nested = join(dir, "nested", "wintun.dll");
    execFileSync("mkdir", ["-p", join(dir, "nested")]);
    writeFileSync(nested, "not-official");
    try {
      out = execFileSync(bin, [nested, "amd64"], { encoding: "utf8" });
    } catch (err) {
      out = `${err.stdout || ""}${err.stderr || ""}`;
      assert.equal(err.status, 1);
    }
    assert.match(out, /does not match official/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("official amd64 DLL from the verified zip matches the pin when the cache is present", () => {
  if (!existsSync(officialDll)) {
    assert.ok(true, "official DLL cache absent; hash was verified at ORIGIN.md generation time, not re-run here");
    return;
  }
  assert.equal(sha256(officialDll), WINTUN_PIN.dllSha256.amd64);
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-official-"));
  const bin = join(dir, "lexis-wintun-probe");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", bin,
      join(win, "wintun-probe.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
    ], { stdio: "pipe" });
    const out = execFileSync(bin, [officialDll, "amd64"], { encoding: "utf8" });
    assert.match(out, /verify 0 /);
    assert.match(out, /official amd64 wintun.dll hash verified/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows x86_64 bind tool actually cross-compiles to a PE with official API names", () => {
  if (!zig || !existsSync(zig)) {
    throw new Error("BUILD_BLOCKED: zig not found for x86_64-windows-gnu; set LEXIS_ZIG");
  }
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-win-"));
  const exe = join(dir, "lexis-wintun-bind.exe");
  try {
    execFileSync(zig, [
      "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-Wall", "-Werror", "-Wno-unknown-pragmas",
      "-I", win, "-I", join(win, "wintun/include"),
      "-o", exe,
      join(win, "lexis-wintun-bind.c"),
      join(win, "wintun-loader.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
      "-ladvapi32",
    ], { stdio: "pipe" });
    const buf = readFileSync(exe);
    assert.equal(buf.subarray(0, 2).toString("ascii"), "MZ");
    const text = buf.toString("latin1");
    for (const name of ["WintunCreateAdapter", "WintunStartSession", "WintunReceivePacket", "WintunSendPacket", "LoadLibraryExW", "GetProcAddress"]) {
      assert.equal(text.includes(name), true, `PE should contain ${name}`);
    }
    // Do not execute the Windows PE on this Linux host.
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});


test("relative DLL paths are rejected even when they contain a directory separator", () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-rel-"));
  const bin = join(dir, "lexis-wintun-probe");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", bin,
      join(win, "wintun-probe.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
    ], { stdio: "pipe" });
    let out = "";
    try {
      out = execFileSync(bin, ["subdir/wintun.dll", "amd64"], { encoding: "utf8" });
    } catch (err) {
      out = `${err.stdout || ""}${err.stderr || ""}`;
      assert.equal(err.status, 1);
    }
    assert.match(out, /unsafe or non-absolute/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows helper and bind PE cross-compile with official lifecycle, identity load, and Authenticode symbols", () => {
  if (!zig || !existsSync(zig)) {
    throw new Error("BUILD_BLOCKED: zig not found for x86_64-windows-gnu; set LEXIS_ZIG");
  }
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-helper-win-"));
  const bind = join(dir, "lexis-wintun-bind.exe");
  const helper = join(dir, "lexis-wintun-helper.exe");
  try {
    execFileSync(zig, [
      "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-Wall", "-Werror", "-Wno-unknown-pragmas",
      "-I", win, "-I", join(win, "wintun/include"),
      "-o", bind,
      join(win, "lexis-wintun-bind.c"),
      join(win, "wintun-loader.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
      join(win, "wintun-signature.c"),
      "-lwintrust", "-lcrypt32", "-ladvapi32",
    ], { stdio: "pipe" });
    execFileSync(zig, [
      "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-Wall", "-Werror", "-Wno-unknown-pragmas",
      "-I", win, "-I", join(win, "wintun/include"),
      "-o", helper,
      join(win, "lexis-wintun-helper.c"),
      join(win, "wintun-host-ops.c"),
      join(win, "wintun-session.c"),
      join(win, "wintun-ipc.c"),
      join(win, "wintun-signature.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
      join(win, "wintun-loader.c"),
      join(win, "wintun-native-ops.c"),
      "-lwintrust", "-lcrypt32", "-lws2_32", "-ladvapi32",
    ], { stdio: "pipe" });
    const bindBuf = readFileSync(bind);
    const helpBuf = readFileSync(helper);
    assert.equal(bindBuf.subarray(0, 2).toString("ascii"), "MZ");
    assert.equal(helpBuf.subarray(0, 2).toString("ascii"), "MZ");
    const bindText = bindBuf.toString("latin1");
    const helpText = helpBuf.toString("latin1");
    for (const name of ["LoadLibraryExW", "GetFileInformationByHandle", "WinVerifyTrust", "WintunCreateAdapter", "WintunOpenAdapter", "WintunStartSession"]) {
      assert.equal(bindText.includes(name) || helpText.includes(name), true, `PE should contain ${name}`);
    }
    assert.equal(helpText.includes("WintunCreateAdapter"), true);
    assert.equal(helpText.includes("WintunReceivePacket"), true);
    assert.equal(bindText.includes("ConvertStringSecurityDescriptorToSecurityDescriptorW") || helpText.includes("ConvertStringSecurityDescriptorToSecurityDescriptorW"), true);
    assert.equal(helpText.includes("lexis-wintun-helper ready"), true);
    assert.equal(bindText.includes("CryptQueryObject") || helpText.includes("CryptQueryObject"), true);
    assert.equal(bindText.includes("lexis_wintun_match_publisher_pin") || helpText.includes("lexis_wintun_match_publisher_pin") || bindText.includes("CertGetNameStringW") || helpText.includes("CertGetNameStringW"), true);
    const pidObj = join(dir, "wintun-pid.o");
    execFileSync(zig, [
      "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-Wall", "-Werror", "-Wno-unknown-pragmas",
      "-I", win, "-I", join(win, "wintun/include"),
      "-c", "-o", pidObj,
      join(win, "wintun-pid.c"),
    ], { stdio: "pipe" });
    const pidText = readFileSync(pidObj).toString("latin1");
    assert.equal(pidText.includes("GetExtendedTcpTable"), true);
    assert.equal(pidText.includes("GetExtendedUdpTable"), true);
    // Do not execute the Windows PE on this Linux host.
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
