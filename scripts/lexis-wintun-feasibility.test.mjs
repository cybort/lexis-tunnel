import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  WINTUN_PIN,
  WINTUN_STATUS,
  assessWintunLoad,
  wintunForwardScript,
  wintunTakeoverDecision,
} from "../public/agent/windows/lexis-wintun.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const probeSrc = join(here, "../public/agent/windows/wintun-probe.c");

test("official source pin is the published 0.14.1 zip from wintun.net, not a third-party build", () => {
  assert.equal(WINTUN_PIN.version, "0.14.1");
  assert.equal(WINTUN_PIN.url, "https://www.wintun.net/builds/wintun-0.14.1.zip");
  assert.equal(WINTUN_PIN.zipSha256, "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51");
  assert.equal(WINTUN_PIN.officialSite, "https://www.wintun.net/");
  assert.equal(WINTUN_PIN.sourceGit, "https://git.zx2c4.com/wintun");
  assert.equal(WINTUN_PIN.sourceLicense, "GPL-2.0");
  assert.match(WINTUN_PIN.redistributableLicense, /Prebuilt Binaries License/i);
  assert.equal(WINTUN_PIN.includesDriver, false);
  assert.equal(WINTUN_PIN.installsDriver, false);
});

test("this host can simulate the packet pipeline but cannot load a signed driver", () => {
  const report = assessWintunLoad({ platform: process.platform, files: {} });
  assert.equal(report.method, "wintun");
  assert.equal(report.canSimulate, true);
  assert.equal(report.canBuildUserspace, true);
  assert.equal(report.canLoadDriver, false);
  assert.equal(report.nativeLoaded, false);
  assert.equal(report.nativeBindImplemented, true);
  assert.equal(report.ready, false);
  assert.equal(report.status.pidAttribution, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(report.status.systemTakeover, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(report.status.windowsLoadLibraryBind, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(report.status.engineBridge, "IMPLEMENTED");
  assert.equal(report.wouldInstall, false);
  assert.ok(report.reasons.length > 0);
  assert.equal(WINTUN_STATUS.adapterCreateExecution, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(WINTUN_STATUS.pidAttribution, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
});

test("a present but unverified wintun.dll is refused rather than treated as official", () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-"));
  try {
    const dll = join(dir, "wintun.dll");
    writeFileSync(dll, "not-an-official-dll");
    const report = assessWintunLoad({ platform: "win32", searchDirs: [dir], arch: "amd64", isAdmin: true });
    assert.equal(report.canLoadDriver, false);
    assert.equal(report.ready, false);
    assert.ok(report.reasons.some((item) => /未核验|unverified|官方/i.test(item)));
    const decision = wintunTakeoverDecision(report);
    assert.equal(decision.allow, false);
    assert.equal(decision.pretendReady, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("missing official files refuse system takeover and never report ready", () => {
  const report = assessWintunLoad({ platform: "win32", searchDirs: ["/tmp/lexis-wintun-missing"], arch: "amd64", isAdmin: true });
  const decision = wintunTakeoverDecision(report);
  assert.equal(report.ready, false);
  assert.equal(decision.allow, false);
  assert.match(decision.message, /拒绝|没有|缺少/);
  assert.doesNotMatch(decision.message, /已接管|已加载驱动/);
});

test("apply-forward for wintun does not install portproxy or start WinDivert, and does not load a driver", () => {
  const { file, body } = wintunForwardScript({
    windows: { method: "wintun", gateway: "10.7.0.1" },
    peers: [{ endpoint: "203.0.113.8:443" }],
  }, { socks: 1080, port: 12345 });
  assert.equal(file, "apply-forward.ps1");
  assert.doesNotMatch(body, /netsh\s+interface\s+portproxy/i);
  assert.doesNotMatch(body, /add v4tov4/i);
  assert.doesNotMatch(body, /lexis-windivert/i);
  assert.doesNotMatch(body, /Start-Process/i);
  assert.doesNotMatch(body, /sc\.exe\s+create|InstallWintun|pnputil/i);
  assert.match(body, /wintun/i);
  assert.match(body, /拒绝/);
  assert.match(body, /203\.0\.113\.8/);
});

test("simulate-mode probe compiles and runs without loading a driver", () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-probe-"));
  const bin = join(dir, "lexis-wintun-probe");
  try {
    execFileSync("gcc", ["-std=c11", "-Wall", "-Werror", "-DLEXIS_WINTUN_SIMULATE", "-o", bin, probeSrc], { stdio: "pipe" });
    const out = execFileSync(bin, { encoding: "utf8" });
    assert.match(out, /simulate only/i);
    assert.doesNotMatch(out, /loaded driver|WintunCreateAdapter/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
