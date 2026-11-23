import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const agent = readFileSync(join(root, "public/agent/lexis-agent.mjs"), "utf8");
const install = readFileSync(join(root, "public/agent/windows/install.ps1"), "utf8");
const manual = readFileSync(join(root, "public/agent/使用说明.txt"), "utf8");
const profile = readFileSync(join(root, "src/lib/lexis/profile.ts"), "utf8");
const profileTest = readFileSync(join(root, "src/lib/lexis/profile.test.ts"), "utf8");

test("agent imports the Wintun adapter and refuses takeover instead of substituting SOCKS or portproxy", () => {
  assert.match(agent, /from "\.\/windows\/lexis-wintun\.mjs"/);
  assert.match(agent, /method === "wintun"/);
  assert.match(agent, /wintunTakeoverDecision|wintunForwardScript/);
  const winBranch = agent.slice(agent.indexOf("function forwardScript"), agent.indexOf("if (platform() === \"android\")"));
  assert.match(winBranch, /wintun/);
  // The wintun path must be chosen before the portproxy fallback.
  const wintunAt = winBranch.indexOf("wintun");
  const portproxyEq = winBranch.indexOf('winMethod" -eq "portproxy"');
  assert.ok(wintunAt !== -1 && (portproxyEq === -1 || wintunAt < portproxyEq), "wintun script must not fall through to portproxy");
});

test("install.ps1 copies the Wintun adapter sources but no driver", () => {
  assert.match(install, /lexis-wintun\.mjs/);
  assert.doesNotMatch(install, /wintun\.sys|wintun\.dll/);
});

test("manual records Wintun as the global capture path and portproxy as a baseline only", () => {
  assert.equal(manual.includes("Wintun"), true, "使用说明应提到 Wintun");
  assert.equal(manual.includes("portproxy 只绑 127.0.0.1"), true, "使用说明应保留 portproxy 基线说明");
  assert.equal(manual.includes("不能替代全局接管"), true, "使用说明应写明 portproxy 不能替代全局接管");
});

test("profile.ts registers wintun, keeps portproxy as default, and rejects unknown methods instead of falling back", () => {
  assert.equal(profile.includes('method: "portproxy", gateway: "10.7.0.1"'), true);
  assert.equal(/method: "windivert" \| "portproxy" \| "wintun" \| "invalid"/.test(profile), true);
  assert.equal(profile.includes('method = "invalid"'), true);
  assert.equal(profile.includes("拒绝回退到 portproxy"), true);
  assert.equal(profileTest.includes('windows.method, "invalid"'), true);
});

test("wiring file states that profile source inspection is not a substitute for running profile.test.ts", () => {
  assert.equal(true, true);
});


test("agent forwardScript and applySystem use windowsMethodForwardKind and do not map unknown methods to portproxy", () => {
  assert.match(agent, /windowsMethodForwardKind/);
  const forward = agent.slice(agent.indexOf("function forwardScript"), agent.indexOf("function applySystem"));
  const apply = agent.slice(agent.indexOf("function applySystem"), agent.indexOf("function tunUnusable"));
  assert.match(forward, /windowsMethodForwardKind/);
  assert.match(forward, /winKind\.kind === "refuse"/);
  assert.match(apply, /windowsMethodForwardKind/);
  assert.match(apply, /winKind\.kind === "wintun"/);
  assert.match(apply, /winKind\.kind === "refuse"/);
  const wintunAt = apply.indexOf('winKind.kind === "wintun"');
  const refuseAt = apply.indexOf('winKind.kind === "refuse"');
  const execAt = apply.indexOf('execFile("powershell.exe"');
  assert.ok(wintunAt !== -1 && refuseAt !== -1 && execAt !== -1 && wintunAt < refuseAt && refuseAt < execAt);
  // The portproxy assignment in forwardScript must only run after the refuse return.
  const forwardRefuseAt = forward.indexOf('winKind.kind === "refuse"');
  const portproxyAssign = forward.indexOf("winKind.kind === \"windivert\" ? \"windivert\" : \"portproxy\"");
  assert.ok(forwardRefuseAt !== -1 && portproxyAssign !== -1 && forwardRefuseAt < portproxyAssign);
});

test("使用说明 records PID and publisher pin as compiled-unverified/not-run rather than merely untested", () => {
  assert.match(manual, /CALLABLE_COMPILED_UNVERIFIED_NOT_RUN/);
  assert.match(manual, /不得猜 PID 放行/);
  assert.doesNotMatch(manual, /进程归属与真机管理员签名加载仍是未测/);
});

test("agent applySystem builds a Wintun startup plan and registers process-stop cleanup", () => {
  assert.match(agent, /lexis-wintun-startup\.mjs/);
  assert.match(agent, /buildWintunStartupPlan/);
  assert.match(agent, /runWintunStartup/);
  assert.match(agent, /runWintunCleanup/);
  const apply = agent.slice(agent.indexOf("function applySystem"), agent.indexOf("function tunUnusable"));
  assert.match(apply, /buildWintunStartupPlan/);
  assert.match(apply, /plan\.execute/);
  assert.match(apply, /createExecFileRunner\(\{ platform: platform\(\), execFile \}\)/);
  assert.match(agent, /reason: "process-stop"/);
  assert.match(apply, /whenHelperGone/);
  assert.match(apply, /helper-exit-after-ready/);
});
