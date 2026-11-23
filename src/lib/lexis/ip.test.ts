import assert from "node:assert/strict";
import { cidrContains as uiCidr, isCidr as uiIsCidr, isIp as uiIsIp } from "./ip";
import { cidrContains as agentCidr, isCidr as agentIsCidr, isIp as agentIsIp } from "../../../public/agent/lexis-ip.mjs";
import { countVectors, vectors } from "../../../scripts/lexis-ip.vectors.mjs";
import { defaultProfile, matchRoute } from "./profile";

assert.ok(countVectors() >= 200, `got ${countVectors()}`);

for (const row of vectors.v4Addr) {
  const legacy = vectors.legacyIsIp(row.ip);
  assert.equal(uiIsIp(row.ip), legacy, `ui isIp ${JSON.stringify(row.ip)}`);
  assert.equal(agentIsIp(row.ip), legacy, `agent isIp ${JSON.stringify(row.ip)}`);
}
for (const row of vectors.v4Cidr) {
  const legacy = vectors.legacyCidrContains(row.cidr, row.ip);
  assert.equal(uiCidr(row.cidr, row.ip), legacy, `ui ${row.cidr} ${row.ip}`);
  assert.equal(agentCidr(row.cidr, row.ip), legacy, `agent ${row.cidr} ${row.ip}`);
}
for (const row of vectors.v6Addr) {
  assert.equal(uiIsIp(row.ip), row.expect, `ui isIp ${JSON.stringify(row.ip)}`);
  assert.equal(agentIsIp(row.ip), row.expect, `agent isIp ${JSON.stringify(row.ip)}`);
}
for (const row of vectors.v6Cidr) {
  assert.equal(uiCidr(row.cidr, row.ip), row.expect, `ui ${row.cidr} ${row.ip}`);
  assert.equal(agentCidr(row.cidr, row.ip), row.expect, `agent ${row.cidr} ${row.ip}`);
}
for (const row of vectors.cidrShape) {
  assert.equal(uiIsCidr(row.value), row.expect, `ui isCidr ${JSON.stringify(row.value)}`);
  assert.equal(agentIsCidr(row.value), row.expect, `agent isCidr ${JSON.stringify(row.value)}`);
}

assert.equal(matchRoute(defaultProfile(), { ip: "10.1.2.3" }).action, "direct");
assert.equal(matchRoute(defaultProfile(), { ip: "114.114.114.114" }).action, "direct");
assert.equal(matchRoute(defaultProfile(), { host: "www.baidu.com" }).action, "direct");

const cidrProfile = {
  ...defaultProfile(),
  rules: [
    { id: "v6", type: "IP-CIDR" as const, value: "2001:db8::/32", action: "reject" as const },
    { id: "v4", type: "IP-CIDR" as const, value: "192.0.2.0/24", action: "reject" as const },
    { id: "m", type: "MATCH" as const, value: "", action: "proxy" as const },
  ],
};
assert.equal(matchRoute(cidrProfile, { ip: "2001:db8::10" }).action, "reject");
assert.equal(matchRoute(cidrProfile, { host: "2001:db8::10" }).action, "reject");
assert.equal(matchRoute(cidrProfile, { ip: "2001:db9::10" }).action, "proxy");
assert.equal(matchRoute(cidrProfile, { ip: "192.0.2.8" }).action, "reject");
assert.equal(matchRoute(cidrProfile, { ip: "192.0.3.8" }).action, "proxy");
assert.equal(matchRoute(cidrProfile, { host: "2001:db8::1%eth0" }).action, "proxy");

const geo = {
  ...defaultProfile(),
  extras: "geoip:lab 2001:db8:aaaa::/48\ngeoip:lab 198.51.100.0/24",
  rules: [
    { id: "g", type: "GEOIP" as const, value: "lab", action: "direct" as const },
    { id: "m", type: "MATCH" as const, value: "", action: "proxy" as const },
  ],
};
assert.equal(matchRoute(geo, { ip: "2001:db8:aaaa::1" }).action, "direct");
assert.equal(matchRoute(geo, { ip: "2001:db8:aaab::1" }).action, "proxy");
assert.equal(matchRoute(geo, { ip: "198.51.100.9" }).action, "direct");
assert.equal(matchRoute(geo, { ip: "198.51.101.9" }).action, "proxy");

console.log(`ip/route dual-stack ok: ${countVectors()} shared vectors, v4 golden unchanged, implementations agree`);
