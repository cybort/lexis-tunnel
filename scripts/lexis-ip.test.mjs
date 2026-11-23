import assert from "node:assert/strict";
import test from "node:test";
import { cidrContains, isCidr, isIp } from "../public/agent/lexis-ip.mjs";
import { countVectors, vectors } from "./lexis-ip.vectors.mjs";

test("vector count is at least 200", () => {
  assert.ok(countVectors() >= 200, `got ${countVectors()}`);
});

test("IPv4 isIp matches the historical helper on every vector", () => {
  for (const row of vectors.v4Addr) {
    const legacy = vectors.legacyIsIp(row.ip);
    assert.equal(legacy, row.expect, `legacy isIp ${row.ip}`);
    assert.equal(isIp(row.ip), legacy, `agent isIp ${JSON.stringify(row.ip)}`);
  }
});

test("IPv4 cidrContains matches the historical helper on every vector", () => {
  for (const row of vectors.v4Cidr) {
    const legacy = vectors.legacyCidrContains(row.cidr, row.ip);
    assert.equal(legacy, row.expect, `legacy ${row.cidr} ${row.ip}`);
    assert.equal(cidrContains(row.cidr, row.ip), legacy, `agent ${row.cidr} ${row.ip}`);
  }
});

test("IPv6 isIp / cidrContains / isCidr expected results", () => {
  for (const row of vectors.v6Addr) {
    assert.equal(isIp(row.ip), row.expect, `isIp ${JSON.stringify(row.ip)}`);
  }
  for (const row of vectors.v6Cidr) {
    assert.equal(cidrContains(row.cidr, row.ip), row.expect, `${row.cidr} ${row.ip}`);
  }
  for (const row of vectors.cidrShape) {
    assert.equal(isCidr(row.value), row.expect, `isCidr ${JSON.stringify(row.value)}`);
  }
});

test("scope-id is always invalid for addresses and CIDRs", () => {
  const scoped = ["fe80::1%eth0", "fe80::1%lo", "2001:db8::1%1", "[fe80::1%eth0]"];
  for (const ip of scoped) {
    assert.equal(isIp(ip), false, `isIp ${ip}`);
    assert.equal(cidrContains("fe80::/10", ip), false, `contains ${ip}`);
    assert.equal(isCidr(`${ip}/64`), false, `isCidr ${ip}/64`);
  }
});
