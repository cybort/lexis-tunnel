/**
 * S2: RFC 4193 ULA /48 FakeIP pool, conflict check, and persist helpers.
 * answerDns / createFakeIp live in lexis-tun.mjs and call into this module.
 * Scope-ids are rejected via the S1 address library.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { isCidr, isIp, parseIpv6 } from "./lexis-ip.mjs";

export const TAILSCALE_ULA = "fd7a:115c:a1e0::/48";
export const DEFAULT_IPV6_POOL_DENY = Object.freeze([TAILSCALE_ULA]);
export const FAKEIP6_POOL_CONFLICT = "FAKEIP6_POOL_CONFLICT";
export const FAKEIP6_UNMAPPED = "FAKEIP6_UNMAPPED";

function v6ToInt(expanded) {
  return BigInt("0x" + expanded.split(":").join(""));
}

function intToExpanded(n) {
  const hex = n.toString(16).padStart(32, "0");
  const parts = [];
  for (let i = 0; i < 8; i += 1) parts.push(hex.slice(i * 4, i * 4 + 4));
  return parts.join(":");
}

/** Compress an expanded 8-hextet address (no brackets). */
export function formatIpv6(expanded) {
  const full = String(expanded).toLowerCase();
  const parts = full.split(":");
  if (parts.length !== 8) return full;
  let bestStart = -1;
  let bestLen = 0;
  let i = 0;
  while (i < 8) {
    if (parts[i] !== "0000") {
      i += 1;
      continue;
    }
    let j = i;
    while (j < 8 && parts[j] === "0000") j += 1;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = parts.map((p) => p.replace(/^0+(?=\w)/, "") || "0");
  if (bestLen < 2) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`.replace(/^::$/, "::");
}

export function parseIpv6Cidr(text) {
  const raw = String(text || "").trim();
  if (!raw || raw.includes("%") || !isCidr(raw)) return null;
  const slash = raw.lastIndexOf("/");
  if (slash <= 0) return null;
  const base = raw.slice(0, slash);
  const bits = Number(raw.slice(slash + 1));
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return null;
  const expanded = parseIpv6(base);
  if (!expanded) return null;
  return { text: raw, base, bits, expanded, int: v6ToInt(expanded) };
}

export function cidrsOverlap(a, b) {
  const left = typeof a === "string" ? parseIpv6Cidr(a) : a;
  const right = typeof b === "string" ? parseIpv6Cidr(b) : b;
  if (!left || !right) return false;
  const bits = Math.min(left.bits, right.bits);
  if (bits === 0) return true;
  const shift = 128n - BigInt(bits);
  return left.int >> shift === right.int >> shift;
}

/** RFC 4193 §3.2: CSPRNG 40-bit Global ID, prefix fd00::/8, result fdXX:XXXX:XXXX::/48. */
export function generateIpv6Pool48(randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n))) {
  const bytes = randomBytes(5);
  if (!(bytes && bytes.length >= 5)) throw new Error("CSPRNG 不足 40 位");
  const hex = [...bytes].slice(0, 5).map((b) => (b & 255).toString(16).padStart(2, "0")).join("");
  return `fd${hex.slice(0, 2)}:${hex.slice(2, 6)}:${hex.slice(6, 10)}::/48`;
}

export function isGeneratedPool48(text) {
  const parsed = parseIpv6Cidr(text);
  if (!parsed || parsed.bits !== 48) return false;
  const first = Number.parseInt(parsed.expanded.slice(0, 4), 16);
  return (first & 0xff00) === 0xfd00;
}

export function pool96Of(pool48) {
  const parsed = parseIpv6Cidr(pool48);
  if (!parsed || parsed.bits !== 48) return null;
  const base = parsed.int & ~((1n << 80n) - 1n);
  return { ...parsed, bits: 96, int: base, text: `${formatIpv6(intToExpanded(base))}/96` };
}

export function tunAddressOf(pool48) {
  const parsed = parseIpv6Cidr(pool48);
  if (!parsed || parsed.bits !== 48) return null;
  const addr = (parsed.int & ~((1n << 80n) - 1n)) | (0xffffn << 64n) | 1n;
  return formatIpv6(intToExpanded(addr));
}

export function ipv6InCidr(ip, cidr) {
  const parsed = typeof cidr === "string" ? parseIpv6Cidr(cidr) : cidr;
  const expanded = parseIpv6(ip);
  if (!parsed || !expanded) return false;
  if (parsed.bits === 0) return true;
  const shift = 128n - BigInt(parsed.bits);
  return v6ToInt(expanded) >> shift === parsed.int >> shift;
}

export function normalizeIpv6PoolDeny(list) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(list) ? list : []) {
    const parsed = parseIpv6Cidr(String(raw || "").trim());
    if (!parsed) continue;
    const key = `${parsed.expanded}/${parsed.bits}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(parsed.text);
  }
  const tail = parseIpv6Cidr(TAILSCALE_ULA);
  const tailKey = `${tail.expanded}/${tail.bits}`;
  if (![...seen].includes(tailKey)) out.unshift(TAILSCALE_ULA);
  return out;
}

/**
 * Extract IPv6 CIDRs from `ip -6 route show table all` or `ip -6 addr` text.
 * Host/mock/system: this is a parser of provided text; it does not run `ip`.
 */
export function extractIpv6Cidrs(text) {
  const found = [];
  const seen = new Set();
  const re = /(?:^|[\s])(\[?[0-9a-f:]+(?:\.[0-9]{1,3}){0,4}\]?)\/(\d{1,3})(?=$|[\s,])/gim;
  const src = String(text || "");
  let m;
  while ((m = re.exec(src))) {
    const cand = `${m[1]}/${m[2]}`;
    const parsed = parseIpv6Cidr(cand);
    if (!parsed) continue;
    const key = `${parsed.expanded}/${parsed.bits}`;
    if (seen.has(key)) continue;
    seen.add(key);
    found.push(parsed);
  }
  return found;
}

/**
 * Pure conflict check for S7 preflight and S2 start. Any overlap returns {conflict, with}.
 * `routesText` / `addrText` are already-captured `ip -6` outputs (or mocks).
 */
export function ipv6PoolConflict({ pool, routesText = "", addrText = "", deny, bypass = [] } = {}) {
  const parsed = parseIpv6Cidr(pool);
  const withWhat = [];
  if (!parsed) return { conflict: true, with: ["invalid-pool"] };
  const denyList = normalizeIpv6PoolDeny(deny);
  const add = (label, cidr) => {
    if (!cidrsOverlap(parsed, cidr)) return;
    const tag = `${label}:${typeof cidr === "string" ? cidr : cidr.text}`;
    if (!withWhat.includes(tag)) withWhat.push(tag);
  };
  for (const d of denyList) add("deny", d);
  for (const item of Array.isArray(bypass) ? bypass : []) add("bypass", item);
  for (const r of extractIpv6Cidrs(routesText)) add("route", r);
  for (const a of extractIpv6Cidrs(addrText)) add("addr", a);
  return { conflict: withWhat.length > 0, with: withWhat };
}

/** Hand-filled pool overlapping the deny table: save-time error for S7. auto is not a filled pool. */
export function validateHandFilledIpv6Pool(dns) {
  const pool = dns?.ipv6Pool;
  if (!pool || pool === "auto") return { ok: true };
  const deny = normalizeIpv6PoolDeny(dns?.ipv6PoolDeny);
  const hit = ipv6PoolConflict({ pool, deny, routesText: "", addrText: "", bypass: [] });
  if (hit.conflict) return { ok: false, error: FAKEIP6_POOL_CONFLICT, ...hit };
  if (parseIpv6Cidr(pool)?.bits !== 48) {
    return { ok: false, error: "FAKEIP6_POOL_INVALID", conflict: true, with: ["invalid-pool"] };
  }
  return { ok: true, pool: parseIpv6Cidr(pool).text };
}

export function ipv6FakeIpEnabled(config) {
  const mode = config?.dns?.ipv6Mode ?? "fake-ip";
  if (mode !== "fake-ip") return false;
  return config?.network?.ipv6Mode === "proxy";
}

export function svcbModeOf(config) {
  return config?.dns?.svcbMode === "pass" ? "pass" : "empty";
}

/**
 * Resolve auto -> concrete /48. Does not write files. persist=true means the caller should write
 * `dns.ipv6Pool` back so the prefix never changes afterwards.
 */
export function ensureIpv6Pool(config, { randomBytes } = {}) {
  const deny = normalizeIpv6PoolDeny(config?.dns?.ipv6PoolDeny);
  if (!ipv6FakeIpEnabled(config)) {
    return { enabled: false, pool: null, persist: false, deny, conflict: null };
  }
  const current = config?.dns?.ipv6Pool;
  if (current && current !== "auto") {
    const parsed = parseIpv6Cidr(current);
    const conflict = ipv6PoolConflict({
      pool: current,
      deny,
      routesText: "",
      addrText: "",
      bypass: config?.network?.ipv6Bypass || [],
    });
    return { enabled: true, pool: parsed ? `${formatIpv6(parsed.expanded)}/${parsed.bits}` : current, persist: false, deny, conflict };
  }
  const pool = generateIpv6Pool48(randomBytes);
  const conflict = ipv6PoolConflict({
    pool,
    deny,
    routesText: "",
    addrText: "",
    bypass: config?.network?.ipv6Bypass || [],
  });
  return { enabled: true, pool, persist: true, deny, conflict };
}

/** Write only dns.ipv6Pool into an existing JSON config file. Caller decides when this is allowed. */
export function persistIpv6PoolToConfigFile(configPath, pool, { readFile, writeFile } = {}) {
  const read = readFile || ((path) => readFileSync(path, "utf8"));
  const write = writeFile || writeFileSync;
  const raw = JSON.parse(read(configPath));
  raw.dns = { ...(raw.dns || {}), ipv6Pool: pool };
  write(configPath, `${JSON.stringify(raw, null, 2)}\n`);
  return raw;
}

export function unmappedFakeDisposition(ip) {
  if (!isIp(ip) && !parseIpv6(ip)) return { reject: false };
  return {
    reject: true,
    neverForwardToGate: true,
    tcp: "rst",
    udp: "icmp6-dest-unreach",
    reason: FAKEIP6_UNMAPPED,
  };
}

/** Independent of createEngine. Used to prove the S2 reject policy; tun IPv6 data path remains S3. */
export function describeUnmappedReject(ip, proto) {
  const d = unmappedFakeDisposition(ip);
  if (!d.reject) return null;
  const network = String(proto || "tcp").toLowerCase();
  return { ...d, action: network === "udp" ? "icmp6-dest-unreach" : "rst" };
}

export function chiSquare(counts, expected) {
  let sum = 0;
  for (const c of counts) {
    const e = expected;
    if (e <= 0) return Infinity;
    sum += (c - e) * (c - e) / e;
  }
  return sum;
}

export function globalIdBytes(pool) {
  const parsed = parseIpv6Cidr(pool);
  if (!parsed || parsed.bits !== 48) return null;
  const n = parsed.int >> 80n;
  // 40-bit Global ID is fd || 40 bits... actually fd is 8 bits of the first hextet
  // expanded: fdXX XXXX XXXX 0000 ...
  const hex = parsed.expanded.replace(/:/g, "");
  // 10 hex digits after 'fd'
  if (!hex.startsWith("fd")) return null;
  const id = hex.slice(2, 12);
  const bytes = [];
  for (let i = 0; i < 10; i += 2) bytes.push(Number.parseInt(id.slice(i, i + 2), 16));
  return bytes;
}
