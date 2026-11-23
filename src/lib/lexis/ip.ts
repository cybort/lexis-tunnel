/**
 * S1 shared address/CIDR library (UI). Must stay in agreement with
 * public/agent/lexis-ip.mjs; tests run the same vectors on both.
 * Scope-ids (%…) are always invalid. IPv4 matching is kept compatible
 * with the previous profile.ts helpers.
 */

const V4_ADDR = /^\d{1,3}(\.\d{1,3}){3}$/;
const V4_CIDR = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/;

export function isIpv4(value: string): boolean {
  return V4_ADDR.test(String(value ?? ""));
}

function ipv4PartsStrict(ip: string): number[] | null {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((part) => Number(part));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function ip4(ip: string): number {
  return ip.split(".").reduce((acc, part) => ((acc << 8) | Number(part)) >>> 0, 0);
}

function stripBrackets(value: string): string {
  const text = String(value ?? "").trim();
  if (text.startsWith("[") && text.endsWith("]") && text.length >= 2) return text.slice(1, -1);
  return text;
}

function expandV6(ip: string): string | null {
  let text = String(ip).toLowerCase();
  if (text.includes("%")) return null;
  const dotted = text.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const nums = ipv4PartsStrict(dotted[2]);
    if (!nums) return null;
    const tail = ((nums[0] << 8) | nums[1]).toString(16) + ":" + ((nums[2] << 8) | nums[3]).toString(16);
    text = dotted[1] + tail;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && head.length !== 8) return null;
  const missing = 8 - head.length - tail.length;
  if (missing < 0) return null;
  const full = [...head, ...Array(missing).fill("0"), ...tail];
  if (full.length !== 8 || full.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
  return full.map((part) => part.padStart(4, "0")).join(":");
}

export function parseIpv6(value: string): string | null {
  const raw = String(value ?? "");
  if (!raw || raw !== raw.trim() || raw.includes("%")) return null;
  const inner = stripBrackets(raw);
  if (inner !== raw) {
    if (!raw.startsWith("[") || !raw.endsWith("]") || inner.includes("[") || inner.includes("]")) return null;
  }
  if (!inner || inner.includes("%") || inner.includes("/")) return null;
  return expandV6(inner);
}

export function isIpv6(value: string): boolean {
  return parseIpv6(value) != null;
}

export function isIp(value: string): boolean {
  const text = String(value ?? "");
  if (isIpv4(text)) return true;
  return parseIpv6(text) != null;
}

function v6ToInt(expanded: string): bigint {
  return BigInt("0x" + expanded.split(":").join(""));
}

function v6Mask(bits: number): bigint {
  if (bits === 0) return 0n;
  return ((1n << BigInt(bits)) - 1n) << (128n - BigInt(bits));
}

function splitCidr(cidr: string): { base: string; bitsRaw: string | undefined; hasSlash: boolean; text: string } | null {
  const text = String(cidr ?? "");
  if (!text || text !== text.trim() || text.includes("%")) return null;
  const bracketed = text.match(/^\[([^\]]+)\](?:\/(\d+))?$/);
  if (bracketed) return { base: bracketed[1], bitsRaw: bracketed[2], hasSlash: bracketed[2] !== undefined, text };
  const slash = text.lastIndexOf("/");
  if (slash <= 0) return { base: text, bitsRaw: undefined, hasSlash: false, text };
  if (slash !== text.indexOf("/")) return null;
  return { base: text.slice(0, slash), bitsRaw: text.slice(slash + 1), hasSlash: true, text };
}

export function isCidr(value: string): boolean {
  const text = String(value ?? "");
  if (!text || text.includes("%")) return false;
  if (V4_CIDR.test(text)) return true;
  const parts = splitCidr(text);
  if (!parts || !parts.hasSlash) return false;
  if (parseIpv6(parts.base) == null) return false;
  if (!/^\d{1,3}$/.test(parts.bitsRaw ?? "")) return false;
  const bits = Number(parts.bitsRaw);
  return Number.isInteger(bits) && bits >= 0 && bits <= 128;
}

export function cidrContains(cidr: string, ip: string): boolean {
  const ipText = String(ip ?? "");
  const [histBase, histBits] = String(cidr ?? "").split("/");
  if (isIpv4(histBase) && isIpv4(ipText)) {
    const bits = histBits === undefined ? 32 : Number(histBits);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (ip4(histBase) & mask) === (ip4(ipText) & mask);
  }
  const parts = splitCidr(cidr);
  if (!parts) return false;
  const base6 = parseIpv6(parts.base);
  const ip6 = parseIpv6(ipText);
  if (!base6 || !ip6) return false;
  const bits = parts.bitsRaw === undefined ? 128 : Number(parts.bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  const mask = v6Mask(bits);
  return (v6ToInt(base6) & mask) === (v6ToInt(ip6) & mask);
}
