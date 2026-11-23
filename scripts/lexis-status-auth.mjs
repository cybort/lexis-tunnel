/**
 * Shared status-interface auth helpers for the thin /ready path.
 * Behavior must stay aligned with public/agent/lexis-agent.mjs
 * (loopback clamp, Bearer / query token, empty token rejected).
 * No config-file I/O, no network, no logging of credentials or URLs.
 */
import { timingSafeEqual } from "node:crypto";

export function loopbackHost(host) {
  const value = String(host || "").trim().toLowerCase();
  return value === "" || value === "127.0.0.1" || value === "::1" || value === "localhost";
}

export function sameSecret(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}

/** Bind host after the existing clamp. Does not log. */
export function resolveStatusListen(config) {
  const host = String(config?.statusHost || "127.0.0.1").trim() || "127.0.0.1";
  if (loopbackHost(host)) return host;
  const allowLan = config?.link?.allowLan === true;
  if (allowLan || String(config?.statusToken || "").trim()) return host;
  return "127.0.0.1";
}

/**
 * Same rule as the agent: if the resolved listen host is loopback, allow
 * without a token; otherwise require Bearer or ?token= compared with sameSecret.
 */
export function metricsAllowed(config, req, url) {
  if (loopbackHost(resolveStatusListen(config))) return true;
  const token = String(config?.statusToken || "").trim();
  if (!token) return false;
  const header = String(req?.headers?.authorization || "");
  const bearer = /^Bearer\s+(\S+)/i.exec(header);
  const presented = bearer ? bearer[1] : String(url?.searchParams?.get("token") || "");
  return sameSecret(presented, token);
}
