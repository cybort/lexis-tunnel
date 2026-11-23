/**
 * In-memory status dispatcher for /health auth-gate /ready.
 * Does not bind ports, connect, or start the agent.
 * Query parameters other than the existing token auth are ignored and
 * cannot enable fixtures, select config, or bypass auth.
 */
import { metricsAllowed } from "./lexis-status-auth.mjs";
import { evaluateReadiness, httpReadyPayload, failClosedReport, SCHEMA } from "./lexis-readiness.mjs";

const HEALTH_HEADERS = { "content-type": "application/json; charset=utf-8" };
const TEXT_HEADERS = { "content-type": "text/plain; charset=utf-8" };
const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };

function requestUrl(req) {
  return new URL(req?.url || "/", "http://127.0.0.1");
}

/**
 * @param {object} req fake or IncomingMessage-like { method, url, headers }
 * @param {object} res fake or ServerResponse-like { writeHead, end }
 * @param {object} ctx
 * @param {object} ctx.config statusHost/statusToken/link.allowLan only
 * @param {object} [ctx.snapshot] frozen readiness input; GET does not mutate times
 * @param {number} [ctx.nowMonoMs]
 * @param {function} [ctx.buildSnapshot] optional live adapter; not used when snapshot is frozen
 * @returns {{ path: string, status: number, report: object|null }}
 */
export function handleStatusRequest(req, res, ctx = {}) {
  const url = requestUrl(req);
  const method = String(req?.method || "GET").toUpperCase();
  try {
    if (url.pathname === "/health") {
      res.writeHead(200, HEALTH_HEADERS);
      res.end(JSON.stringify({ ok: true }));
      return { path: "health", status: 200, report: null };
    }

    if (!metricsAllowed(ctx.config, req, url)) {
      res.writeHead(401, TEXT_HEADERS);
      res.end("需要状态口令\n");
      return { path: "unauthorized", status: 401, report: null };
    }

    if (url.pathname === "/ready") {
      if (method !== "GET") {
        res.writeHead(405, { ...TEXT_HEADERS, allow: "GET" });
        res.end("Method Not Allowed\n");
        return { path: "ready", status: 405, report: null };
      }
      // Explicitly ignore fixture/config/override query keys.
      const blocked = ["fixture", "evidenceClass", "ready", "snapshot", "config", "e"];
      void blocked.map((k) => url.searchParams.get(k));
      const nowMonoMs = isFiniteNow(ctx.nowMonoMs) ? ctx.nowMonoMs : null;
      let input = ctx.snapshot;
      if (!input && typeof ctx.buildSnapshot === "function") {
        input = ctx.buildSnapshot({ nowMonoMs, url: undefined });
      }
      if (!input || typeof input !== "object") {
        const body = failClosedReport({ reasonCode: "unspecified" });
        res.writeHead(503, JSON_HEADERS);
        res.end(JSON.stringify(body));
        return { path: "ready", status: 503, report: body };
      }
      // Evaluate against the current clock only. Never reuse a frozen snapshot
      // nowMonoMs, and never rewrite producer observed/expires.
      const evalInput = { ...input, nowMonoMs };
      // Query cannot override class, owner, or E.
      const report = evaluateReadiness(evalInput);
      const payload = httpReadyPayload(report);
      res.writeHead(payload.status, JSON_HEADERS);
      res.end(JSON.stringify(payload.body));
      return { path: "ready", status: payload.status, report: payload.body };
    }

    return { path: "passthrough", status: 0, report: null };
  } catch {
    const body = failClosedReport({ reasonCode: "internal_error" });
    try {
      res.writeHead(500, JSON_HEADERS);
      res.end(JSON.stringify(body));
    } catch {
      /* fail-closed */
    }
    return { path: "error", status: 500, report: body };
  }
}

function isFiniteNow(n) {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

export { SCHEMA };
