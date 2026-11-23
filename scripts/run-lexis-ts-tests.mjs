// Runs the lexis TypeScript tests (each is a standalone script) and reports pass/fail.
// r38: failure output is a fail-closed whitelist report, not raw stderr (tokens/actual/expected/config must not be copied).
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { buildFailReport, formatFailReport } from "./lexis-pr007-fail-report.mjs";
const dirs = ["src/lib/lexis", "src/lib/lexis/v2", "src/agent"];
const files = dirs.flatMap((d) => readdirSync(d).filter((f) => f.endsWith(".test.ts")).map((f) => `${d}/${f}`));
let fail = 0;
for (const f of files) {
  const r = spawnSync(process.execPath, ["--import", "jiti/register", f], { encoding: "utf8", timeout: 600000 });
  const ok = r.status === 0;
  if (!ok) fail++;
  const last = (r.stdout || "").trim().split("\n").pop() || "";
  if (ok) {
    console.log(`ok   ${f}  # ${last.slice(0, 100)}`);
  } else {
    const report = buildFailReport({
      status: r.status,
      signal: r.signal,
      errorCode: r.error && r.error.code ? r.error.code : "",
      stderr: r.stderr || "",
      filename: f,
    });
    console.log(`FAIL ${f}\n${formatFailReport(report)}`);
  }
}
console.log(`lexis-ts: ${files.length - fail}/${files.length} passed`);
process.exit(fail ? 1 : 0);
