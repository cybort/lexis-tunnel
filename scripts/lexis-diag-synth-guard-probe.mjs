/**
 * Test-only child: load synth under the guard, then touch a blocked specifier.
 * Must not send traffic (no connect/bind/DNS/HTTP).
 */
const hits = () => (globalThis.__lexisDiagGuardHits || []).map((h) => ({ ...h }));

const before = hits();
const synth = await import("./lexis-diag-synth.mjs");
await new Promise((r) => setTimeout(r, 20));
const afterLoad = hits();

let blocked = { specifier: "node:net" };
try {
  const mod = await import("node:net");
  blocked.imported = true;
  blocked.defaultType = typeof mod.default;
  try {
    if (mod.default && typeof mod.default.connect === "function") mod.default.connect();
    else if (typeof mod.connect === "function") mod.connect();
    else {
      // Access a property to trip the stub proxy without sending traffic.
      void mod.default?.connect;
      void mod.createConnection;
    }
    blocked.used = "no-throw";
  } catch (e) {
    blocked.used = "threw";
    blocked.useName = e.name;
    blocked.useMessage = String(e.message || e);
  }
} catch (e) {
  blocked.imported = false;
  blocked.useName = e.name;
  blocked.useMessage = String(e.message || e);
}
await new Promise((r) => setTimeout(r, 20));

const report = {
  ok: true,
  schema: synth.DIAG_SCHEMA,
  hitsBefore: before,
  hitsAfterLoad: afterLoad,
  hitsAfterBlocked: hits(),
  blocked,
};
process.stdout.write(JSON.stringify(report) + "\n");
