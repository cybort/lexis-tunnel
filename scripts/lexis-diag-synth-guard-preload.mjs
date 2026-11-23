/**
 * Test-only preload: install in-process traps and register the resolve hook.
 * Must not send traffic. Not imported by the synth module.
 */
import { register } from "node:module";
import { MessageChannel } from "node:worker_threads";
import { installGlobalNetworkTraps } from "./lexis-diag-synth-guard.mjs";

const hits = [];
installGlobalNetworkTraps(hits);
const { port1, port2 } = new MessageChannel();
port1.on("message", (m) => hits.push(m));
port1.unref();
register(new URL("./lexis-diag-synth-guard.mjs", import.meta.url), {
  parentURL: import.meta.url,
  data: { port: port2 },
  transferList: [port2],
});
globalThis.__lexisDiagGuardHits = hits;
