/**
 * Deliberate inverted typo expectation. Expected to fail when run directly.
 * The parent official test spawns this and asserts a non-zero exit.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { preflight } from "../public/agent/lexis-preflight.mjs";
import { comparePreflightAndRuntime, observeRuntime, mergeDeclared } from "./lexis-pr007-runtime-compare.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const { createJiti } = await import(pathToFileURL(join(root, "node_modules/jiti/lib/jiti.mjs")).href);
const api = createJiti(import.meta.url)(join(root, "src/lib/lexis/profile.ts"));
const pairs = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-pairs-r33.json"), "utf8"));
const runtimeRows = JSON.parse(readFileSync(join(here, "fixtures/pr007/rule-runtime-r34.json"), "utf8"));
const pair = pairs.find((p) => p.id === "mode-typo-invalid");
const rt = runtimeRows.find((p) => p.id === "mode-typo-invalid");
const declared = mergeDeclared(
  { id: "child-invert-typo", preflight: pair.preflight, runtime: rt.runtime, allowedDiffs: rt.allowedDiffs },
  { id: "child-invert-typo", runtime: { mode: "sistem-forward", issuesExactEmpty: true } },
);
const r = preflight({ configText: JSON.stringify(pair.config) });
const runtimeObs = observeRuntime(api, pair.config);
const cmp = comparePreflightAndRuntime({ preflightResult: r, runtimeObs, declared, id: "child-invert-typo" });
assert.equal(cmp.ok, true, cmp.failures.join(" | "));
